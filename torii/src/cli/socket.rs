use biscuit_auth::macros::biscuit;
use keidai::SidecarInit;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::{
    cli::{
        cli::{BanSource, BansArgs, IpFilter, TunnelArgs},
        config::{ActiveState, ToriiConfig},
    },
    ebpf::{
        hashira::EbpfEntry,
        kekkai_manager::IpPrefix,
        ofuda::{OfudaEntry, get_ofuda_list},
    },
    error::Error,
    state::AppState,
};

pub async fn listener(
    state: Arc<AppState>,
    config_reload_tx: tokio::sync::broadcast::Sender<()>,
    acme_tx: Option<
        tokio::sync::mpsc::Sender<(
            HashSet<String>,
            HashSet<String>,
            HashMap<String, Arc<CertifiedKey>>,
        )>,
    >,
    ofuda_tx: tokio::sync::mpsc::Sender<OfudaEntry>,
    hashira_tx: tokio::sync::mpsc::Sender<EbpfEntry>,
    mihari_notify: Option<Arc<tokio::sync::Notify>>,
    cancel_token: CancellationToken,
) -> anyhow::Result<()> {
    std::fs::remove_file("/run/torii/torii.sock").ok();
    let Ok(listener) = UnixListener::bind("/run/torii/torii.sock") else {
        error!("FATAL: Failed to create config socket, does it already exist?");
        std::process::exit(1)
    };
    loop {
        let mut stream = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                info!("Config socket recieved shutdown signal. Halting listener.");
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok((s, _addr)) => s,
                    Err(e) => {
                        error!("FATAL: Failed to recieve config bytes: {}", e);
                        continue;
                    }
                }
            }
        };
        let Ok(size) = stream.read_u32().await else {
            let _ = stream.write_u8(0).await;
            continue;
        };
        let mut buffer = vec![0u8; size as usize];
        let Ok(bytes) = stream.read(&mut buffer).await else {
            let _ = stream.write_u8(0).await;
            continue;
        };
        let Some(data) = postcard::from_bytes(&buffer[..bytes]).ok() else {
            let _ = stream.write_u8(0).await;
            continue;
        };
        let _ = stream.write_u8(1).await;
        match data {
            SocketMessage::ReloadConfig(data) => {
                match ActiveState::build(data, &state.cert_verifier) {
                    Ok((config, individual_certs, wildcard_certs, custom_certs)) => {
                        state.dynamic_config.store(Arc::new(config));
                        let _ = config_reload_tx.send(());
                        if let Some(acme_tx) = &acme_tx {
                            let _ = acme_tx
                                .send((individual_certs, wildcard_certs, custom_certs))
                                .await;
                        } else if !custom_certs.is_empty() {
                            let mut active_map = (**state.certificates.load()).clone();
                            active_map.extend(custom_certs);
                            state.certificates.store(Arc::new(active_map));
                        } else if !individual_certs.is_empty() || !wildcard_certs.is_empty() {
                            send_message(
                                &mut stream,
                                SocketResponse::FatalError("Routes require ACME certificates, but ACME provider is disabled".to_string()),
                            )
                            .await
                        }
                        send_message(&mut stream, SocketResponse::Success).await
                    }
                    Err(e) => {
                        send_message(&mut stream, SocketResponse::FatalError(e.to_string())).await
                    }
                }
            }
            SocketMessage::UpdateBans(bans_args) => {
                let exclusions = &state.dynamic_config.load().security.exclusions;
                let mut blocked = Vec::new();
                for addr in &bans_args.add {
                    if exclusions.iter().any(|prefix| prefix.overlaps(addr)) {
                        blocked.push(addr.to_string());
                    }
                }
                if !blocked.is_empty() {
                    send_message(
                        &mut stream,
                        SocketResponse::FatalError(format!(
                            "Cannot ban excluded address(es): {}",
                            blocked.join(", ")
                        )),
                    )
                    .await;
                    continue;
                }
                for addr in &bans_args.remove {
                    match addr {
                        IpPrefix::V4(v4) if v4.prefix_len == 32 => {
                            let _ = hashira_tx.try_send(EbpfEntry::DeleteIpv4(v4.addr));
                        }
                        IpPrefix::V6(v6) if v6.prefix_len == 128 => {
                            let _ = hashira_tx.try_send(EbpfEntry::DeleteIpv6Addr(v6.addr));
                        }
                        _ => {}
                    }
                }
                let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), Vec<String>>>();
                let entry: OfudaEntry = (bans_args, tx).into();
                if let Err(e) = ofuda_tx.send(entry).await {
                    error!("Failed to send entry to ofuda: {e}")
                }
                match rx.await {
                    Ok(Ok(())) => send_message(&mut stream, SocketResponse::Success).await,
                    Ok(Err(err_vec)) => {
                        send_message(&mut stream, SocketResponse::PartialSuccess(err_vec)).await
                    }
                    Err(_) => {
                        send_message(
                            &mut stream,
                            SocketResponse::FatalError(
                                "Ofuda worker crashed or dropped request".to_string(),
                            ),
                        )
                        .await
                    }
                }
            }
            SocketMessage::ListBans { filter, source } => {
                let mut errors = Vec::new();
                let manual = if source != BanSource::Dynamic {
                    match get_ofuda_list(&filter, &state.config.kekkai_path).await {
                        Ok(bans) => Some(bans),
                        Err(e) => {
                            errors.push(format!("Failed to retrieve manual bans: {e}"));
                            None
                        }
                    }
                } else {
                    None
                };
                let dynamic = if source != BanSource::Manual {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    if let Err(e) = hashira_tx.send(EbpfEntry::GetBans(filter, tx)).await {
                        errors.push(format!("Failed to query Hashira worker: {e}"));
                        None
                    } else {
                        match rx.await {
                            Ok(bans) => Some(bans),
                            Err(e) => {
                                errors
                                    .push(format!("Hashira worker dropped response channel: {e}"));
                                None
                            }
                        }
                    }
                } else {
                    None
                };
                if !errors.is_empty() {
                    send_message(&mut stream, SocketResponse::FatalError(errors.join("; "))).await;
                    continue;
                }
                send_message(&mut stream, SocketResponse::ListBans { manual, dynamic }).await;
            }
            SocketMessage::ReloadMihari => {
                if let Some(mihari_notify) = &mihari_notify {
                    mihari_notify.notify_one();
                    send_message(&mut stream, SocketResponse::Success).await;
                }
            }
            SocketMessage::TunnelInit(args) => {
                let active = state.sidecars.load();
                let sidecar_id = args.name.unwrap_or_else(|| {
                    uuid::Uuid::new_v4()
                        .to_string()
                        .parse()
                        .expect("UUID is a valid ShinshiName")
                });
                if active.contains_key(&sidecar_id) {
                    send_message(
                        &mut stream,
                        SocketResponse::FatalError(format!("'{sidecar_id}' already exists")),
                    )
                    .await;
                    continue;
                }
                let builder = biscuit!(
                    r#"
                    sidecar({id});
                    "#,
                    id = sidecar_id.to_string()
                );
                let Some(server) = args.server.or_else(|| state.config.sando_endpoint.clone())
                else {
                    send_message(&mut stream, SocketResponse::FatalError("Server endpoint required: specify with --server <host:port> or set SANDO_ENDPOINT in .env".to_string())).await;
                    continue;
                };
                let token = builder.build(&state.root_keypair)?.to_vec()?;
                let init = SidecarInit {
                    id: sidecar_id,
                    token,
                    fingerprint: state.tunnel_fingerprint.clone(),
                    server: server,
                };
                let command = format!("shinshi start --token {}", init.to_token()?);
                send_message(&mut stream, SocketResponse::TunnelCommand(command)).await
            }
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub enum SocketMessage {
    ReloadConfig(ToriiConfig),
    UpdateBans(BansArgs),
    ListBans { filter: IpFilter, source: BanSource },
    ReloadMihari,
    TunnelInit(TunnelArgs),
}

#[derive(Serialize, Deserialize)]
pub enum SocketResponse {
    Success,
    PartialSuccess(Vec<String>),
    FatalError(String),
    ListBans {
        manual: Option<Vec<IpPrefix>>,
        dynamic: Option<Vec<IpPrefix>>,
    },
    TunnelCommand(String),
}

pub async fn send_socket_message(message: SocketMessage) -> Result<(), Error> {
    let bytes = postcard::to_allocvec(&message)
        .map_err(|e| Error::InvalidCustomSetup(format!("FATAL: Failed to serialize: {e}")))?;
    let mut stream = UnixStream::connect("/run/torii/torii.sock")
        .await
        .map_err(|e| {
            Error::InvalidCustomSetup(format!(
                "FATAL: Failed to connect to socket is daemon running? {e}"
            ))
        })?;
    stream.write_u32(bytes.len() as u32).await.map_err(|e| {
        Error::InvalidCustomSetup(format!("FATAL: Failed to write bytes length {e}"))
    })?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| Error::InvalidCustomSetup(format!("FATAL: Failed to write bytes {e}")))?;
    let accepted = stream.read_u8().await.map_err(|e| {
        Error::InvalidCustomSetup(format!(
            "FATAL: Daemon closed connection without confirming {e}"
        ))
    })?;
    if accepted == 0 {
        return Err(Error::InvalidCustomSetup(
            "FATAL: Daemon rejected the bytes.".to_string(),
        ));
    }
    let response_len = stream.read_u32().await.map_err(|e| {
        Error::InvalidCustomSetup(format!("FATAL: Failed to read response length {e}"))
    })?;
    let mut response_buf = vec![0u8; response_len as usize];
    stream
        .read_exact(&mut response_buf)
        .await
        .map_err(|e| Error::InvalidCustomSetup(format!("FATAL: Failed to read response {e}")))?;
    let response: SocketResponse = postcard::from_bytes(&response_buf)
        .map_err(|e| Error::InvalidCustomSetup(format!("FATAL: Failed to deserialize {e}")))?;
    match response {
        SocketResponse::Success => Ok(()),
        SocketResponse::PartialSuccess(errors) => Err(Error::InvalidCustomSetup(format!(
            "Partial success: The following issues occurred:\n - {}",
            errors.join("\n - ")
        ))),
        SocketResponse::ListBans { manual, dynamic } => {
            if let Some(manual) = manual {
                if manual.is_empty() {
                    println!("There are no active manual bans.");
                } else {
                    println!("Manual Bans (Ofuda):");
                    for ban in &manual {
                        println!("- {ban}");
                    }
                }
            }
            if let Some(dynamic) = dynamic {
                if dynamic.is_empty() {
                    println!("There are no active dynamic bans.");
                } else {
                    println!("Dynamic Bans (Hashira):");
                    for ban in &dynamic {
                        println!("- {ban}");
                    }
                }
            }
            Ok(())
        }
        SocketResponse::TunnelCommand(command) => Ok(println!(
            "Sidecar init generated successfully!\nRun on your backend host:\n\n {command}"
        )),
        SocketResponse::FatalError(err) => {
            Err(Error::InvalidCustomSetup(format!("Daemon Error: {err}")))
        }
    }
}

async fn send_message(stream: &mut UnixStream, message: SocketResponse) {
    if let Ok(bytes) = postcard::to_allocvec(&message) {
        let _ = stream.write_u32(bytes.len() as u32).await;
        let _ = stream.write_all(&bytes).await;
    }
}
