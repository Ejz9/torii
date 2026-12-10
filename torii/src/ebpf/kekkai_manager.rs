use std::{
    fmt::Display,
    fs::File,
    io::Write,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    str::FromStr,
    sync::Arc,
};

use keidai::ConnectionEvent;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::{
    ebpf::{
        hashira::{self, EbpfEntry},
        metrics, mihari,
        ofuda::{self, OfudaEntry},
    },
    error::Error,
    state::AppState,
};

#[repr(C)]
#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    IntoBytes,
    FromBytes,
    Immutable,
    KnownLayout,
    Ord,
    PartialOrd,
    Serialize,
    Deserialize,
)]
pub struct Ipv4Prefix {
    pub prefix_len: u32,
    pub addr: u32,
}

#[repr(C)]
#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    IntoBytes,
    FromBytes,
    Immutable,
    KnownLayout,
    Ord,
    PartialOrd,
    Serialize,
    Deserialize,
)]
pub struct Ipv6Prefix {
    pub prefix_len: u32,
    pub addr: [u8; 16],
}

impl Ipv4Prefix {
    pub fn ip(&self) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(self.addr))
    }
    pub fn lpm_key(&self) -> aya::maps::lpm_trie::Key<u32> {
        aya::maps::lpm_trie::Key::new(self.prefix_len, self.addr.to_be())
    }
}

impl Ipv6Prefix {
    pub fn ip(&self) -> std::net::IpAddr {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(self.addr))
    }
    pub fn lpm_key(&self) -> aya::maps::lpm_trie::Key<[u8; 16]> {
        aya::maps::lpm_trie::Key::new(self.prefix_len, self.addr)
    }
}

impl Display for Ipv4Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.addr), self.prefix_len)
    }
}

impl Display for Ipv6Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv6Addr::from(self.addr), self.prefix_len)
    }
}

impl FromStr for Ipv4Prefix {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((addr, prefix_len)) = s.split_once('/') {
            let prefix_len = prefix_len.parse::<u32>()?;
            let addr = addr.parse::<Ipv4Addr>()?;
            if prefix_len > 32 || prefix_len < 8 {
                return Err(Error::InvalidPrefix(format!(
                    "{s} (IPv4 prefix length must be /8 to /32)"
                )));
            }
            let raw = u32::from(addr);
            let mask = !0u32 << (32 - prefix_len);
            if raw & !mask != 0 {
                return Err(Error::InvalidPrefix(format!(
                    "{s} (host bits must be zero; did you mean {}/{prefix_len}?)",
                    Ipv4Addr::from(raw & mask)
                )));
            }
            return Ok(Self {
                prefix_len,
                addr: addr.into(),
            });
        }
        if let Some(addr) = s.parse::<Ipv4Addr>().ok() {
            return Ok(Self {
                prefix_len: 32,
                addr: addr.into(),
            });
        }
        Err(Error::InvalidPrefix(s.to_string()))
    }
}

impl FromStr for Ipv6Prefix {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((addr, prefix_len)) = s.split_once('/') {
            let prefix_len = prefix_len.parse::<u32>()?;
            let addr = addr.parse::<Ipv6Addr>()?;
            if prefix_len > 128 || prefix_len < 19 {
                return Err(Error::InvalidPrefix(format!(
                    "{s} (IPv6 prefix length must be /19 to /128)"
                )));
            }
            let raw = u128::from(addr);
            let mask = !0u128 << (128 - prefix_len);
            if raw & !mask != 0 {
                return Err(Error::InvalidPrefix(format!(
                    "{s} (host bits must be zero; did you mean {}/{prefix_len}?)",
                    Ipv6Addr::from(raw & mask)
                )));
            }
            return Ok(Self {
                prefix_len,
                addr: addr.octets(),
            });
        }
        if let Some(addr) = s.parse::<Ipv6Addr>().ok() {
            return Ok(Self {
                prefix_len: 128,
                addr: addr.octets(),
            });
        }
        Err(Error::InvalidPrefix(s.to_string()))
    }
}

// SAFETY: Both structs have `#[repr(C)]` and zerocopy traits. Invalid ordering, patterns, or padding do not occur.
unsafe impl aya::Pod for Ipv4Prefix {}
unsafe impl aya::Pod for Ipv6Prefix {}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum IpPrefix {
    V4(Ipv4Prefix),
    V6(Ipv6Prefix),
}

impl IpPrefix {
    pub fn contains(&self, ip: &std::net::IpAddr) -> bool {
        match (self, ip) {
            (IpPrefix::V4(prefix), std::net::IpAddr::V4(ipv4)) => {
                let mask = if prefix.prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix.prefix_len)
                };
                (u32::from(*ipv4) & mask) == (prefix.addr & mask)
            }
            (IpPrefix::V6(prefix), std::net::IpAddr::V6(ipv6)) => {
                let ip_octets = ipv6.octets();
                let full_bytes = (prefix.prefix_len / 8) as usize;
                let remainder_bits = prefix.prefix_len % 8;
                if ip_octets[..full_bytes] != prefix.addr[..full_bytes] {
                    return false;
                }
                if remainder_bits > 0 {
                    let mask = !0u8 << (8 - remainder_bits);
                    if (ip_octets[full_bytes] & mask) != (prefix.addr[full_bytes] & mask) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }
    pub fn ip(&self) -> std::net::IpAddr {
        match self {
            IpPrefix::V4(v4) => v4.ip(),
            IpPrefix::V6(v6) => v6.ip(),
        }
    }
    pub fn overlaps(&self, other: &IpPrefix) -> bool {
        self.contains(&other.ip()) || other.contains(&self.ip())
    }
}

impl Display for IpPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpPrefix::V4(v4) => write!(f, "{}", v4),
            IpPrefix::V6(v6) => write!(f, "{}", v6),
        }
    }
}

impl FromStr for IpPrefix {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(v4) = s.parse::<Ipv4Prefix>() {
            return Ok(IpPrefix::V4(v4));
        }
        if let Ok(v6) = s.parse::<Ipv6Prefix>() {
            return Ok(IpPrefix::V6(v6));
        }
        Err(Error::InvalidPrefix(s.to_string()))
    }
}

#[macro_export]
macro_rules! insert_single {
    ($map:expr, $count:expr, $limit:expr, $item:expr, $dropped:expr, $map_name:expr) => {
        if $count >= $limit {
            $dropped += 1;
        } else {
            let key = $item.lpm_key();
            if let Err(e) = $map.insert(&key, 1, 0) {
                error!("Failed to insert prefix into {}: {e}", $map_name);
            } else {
                $count += 1;
            }
        }
    };
}

#[macro_export]
macro_rules! delete_single {
    ($map:expr, $item:expr, $map_name:expr) => {{
        let key = $item.lpm_key();
        let mut deleted = false;
        if let Err(e) = $map.remove(&key) {
            if let aya::maps::MapError::SyscallError(sys_error) = &e
                && sys_error.io_error.raw_os_error() == Some(libc::ENOENT)
            {
                tracing::debug!("Entry {} not present in {}", $item, $map_name)
            } else {
                error!(
                    "CRITICAL: Failed to remove IP from {} for abnormal reason: {e}",
                    $map_name
                );
            }
        } else {
            deleted = true;
        }
        deleted
    }};
    ($map:expr, $count:expr, $item:expr, $map_name:expr) => {
        if crate::delete_single!($map, $item, $map_name) {
            $count = $count.saturating_sub(1);
        }
    };
}

#[macro_export]
macro_rules! insert_bulk {
    ($map:expr, $count:expr, $limit:expr, $items:expr, $map_name:expr) => {
        let mut dropped = 0;
        for item in $items {
            crate::insert_single!($map, $count, $limit, item, dropped, $map_name);
        }
        if dropped > 0 {
            error!(
                "FIREWALL DEGRADED: {} capacity reached! {} prefixes dropped.",
                $map_name, dropped
            );
        }
    };
    ($map:expr, $count:expr, $limit:expr, $items:expr, $map_name:expr, $vec:expr) => {
        let mut dropped = 0;
        for item in $items {
            let old_count = $count;
            crate::insert_single!($map, $count, $limit, item, dropped, $map_name);
            if $count > old_count {
                $vec.push(*item);
            }
        }
        if dropped > 0 {
            error!(
                "FIREWALL DEGRADED: {} capacity reached! {} prefixes dropped.",
                $map_name, dropped
            );
        }
    };
}

#[macro_export]
macro_rules! populate_map_from_disk {
    ($map:expr, $path:expr, $prefix_type:ty, $limit:expr, $map_name:expr, count => $count:expr) => {{
        use anyhow::Context;
        let task = tokio::task::spawn_blocking(move || {
            let mut file = None;
            let mut current_count = $count;

            if let Ok(mmap) = crate::ebpf::kekkai_manager::load_sets_from_disk(&$path) {
                if let Ok(prefixes) = <[$prefix_type]>::ref_from_bytes(&mmap) {
                    tracing::info!("Using existing {} blocklist", $map_name);
                    crate::insert_bulk!($map, current_count, $limit, prefixes, $map_name);
                }
                file = Some(mmap);
            }
            ($map, file, current_count)
        })
        .await;
        task.context(concat!("Boot task panicked for ", $map_name))
    }};
    ($map:expr, $path:expr, $prefix_type:ty, $limit:expr, $map_name:expr, vec => $list:expr) => {{
        use anyhow::Context;
        let task = tokio::task::spawn_blocking(move || {
            let mut current_count = 0;
            let mut working_vec = $list;

            if let Ok(mmap) = crate::ebpf::kekkai_manager::load_sets_from_disk(&$path) {
                if let Ok(prefixes) = <[$prefix_type]>::ref_from_bytes(&mmap) {
                    tracing::info!("Using existing {} blocklist", $map_name);
                    crate::insert_bulk!(
                        $map,
                        current_count,
                        $limit,
                        prefixes,
                        $map_name,
                        working_vec
                    );
                }
            }
            ($map, working_vec)
        })
        .await;
        task.context(concat!("Boot task panicked for ", $map_name))
    }};
}

#[macro_export]
macro_rules! sync_map_to_disk {
    ($map:expr, $path:expr, $prefix_type:ty, $incoming:expr, $limit:expr, $map_name:expr, $mmap_opt:expr, $count:expr) => {{
        use anyhow::Context;
        let mut current_count = $count;
        let old_mmap = $mmap_opt.take();
        let task = tokio::task::spawn_blocking(move || {
            let slice: &[$prefix_type] = old_mmap
                .as_ref()
                .and_then(|m| <[$prefix_type]>::ref_from_bytes(m).ok())
                .unwrap_or(&[]);
            crate::sync_diff!(slice, $incoming, $map, current_count, $limit, $map_name);
            let mut mmap = None;
            if let Err(e) = save_sets_to_disk(&$incoming, &$path) {
                tracing::error!("Failed to save {} blocklist: {e}", $map_name);
            } else {
                mmap = load_sets_from_disk($path)
                    .inspect_err(|e| tracing::error!("Failed to load {} blocklist: {e}", $map_name))
                    .ok();
            }
            ($map, mmap, current_count)
        })
        .await;
        task.context(concat!("Sync task panciked at ", $map_name))
    }};
}

pub fn save_sets_to_disk<T: IntoBytes + Immutable, P: AsRef<Path>>(
    slice: &[T],
    path: P,
) -> Result<(), Error> {
    let path = path.as_ref();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Err(e) = std::fs::create_dir_all(parent) {
        error!("Failed to create parent directory: {e}");
    }
    let mut file = tempfile::Builder::new()
        .prefix(".torii_tmp_")
        .tempfile_in(parent)?;
    file.write_all(slice.as_bytes())?;
    file.persist(path)?;
    Ok(())
}

pub fn load_sets_from_disk<P: AsRef<Path>>(path: P) -> Result<Mmap, Error> {
    let file = File::open(path)?;
    // SAFETY: The target file resides by default in /var/lib/torii/ inside Torii's private dynamic data directory and is written atomically via temporary files before renaming.
    // No concurrent processes modify or truncate this file while mapped.
    Ok(unsafe { Mmap::map(&file)? })
}

pub async fn run(
    state: Arc<AppState>,
    ofuda_rx: tokio::sync::mpsc::Receiver<OfudaEntry>,
    mihari_notify: Option<Arc<tokio::sync::Notify>>,
    hashira_tx: tokio::sync::mpsc::Sender<EbpfEntry>,
    hashira_rx: tokio::sync::mpsc::Receiver<EbpfEntry>,
    event_rx: flume::Receiver<ConnectionEvent>,
    interface: String,
    cancel_token: CancellationToken,
) -> anyhow::Result<()> {
    use aya::maps::{HashMap, PerCpuArray, lpm_trie::LpmTrie};
    let mut child_workers: JoinSet<anyhow::Result<()>> = JoinSet::new();
    info!("Kekkai initalizing on {}...", interface);
    let Ok(mut ebpf_guard) = init_ebpf(&interface).await else {
        error!("FATAL: Failed to initialize eBPF");
        std::process::exit(1);
    };
    let Some(blocklist_v4_raw) = ebpf_guard.take_map("BLOCKLIST_V4") else {
        error!("FATAL: Failed to initialize eBPF map BLOCKLIST_V4 from kekkai");
        std::process::exit(1);
    };
    let Ok(blocklist_v4) = HashMap::<_, u32, u8>::try_from(blocklist_v4_raw) else {
        error!("FATAL: Failed to extract eBPF map BLOCKLIST_V4 from memory");
        std::process::exit(1);
    };
    let Some(blocklist_v6_raw) = ebpf_guard.take_map("BLOCKLIST_V6") else {
        error!("FATAL: Failed to initialize eBPF map BLOCKLIST_V6 from kekkai");
        std::process::exit(1);
    };
    let Ok(blocklist_v6) = HashMap::<_, [u8; 16], u8>::try_from(blocklist_v6_raw) else {
        error!("FATAL: Failed to extract eBPF map BLOCKLIST_V6 from memory");
        std::process::exit(1);
    };
    let Some(blocklist_v4_prefix_raw) = ebpf_guard.take_map("BLOCKLIST_V4_PREFIX") else {
        error!("FATAL: Failed to initialize eBPF map BLOCKLIST_V4_PREFIX from kekkai");
        std::process::exit(1);
    };
    let Ok(blocklist_v4_prefix) = LpmTrie::<_, u32, u8>::try_from(blocklist_v4_prefix_raw) else {
        error!("FATAL: Failed to extract eBPF map BLOCKLIST_V4_PREFIX from memory");
        std::process::exit(1);
    };
    let Some(blocklist_v6_prefix_raw) = ebpf_guard.take_map("BLOCKLIST_V6_PREFIX") else {
        error!("FATAL: Failed to initialize eBPF map BLOCKLIST_V6_PREFIX from kekkai");
        std::process::exit(1);
    };
    let Ok(blocklist_v6_prefix) = LpmTrie::<_, [u8; 16], u8>::try_from(blocklist_v6_prefix_raw)
    else {
        error!("FATAL: Failed to extract eBPF map BLOCKLIST_V6_PREFIX from memory");
        std::process::exit(1);
    };
    let Some(mihari_v4_raw) = ebpf_guard.take_map("MIHARI_V4") else {
        error!("FATAL: Failed to initialize eBPF map CROWDSEC_V4 from kekkai");
        std::process::exit(1);
    };
    let Ok(mihari_v4) = LpmTrie::<_, u32, u8>::try_from(mihari_v4_raw) else {
        error!("FATAL: Failed to extract eBPF map CROWDSEC_V4 from memory");
        std::process::exit(1);
    };
    let Some(mihari_v6_raw) = ebpf_guard.take_map("MIHARI_V6") else {
        error!("FATAL: Failed to initialize eBPF map CROWDSEC_V6 from kekkai");
        std::process::exit(1);
    };
    let Ok(mihari_v6) = LpmTrie::<_, [u8; 16], u8>::try_from(mihari_v6_raw) else {
        error!("FATAL: Failed to extract eBPF map CROWDSEC_V6 from memory");
        std::process::exit(1);
    };
    let Some(metrics_raw) = ebpf_guard.take_map("METRICS") else {
        error!("FATAL: Failed to initialize eBPF map METRICS from kekkai");
        std::process::exit(1);
    };
    let Ok(metrics) = PerCpuArray::<_, u64>::try_from(metrics_raw) else {
        error!("FATAL: Failed to extract eBPF map METRICS from memory");
        std::process::exit(1);
    };
    if state.config.ebpf_metrics {
        child_workers.spawn(metrics::run(metrics, cancel_token.clone()));
    }
    child_workers.spawn(hashira::run(
        Arc::clone(&state.dynamic_config),
        blocklist_v4,
        blocklist_v6,
        hashira_tx,
        hashira_rx,
        event_rx,
        cancel_token.clone(),
    ));
    child_workers.spawn(ofuda::run(
        ofuda_rx,
        blocklist_v4_prefix,
        blocklist_v6_prefix,
        state.config.kekkai_path.clone(),
        cancel_token.clone(),
    ));
    if let (Some(mihari_provider), Some(mihari_notify)) =
        (&state.config.mihari_provider, mihari_notify)
    {
        child_workers.spawn(mihari::run(
            Arc::clone(&state.dynamic_config),
            mihari_provider.clone(),
            state.config.mihari_interval,
            state.config.kekkai_path.clone(),
            mihari_v4,
            mihari_v6,
            mihari_notify,
            cancel_token.clone(),
        ));
    }
    cancel_token.cancelled().await;
    info!("Kekkai manager recieved shutdown signal. Waiting for child workers...");
    while let Some(res) = child_workers.join_next().await {
        if let Err(e) = res {
            error!("A child worker panciked during shutdown {e}");
        }
    }
    info!("Kekkai completed shutdown. Detaching eBPF program...");
    Ok(())
}

async fn init_ebpf(iface: &str) -> anyhow::Result<aya::Ebpf> {
    use anyhow::Context as _;
    use aya::programs::{Xdp, XdpMode};
    use log::{debug, warn};

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `rlim` is a valid struct on the stack with RLIM_INFINITY values.
    // `setrlimit` is a standard POSIX syscall to allow eBPF map memory allocation.
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/kekkai"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            #[expect(deprecated)]
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let Ok(mut guard) = logger.readable_mut().await else {
                        log::error!("ebpf logger dropped");
                        break;
                    };
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let program: &mut Xdp = ebpf
        .program_mut("kekkai")
        .context("FATAL: Failed to find named program inside the compiled eBPF ELF file")?
        .try_into()?;
    program.load()?;
    if let Err(e) = program.attach(iface, XdpMode::Driver) {
        warn!(
            "Native XDP driver mode not supported on {iface}: {e}. Falling back to generic SKB mode..."
        );
        program
            .attach(iface, XdpMode::Skb)
            .context("Failed to attach XDP in SKB mode")?;
    }

    log::info!("Kekkai eBPF successfully attached to {}", iface);
    Ok(ebpf)
}
