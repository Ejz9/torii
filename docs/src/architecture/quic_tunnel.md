# QUIC E2EE Reverse Tunnel (Shinshi)

**Shinshi** is an unprivileged origin sidecar that connects private backend services to Torii over an outbound [QUIC](https://www.rfc-editor.org/info/rfc9000/) tunnel. Because Shinshi initiates an outgoing connection, origin hosts never need open inbound firewall ports or port-forwarding.

---

## 1. Enrollment & Pinned QUIC Transport

- **Enrollment Tokens:** Running `sudo torii tunnel -n <name>` mints a self-contained token with the name, gateway endpoint (default UDP port 10000), an [Ed25519](https://en.wikipedia.org/wiki/EdDSA) [Biscuit](https://www.biscuitsec.org/) identity token, and the SHA-256 fingerprint of Torii's self-signed tunnel certificate.
- **Certificate Pinning:** Shinshi connects outbound over QUIC (`ALPN: torii-tunnel`, 5s client / 10s server keep-alive) and verifies the gateway's exact SHA-256 fingerprint directly, avoiding public CA dependencies for internal tunnels.

## 2. Control Stream Handshake & Origin TLS

- **Authentication & Config Sync:** Over the first bidirectional QUIC stream, the control stream, Shinshi authenticates with its Biscuit token. Once verified against Datalog policy, Torii pushes the sidecar's route map, forbidden paths, and the root public key (if OIDC is enabled), pushing live updates whenever `sudo torii reload` runs.
- **Origin Certificate Management:** If a route specifies local certificate paths (`tls_cert_path` / `tls_key_path`), Shinshi loads them directly. Otherwise, Shinshi generates a P-256 keypair and [CSR](https://en.wikipedia.org/wiki/Certificate_signing_request) locally, requests ACME DNS-01 signing over the control stream from Torii, and caches certificates in `/var/lib/shinshi/certs`.

## 3. E2EE Transparent Routing

- **Zero-Decrypt Forwarding:** On incoming TCP/443 connections, Torii peeks up to 4,096 bytes of the unencrypted TLS [ClientHello](https://www.rfc-editor.org/info/rfc9846/#section-4.2.2) to inspect the SNI hostname (accommodating post-quantum hybrid `X25519MLKEM768` ClientHello sizes). If it matches a registered sidecar route, Torii stops before decrypting, opens a bidirectional QUIC stream, prepends an **18-byte client IP/port header** (preserving the connecting client's real address), and splices the raw encrypted TLS bytes over the tunnel.
- **Origin Termination & Auth:** Shinshi reads the 18-byte client header, terminates TLS locally (so Torii never sees plaintext HTTP payloads or route private keys), enforces forbidden path restrictions, Biscuit RBAC policies, and forwards requests to the backend service.

## 4. L7 Metric Backhaul

- **Edge Enforcement Without Decryption:** Shinshi opens a dedicated unidirectional QUIC stream back to the gateway to report per-request connection events (status code, latency, HTTP method, path).
- **Why this matters:** Even though Torii never holds the route's private keys and cannot decrypt tunneled traffic, Hashira still protects backends and blocks offending IPs at the edge where Torii is deployed with Kekkai.
