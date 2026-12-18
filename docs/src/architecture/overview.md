# Overview

Torii uses a [cargo workspace](https://doc.rust-lang.org/cargo/reference/workspaces.html) to segment the reverse proxy, kernel, and reverse-tunnel code.

| Crate | Execution Space | Role |
| :--- | :--- | :--- |
| **`kekkai`** | Linux Kernel (eBPF/XDP) | Kernel packet inspection and mitigation |
| **`torii`** | Userspace (Async Rust) | HTTP/1.1-HTTP/3 proxy, OIDC, ACME, DDNS |
| **`shinshi`** | Userspace (Async Rust) | Unprivileged E2EE QUIC reverse-tunnel |
| **`keidai`** | Shared Library | Shared types, helpers, and logic |

## High-Level Packet & Request Flow

![Torii System Architecture Overview](../assets/architecture_overview.png)

## Key Architectural Planes

1. **Kernel Data Plane**
    - **XDP Early Drop:** Attaches directly to the network **driver**, falling back to **skb** mode on unsupported interfaces, discarding malicious packets (in driver mode) before the kernel allocates an [sk_buff](https://docs.kernel.org/networking/skbuff.html).
    - **Three-Source Enforcement:**
        - **Hashira (`LruHashMap`):** Ephemeral, high-speed dynamic bans driven by a userspace behavioral IDPS.
        - **Ofuda (`LpmTrie`):** Manual CIDR bans persisted using atomic [mmap](https://man7.org/linux/man-pages/man2/mmap.2.html) files.
        - **Mihari (`LpmTrie`):** Periodic sync with threat-intelligence feeds (e.g. CrowdSec) persisted using atomic mmap files.

    All sources are filtered in userspace against an exclusion list before insertion.

2. **Multi-Core Edge & SNI Routing**
    - **Thread-Per-Socket Scaling:** Binds one TcpListener per logical CPU core using [SO_REUSEPORT](https://man7.org/linux/man-pages/man7/socket.7.html) and [TCP_DEFER_ACCEPT](https://man7.org/linux/man-pages/man7/tcp.7.html) to eliminate accept-queue contention and mitigate half-open stalls before TLS handshakes.
    - **End-to-End Encrypted Tunnels:** On incoming TCP connections, Torii peeks the TLS [ClientHello](https://www.rfc-editor.org/info/rfc9846/#section-4.2.2) SNI without decrypting. If the hostname maps to a registered sidecar, raw encrypted TLS bytes are spliced directly over a [QUIC](https://www.rfc-editor.org/info/rfc9000/) stream to Shinshi, keeping TLS termination at the origin. Torii never has access to private keys, ensuring zero-capability transparent routing.
    - **Memory Efficient Hot Path:** Resolves host/path lookups using a stack-allocated buffer into a [radix tree](https://crates.io/crates/matchit), stores catch-all rewrites up to 62 bytes inline, formats IPv4 `X-Forwarded-For` addresses on the stack, injects static security headers, and uses [Mimalloc](https://crates.io/crates/mimalloc) to reclaim heap pages quickly.

3. **Lock-Free Configuration & Control Plane**
    - **Zero-Downtime Reloads:** Dynamic routes, certificates, and security exclusions are stored in an atomically swappable data structure. Issuing `sudo torii reload` builds and swaps the new routing table without dropping active TCP or QUIC connections.
    - **Unix Control Socket:** Torii CLI commands (`reload`, `bans`, `tunnel`, `reload-threats`) [serialize](https://crates.io/crates/postcard) over `/run/torii/torii.sock` inside an isolated systemd service when utilizing `PrivateTmp`.

4. **Zero Trust Identity & Tunnels**
    - **Stateless Edge Auth:** After OIDC login, Torii issues signed [Ed25519](https://en.wikipedia.org/wiki/EdDSA) [Biscuit](../security/biscuit_auth.md) `http-only` session cookies evaluated locally via Datalog policies, avoiding external database lookups or internal caching while achieving [backend for frontend](https://auth0.com/blog/the-backend-for-frontend-pattern-bff/) authentication.
    - **Outbound Sidecars:** Shinshi initiates an outbound QUIC connection to Torii's Sando worker authenticated by a [Biscuit](../security/biscuit_auth.md) enrollment token and pinned certificate fingerprint, exposing private services with **zero open inbound firewall ports**.

## Foundational Crates

| Crates | Role |
| :--- | :--- |
| **Tokio / Hyper / Axum** | Multi-core async I/O runtime and HTTP/1.1-HTTP/2 routing |
| **Aya** | Pure-Rust eBPF loader, map management, and XDP attachment |
| **Rustls / Quinn** | Memory-safe TLS 1.3 termination and QUIC / HTTP/3 |
| **biscuit-auth** | Stateless Ed25519 capability tokens with Datalog policies |
| **ArcSwap / mimalloc** | Lock-free reloading and low-fragmentation memory allocation |
