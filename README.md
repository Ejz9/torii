# Torii

Torii is an opinionated, identity-aware edge gateway and reverse proxy designed for high throughput, low latency, and zero trust security. Built in async Rust with embedded eBPF/XDP packet mitigation (Kekkai + Hashira), Torii defends against volumetric floods and L7 exhaustion attacks while supporting post-quantum, end-to-end encrypted reverse tunneling (Shinshi) without edge TLS termination and using zero inbound origin ports.

- [Documentation (mdBook)](./docs/src/introduction.md) · [Published Docs](https://torii.ztree.dev)

## Project Status & Support

Torii was originally built as a Master of Science applied research project. While it is functional and actively maintained, **public contributions via Pull Requests and Issues are currently closed.**

- **Found a Bug, Questions, or Feedback?** Please open a thread in [GitHub Discussions](https://github.com/Ejz9/torii/discussions).
- [Capstone Report (PDF)](./docs/src/assets/capstone/Torii_Capstone_Report.pdf)

## Cargo Workspace Guide

- **[鳥居 Torii](./torii):** Edge gateway daemon (Hashira, Ofuda, Mihari, Sando, Temizuya)
- **[神使 Shinshi](./shinshi):** Origin reverse-tunnel sidecar (Miko)
- **[結界 Kekkai](./kekkai):** Aya eBPF/XDP kernel program
- **[境内 Keidai](./keidai):** Shared internal primitives

## Features

- **High-Performance Async Rust:** Shared-state multi-threaded listener and routing pipeline with per-listener TLS handshake and upstream concurrency limits ([Proxy Core](./docs/src/architecture/proxy_engine.md)).
- **eBPF/XDP Kernel Shielding:** Behavioral L7 IDPS (**Hashira**), persistent manual CIDR bans (**Ofuda**), and threat-intelligence sync (**Mihari**) dropping malicious traffic directly at the NIC driver via **Kekkai** ([eBPF & XDP Shield](./docs/src/architecture/ebpf_xdp.md)).
- **Extreme Efficiency:** mimalloc global allocation and a stack-buffered radix routing pipeline delivering high throughput with ultra-low latency ([Benchmarks](./docs/src/benchmarks/proxy_matrix.md)).
- **Zero Trust E2EE QUIC Tunneling:** Expose private backends behind NATs or firewalls with zero inbound ports open via **Shinshi** ([QUIC Reverse Tunnel](./docs/src/architecture/quic_tunnel.md)).
- **Modern Protocol Engine:** Native HTTP/1.1, HTTP/2, and HTTP/3 support with strict hop-by-hop header stripping and anti-smuggling enforcement ([RFC Compliance](./docs/src/security/rfc_compliance.md)).
- **Native OIDC & RBAC:** Protect routes via Backend-for-Frontend OIDC login and stateless Biscuit session tokens evaluated with Datalog policies ([Biscuit Auth](./docs/src/security/biscuit_auth.md)).
- **Automatic TLS & DDNS:** Built-in ACME DNS-01 certificate management and dynamic DNS record synchronization.
- **Hot-Reloadable Single Configuration:** Atomically update routes, exclusions, and sidecars without dropping active connections.

## Getting Started

### Prerequisites

- Linux Kernel **5.15+ LTS** (or **5.4+** with `CONFIG_DEBUG_INFO_BTF=y`; validated on Linux 7.0) for Torii
- Standard unprivileged Linux for Shinshi

See [Prerequisites](./docs/src/getting-started/prerequisites.md) for memory, CPU, and kernel capabilities.

### Installation

- **Automated Installer Script:**

  ```bash
  curl -fsSL https://raw.githubusercontent.com/Ejz9/torii/main/install/install.sh | sudo bash -s -- torii
  ```

- **Pre-Compiled Binaries:** Download `torii-linux-x86_64`, `shinshi-linux-x86_64`, or `shinshi-linux-aarch64` from [GitHub Releases](https://github.com/Ejz9/torii/releases).
- **From Source:** First install [Rust](https://www.rust-lang.org/tools/install), then:

  ```bash
  rustup toolchain install nightly
  rustup component add rust-src --toolchain nightly
  cargo install bpf-linker
  cargo build --release
  ```

See [Installation](./docs/src/getting-started/installation.md) and [Quickstart](./docs/src/getting-started/quickstart.md) for hardening and Shinshi enrollment.

### Configuration

A starter configuration template is included at [install/config.toml](./install/config.toml) and deployed to `/etc/torii/config.toml`. Reference [Quickstart](./docs/src/getting-started/quickstart.md) for route and sidecar examples.

Define a route in `/etc/torii/config.toml`:

```toml
[routes."app.example.com"]
upstream = "http://127.0.0.1:3000"
public_bypass = false
```
Reload the configuration:

```bash
sudo torii reload
```

## Security

- **Vulnerability Reporting:** [Report a Security Advisory](https://github.com/Ejz9/torii/security/advisories/new)
- **Overview & Threat Model:** [Security Documentation Overview](./docs/src/security/README.md) & [Threat Model](./docs/src/security/threat_model.md)
- **RFC Compliance:** [RFC Compliance](./docs/src/security/rfc_compliance.md)

## License

[Apache License 2.0](./LICENSE)
