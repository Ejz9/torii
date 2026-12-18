# Architecture & Design

Torii, Shinshi, and Kekkai are built using Rust. Work is divided across subsystems by privilege and execution layer. Torii is treated as the central trust authority Shinshi must authenticate with, and distributes the routing configuration. It also runs the ACME, DDNS, and OIDC workers allowing additional functionality. Kekkai is bundled with Torii at build and loaded into the kernel when Torii starts, a requirement to run. Torii and Shinshi share the  same core HTTP forwarding pipeline, and Shinshi acts as a lightweight origin-side reverse proxy.

- [Overview](overview.md)
- [Core reverse proxy engine](proxy_engine.md)
- [QUIC Tunnel](quic_tunnel.md)
- [eBPF & XDP](ebpf_xdp.md)
