# Empirical Benchmarks

Torii and Shinshi are evaluated on bare-metal Dual 25GbE hardware against [HAProxy](https://www.haproxy.org/) and [Nginx](https://nginx.org/), and [Fast Reverse Proxy (FRP)](https://github.com/fatedier/frp) and [Rathole](https://github.com/rathole-org/rathole) respectively across four benchmark suites covering baseline reverse proxy scaling, constrained-host saturation, volumetric L3/L4 flood resilience, and E2EE QUIC reverse tunneling.

For an additional breakdown refer to the [Capstone Final Report (PDF)](../assets/capstone/Torii_Capstone_Report.pdf). The exact [datasheet results](https://docs.google.com/spreadsheets/d/e/2PACX-1vRgO3pzgpM6Ks9F4g-cmtwqQ8oqDcsOA-AD3CTrHtIM1A5DMINQszpJbH38kb9zQh96os-QhYrlaU8C/pubhtml) are available via Google Sheets, and [testbed scripts](https://github.com/Ejz9/torii-research) *(coming soon)* can be found on GitHub.

---

## Highlights

- **Clean Reverse Proxy (12C / 2C):** Peaks at 186,051 HTTP/1.1 RPS (C=50) and sustains 135,885 H1 / 131,683 H2 RPS at C=10,000 with zero errors (583.3 MB H1 RSS); holds 34,488 H2 RPS on 2 logical cores (C=10,000, 0 failures) and 158,856 HTTP/3 RPS (104.7 MB RSS).
- **Volumetric Defense (Kekkai XDP_DRV):** Sustains 158,466 RPS under an ~8.9 Mpps UDP flood (266.4M drops) and 90,262 RPS under a ~4.0 Mpps TCP SYN flood (120.0M drops) — 4.7× XDP-bypassed goodput and 1.8× HAProxy, cutting SoftIRQ CPU from 82.7% → 48.9%.
- **E2EE Reverse Tunnel (Shinshi):** Leads HTTP/1.1 (56,174 RPS peak; 32,314 RPS at C=10,000, 2× FRP/Rathole) and HTTP/2 (74,402 RPS peak at C=100), with 2.2× lower client RSS than Rathole (727.9 MB vs. 1,583.1 MB) and 0 plaintext HTTP/HTML matches on the wire.
- **Security & Identity Verification:** Live Hashira → Kekkai auto-ban dynamically promotes to `BLOCKLIST_V4` while clean traffic stays HTTP 200, and OIDC/Biscuit middleware passed RBAC, CSRF, tamper, and expiry assertions.

---

- [Testbed Methodology](methodology.md)
- [Master Multi-Proxy Matrix](proxy_matrix.md)
- [Reverse Tunnel Matrix](tunnel_matrix.md)
- [SYN Flood Attack Resilience](attack_resilience.md)
