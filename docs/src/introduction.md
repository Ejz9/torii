# Introduction

Welcome to the documentation for **Torii**, a high-performance, zero trust edge reverse proxy and end-to-end encrypted QUIC gateway written in async Rust, featuring kernel-level eBPF/XDP mitigation.

## Why Torii?

**Torii** is designed to shift rate-limiting and attack mitigation in-line at the edge as compared to other tools. In the homelab space typically users use fail2ban and CrowdSec. That's not to say it completely absolves the need for these tools. CrowdSec is supported as a [threat-intelligence](./security/threat_model.md) provider. **Torii** is also built using Rust, avoiding many vulnerabilities present in other languages such as buffer-overflow.

## Is Torii right for me?

**Torii** is [high-performance with a small footprint](./benchmarks/proxy_matrix.md) and ships with many [defaults](./architecture/proxy_engine.md) in place for header management and connection management. It is not simply a replacement for existing solutions but a new standard to the minimum of a deployment. Its core focus is being a zero trust reverse proxy protecting upstream services.

## Research Artifacts

- [Capstone Final Report (PDF)](./assets/capstone/Torii_Capstone_Report.pdf)
