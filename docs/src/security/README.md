# Security & RFC Compliance

Torii is composed of a multi-layer architecture utilizing defense-in-depth.

---

- **Kernel Edge:** Kekkai operates in the kernel discarding packet floods and blacklisted traffic at the NIC driver before the userspace sees them.
- **OS Hardening:** Following the recommended setup, Torii and Shinshi use service accounts, have restricted capabilities, use a private tmp space, and are isolated from modifying the configuration.
- **Protocol Hygiene:** HTTP hop-by-hop headers are scrubbed, security headers are strictly evaluated, and semaphores enforce per-route concurrency limits.
- **Zero Trust Identity:** Stateless capability tokens are verified at the edge and tunnel middleware.

> [!TIP]
> Found a vulnerability? [Report it](https://github.com/Ejz9/torii/security/advisories/new)!
