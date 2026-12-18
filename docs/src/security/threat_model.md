# Threat Model

Every environment has a different threat model. Torii defines a baseline threat model built around strict zero trust boundaries and layered mitigation.

---

## 1. Trust Boundaries & Protected Assets

### Assets

- **Upstream Services:** Internal apps shielded behind the gateway edge.
- **TLS Private Keys:** Gateway and remote origin certs.
- **Configuration & Secrets:** `/etc/torii/config.toml` and `.env`.
- **Biscuit Root Keypair:** Ed25519 key minting and verifying user/tunnel tokens.
- **System Resources:** CPU, RAM, and NIC capacity.

### Boundaries

![Torii System Threat Model](../assets/threat_model.png)

## 2. Threats Mitigated

- **Volumetric / SYN / Repeat Offenders:** Kekkai operates in the kernel using XDP to drop floods and malicious traffic. Torii defers TCP accepts and both the edge and sidecar strictly limit active TLS handshakes, backend connections, and slow connections, preventing CPU exhaustion.
- **L7 Abuse & Scanning:** Hashira, a behavioral IDPS, evaluates every request dynamically, and Mihari syncs threat intelligence feeds to protect against known threats.
- **HTTP Request Smuggling & CSRF:** Headers are aggressively scrubbed and evaluated, blocking cross-site mutating requests and enforcing strict hostname route validation.
- **Post-Exploitation / Service Compromise:** Unprivileged service users, exact minimum Linux capabilities, strict service file defaults, and a read-only configuration restrict Torii if compromised.

## Explicit Trade-offs & Limitations

- **Shared IP / CGNAT Collateral Damage:** Pure L3/L4 drops affect everyone behind a shared public IP (residential, campus, CGNAT). Currently, to mitigate this, the exclusions list and unified unbanning exist. An improvement for this is being researched involving efficient fingerprinting.
- **Sidecar Payload Opacity:** Shinshi tunnels are E2EE to Shinshi. Torii lacks complete capability to inspect tunneled HTTP traffic. This is mitigated by streaming metadata regarding requests back to Torii, providing a shared edge for enforcement. The current method of SNI peeking does not support [ECH](https://www.rfc-editor.org/info/rfc9849).
- **Ephemeral Behavior State:** Hashira is ephemeral, meaning restarts or unexpected shutdowns reset its kernel maps. This is by design to avoid stale state, as Torii does not implement time tracking for downtime and to avoid disk write amplification.
- **Device Network:** Kekkai implements bans at the kernel level when running at the driver. This allows Torii to strictly protect the local system services from unwanted network traffic, applying bans system-wide regardless of whether traffic is intended for the reverse proxy.
