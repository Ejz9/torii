# eBPF & XDP Shield (Kekkai)

**Kekkai** is Torii's kernel-space packet filter written in Rust without the standard library using [Aya](https://aya-rs.dev). It is compiled to [bpfel-unknown-none](https://crates.io/crates/bpf-linker) bytecode at build time via aya-build and embedded directly into Torii.

At startup, Torii [raises the kernel memory limit](https://man7.org/linux/man-pages/man2/getrlimit.2.html) for Kekkai, loads the eBPF program, and attaches it to the network interface configured in the environment file. Kekkai will attempt to inject in **driver** mode working before the kernel allocates [sk_buff](https://docs.kernel.org/networking/skbuff.html) and automatically fallback to **skb** mode if the NIC lacks native support.

---

## 1. Kernel Packet Pipeline

For every incoming ethernet frame, Kekkai executes inside the driver hook before TCP/IP socket processing:

1. **Verifier-Safe Bounds Checking:** To run code in the kernel, specifically eBPF space, Kekkai must ensure strict bounds and termination. Kekkai reads headers using a pointer verifying packet bounds on every pointer cast to satisfy the Linux eBPF verifier.
2. **Protocol Dispatch:** Every header type is inspected:
    - **IPv4 / IPv6:** The source IP address is extracted.
    - **Non-IP Traffic (e.g. ARP):** Immediately passed.
3. **Short-Circuit Blocklist Lookup:**
    - **Fast:** IPs are checked against dynamic blocklists from Hashira.
    - **Slower Fallback:** If not matched, the source IP is checked against [CIDR](https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing) prefix tries from Ofuda and Mihari.
4. **Verdict & Per-CPU Metrics:**
    - **Match:** If an IP is matched, the drop counter of logical CPU processing the packet is incremented and traffic dropped. When in **driver** mode the RX ring buffer descriptor is immediately recycled without allocating an [sk_buff](https://docs.kernel.org/networking/skbuff.html).
    - **Clean:** If an IP is **not** matched, the pass counter of the logical CPU processing the packet is incremented and traffic is processed normally.

> [!NOTE]
> Kekkai intentionally stops parsing at L3 (IP headers). This minimizes kernel verifier complexity and guarantees deterministic packet handling, behavioral inspection conducted by Hashira in the userspace.

## 2. BPF Map Architecture

Kekkai pre-allocates seven BPF maps divided across three enforcement sources and lockless metrics:

| Map Name | BPF Type | Max Entries | Lookup Complexity | Managed By |
| :--- | :--- | :--- | :--- | :--- |
| `BLOCKLIST_V4` | `LruHashMap<u32, u8>` | 125,000 | O(1) expected | **Hashira** (Dynamic) |
| `BLOCKLIST_V6` | `LruHashMap<[u8; 16], u8>` | 125,000 | O(1) expected | **Hashira** (Dynamic) |
| `BLOCKLIST_V4_PREFIX` | `LpmTrie<u32, u8>` | 125,000 | O(w) bounded (w <= 32) | **Ofuda** (Manual) |
| `BLOCKLIST_V6_PREFIX` | `LpmTrie<[u8; 16], u8>` | 125,000 | O(w) bounded (w <= 128) | **Ofuda** (Manual) |
| `MIHARI_V4` | `LpmTrie<u32, u8>` | 250,000 | O(w) bounded (w <= 32) | **Mihari** (Threat Intelligence) |
| `MIHARI_V6` | `LpmTrie<[u8; 16], u8>` | 250,000 | O(w) bounded (w <= 128) | **Mihari** (Threat Intelligence) |
| `METRICS` | `PerCpuArray<u64>` | 2 | O(1) lockless | **Kekkai / metrics** |

- **Why LruHashMap for Hashira?** Dynamic bans target individual offending IPs; if a volumetric botnet fills all 125,000 slots, the kernel automatically evicts the least-recently-used IP instead of failing new inserts.
- **Why LpmTrie for Ofuda & Mihari?** CIDR allows defining ranges of IPs with subnet notation. An [LpmTrie](https://docs.kernel.org/bpf/map_lpm_trie.html) walks IP addresses bit-by-bit like a tree path, matching the most specific CIDR prefix without expanding ranges into individual entries.
- **Why PerCpuArray for Metrics?** Each CPU core writes to its own independent array slot for packets passed and dropped, eliminating atomic lock contention and cross-core cache-line bouncing. When `EBPF_METRICS=true` is set in the configuration, the userspace metrics worker sums all cores periodically.

## 3. Userspace Components

### Hashira (Ephemeral Behavioral IDPS)

Hashira evaluates connection events emitted by the Temizuya middleware, TLS/SNI timeout events from listeners, and events from Sando (tunnel listener).

1. **Exclusion & Loopback Guard:** Skips loopback addresses and any IP matching exclusions defined in the config before tracking velocity or strikes.
2. **Request Scoring:**
    - **Request Velocity:** Exceeding `ebpf_velocity_threshold` (default 150) requests in a 1-second window adds a full `ebpf_strike_threshold` (default 10) dropping future packets.
    - **Path Matching:** Torii scans request paths against `forbidden_paths` in the configuration (e.g., `../`, `/.env`) adding a full threshold dropping future packets.
    - **Slowloris / Latency:** 408 or 504 responses exceeding 5,000 ms add 5 strikes.
    - **HTTP Status Errors:** 400/401/403 add 2 strikes; 404/405/408/500/502/503 add 1 strike.
    - **Suspicious Methods:** [Trace](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/TRACE), [track](https://techcommunity.microsoft.com/blog/iis-support-blog/http-track-and-trace-verbs/784482), or non-standard HTTP methods add 10 strikes.
3. **Burst Window & Exponential Lockout:** Strikes feed into a per-IP [GCRA rate-limiter](https://crates.io/crates/governor). Exceeding the threshold triggers a ban inserting the source IP into its respective IPv4 or IPv6 map in Hashira. An [in-memory cache](https://crates.io/crates/moka) tracks bans over 24-hours exponentially increasing them by `ebpf_lockout_duration_secs` (default 300) times two to the power of the number of offenses in 24-hours up to 10. The cache auto-evicts entries triggering ban removal when timeouts expire.
4. **Process-Lifecycle Scope:** Dynamic bans are intentionally ephemeral and cleared on restarts to avoid stale offline lockouts and disk write amplification.

### Ofuda (Persistent Manual CIDR Management)

- Handles `torii bans -a`, `-r`, and `-l` requests for Ofuda IPv4 and IPv6 blocklists.
- Insertions using `torii bans -a` are rejected at the socket if matching an IP defined in the exclusion list.
- Persists entries and loads them on startup [immediately](https://crates.io/crates/memmap2) with [zero additional allocation](https://crates.io/crates/zerocopy). Updates during runtime use an atomic write-and-rename process.

### Mihari (Threat Intelligence Sync)

- Polls the configured threat feed defined in the environment file (e.g., CrowdSec LAPI) every `MIHARI_INTERVAL` seconds (default 86400), or on demand via `sudo torii reload-threats`.
- Incoming IPs or CIDR ranges are filtered against the exclusions list before insertion into the Mihari IPv4 and IPv6 maps.
- A sorted two-pointer diff is run against the current [memory-mapped](https://crates.io/crates/memmap2) files so only unique changes are added and removed limiting [syscalls](https://man7.org/linux/man-pages/man2/syscall.2.html).

> [!NOTE]
> Entry removals `torii bans -r` are sent to both Ofuda and Hashira.
> Ofuda and Mihari both use the same logic for saving and loading.
