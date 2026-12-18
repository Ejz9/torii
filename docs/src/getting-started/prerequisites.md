# Prerequisites

Torii, Shinshi, and Kekkai each have different operational requirements.

---

## Linux Kernel Compatibility

- **Tested & Validated:** Linux 7.x+ (Ubuntu 26.04+)
- **Target Kernel Baseline:** Linux 5.15+ LTS (or 5.4+ with `CONFIG_DEBUG_INFO_BTF=y`)
- **Required Subsystems:**
  - `CONFIG_DEBUG_INFO_BTF=y` (Kernel BTF support, verified via `/sys/kernel/btf/vmlinux`)
  - **eBPF Map Support:** LpmTrie (4.11+), LruHashMap (4.10+), and PerCpuArray (4.6+)
  - XDP Driver or Generic SKB mode
  - Aya (5.4+)

## Processor & Architecture

| Parameter | Torii Gateway | Shinshi Sidecar |
| :--- | :--- | :--- |
| **Architecture** | **x86_64 (AMD64)** | **x86_64, aarch64 (ARM64)** |
| **Minimum Cores** | 2 Physical Cores | 1 vCPU / Core |
| **Recommended Cores** | 4+ Cores | 2 Cores |

> [!NOTE]
> While Rust and Aya technically support `aarch64`, Torii is officially validated on `x86_64`. ARM64 deployment is currently considered experimental due to varying native driver XDP support on ARM network interfaces.

## Memory

Application memory is composed of fixed in-kernel mitigation tables and userspace connection state, scaling with concurrency and protocol. All userspace metrics reflect Resident Set Size (RSS), the actual physical RAM occupied by the process.

### Kernel Memory Footprint

Kekkai operates directly in the Linux kernel space via eBPF. Memory is pre-allocated upon driver attachment to guarantee O(1) packet lookups or worst case O(w) lookups under a line-rate volumetric attack:

| Structure | BPF Map Type | Allocation | Notes |
| :--- | :--- | :--- | :--- |
| **IPv4 / IPv6 Blocklists** | `LruHashMap` | ~20MB | ~10MB (v4) and (v6) pre-allocated at startup |
| **Packet Pass/Drop Counters (Metrics)** | `PerCpuArray` | ~0.5KB / Core | Scale based on detected logical CPU cores |
| **Subnet CIDR Tries** | `LpmTrie` | Dynamic (< 20MB) | Dynamically allocated as CIDR ranges are inserted |
| **Total Kernel Footprint** | | **20MB-40MB** | Fixed kernel ceiling |

### Torii Memory Footprint

Torii leverages the [Mimalloc](https://github.com/microsoft/mimalloc) global allocator to aggressively reap memory and return unused pages to the OS. Because Rust does not use a garbage collector, connection structures are deallocated immediately upon termination. Memory scaling is non-linear and protocol-dependent:

The following is expected usage tested with a **Ryzen 7 5700G** and **32GB** of RAM on **Ubuntu 26.04**:

| Core Count | Idle (settled / init) | 50C | 250C | 1000C | 5000C | 10000C |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1C/2T | ~45-60MB (~98-105 MB init) | ~48-78MB | ~71-163MB | ~134-383MB | 332MB - 1.07GB | 548MB - 1.9GB |
| 6C/12T | ~45-60MB (~98-105 MB init) | ~65-97MB | ~85-193MB | ~156-377MB | 346MB - 1.21GB | 584MB - 2.26GB |

- **Protocol Range:** Lower bounds reflect HTTP/1.1; upper bounds reflect HTTP/2. Under heavy HTTP/2 concurrency (5,000+ streams), allocation increases to service active flow-control window buffers and stream multiplexing tables before dropping back to baseline. Allocation is temporary and cleared after all connections are handled, so should be treated as potential peaks.
- **HTTP/3:** Active usage from C=10 to 1,000 measured 44-157 MB on 1C/2T and 62-191 MB on 6C/12T.
- **Initialization Peak:** On startup, Torii briefly allocates ~98MB-105MB (6C/12T) during certificate verification and eBPF initialization before `mimalloc` settles down to steady-state idle (~60MB).

### Shinshi Memory Footprint

Shinshi operates as an end-to-end encrypted (E2EE) QUIC tunnel agent. Because it forwards raw streams and does not manage public edge connection queues or kernel tables, its memory footprint scales cleanly with active TLS streams and buffers:

| Operational State | Memory Footprint | Characteristics |
| :--- | :--- | :--- |
| **Idle** | **~23MB** | QUIC control stream established with Torii gateway |
| **Under Active Load** | **42-728MB** | multiplexes thousands of streams over UDP |

## Operating System Permissions

| Component | Linux | Windows | macOS / BSD | Privileges Required |
| :--- | :---: | :---: | :---: | :--- |
| **Torii Gateway** | **Supported** | Unsupported | Unsupported | `root` or `CAP_BPF` + `CAP_NET_ADMIN` on kernels >= 5.8; kernels < 5.8 require `CAP_SYS_ADMIN` |
| **Shinshi Sidecar** | **Supported** | Unsupported | Unsupported | Standard unprivileged user |
