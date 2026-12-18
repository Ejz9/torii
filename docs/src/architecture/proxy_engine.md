# Proxy Core & Routing Engine (Torii)

**Torii** uses a combination of listening sockets, limiters, a middleware, and a memory efficient router to process requests with high throughput and minimal latency.

---

## 1. Multi-Core Listeners & Edge Hardening

- **Per-Core Socket Sharding:** At startup, Torii binds one TCP listener socket and [async](https://tokio.rs/) accept task per logical CPU core using [SO_REUSEPORT](https://man7.org/linux/man-pages/man7/socket.7.html) (requesting a 10,240 connection accept queue per socket) to eliminate accept-queue lock contention, paired with [TCP_DEFER_ACCEPT](https://man7.org/linux/man-pages/man7/tcp.7.html) (5s) so the kernel avoids waking the runtime until payload bytes arrive.
- **Handshake & Slowloris Limiting:** Each TCP listener guards concurrent accepts and TLS handshakes with a semaphore (`128 * logical CPUs`, clamped between `256` and `1,024` permits), acquiring a permit prior to accept and releasing it immediately upon sidecar QUIC splicing or TLS handshake completion. Torii enforces 5-second timeouts on SNI peeking, accepted handshakes, and HTTP/1.1 header reading, reporting timeouts (`408`) to Hashira.
- **HTTP/2 & HTTP/3:** HTTP/1.1 and HTTP/2 are negotiated over [ALPN](https://en.wikipedia.org/wiki/Application-Layer_Protocol_Negotiation). HTTP/2 connections are allowed 1000 max concurrent streams and all connections using a 65s keep-alive. HTTP/3 is serviced using a single UDP listener advertised via HTTP [alternative service](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Alt-Svc) header.

## 2. Request Middleware

- **Request Event Handler:** Temizuya times every request and emits events containing the status, latency, method, and path of a request asynchronously over a bounded [MPSC](https://crates.io/crates/flume) channel to Hashira.
- **CSRF & Edge Auth:** Rejects HTTP [connect](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/CONNECT) attempts, blocks cross-site state-changing requests via [fetch metadata](https://developer.mozilla.org/en-US/docs/Glossary/Fetch_metadata_request_header) [sec-fetch-site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site), and validates [Biscuit](../security/biscuit_auth.md) tokens redirecting to the auth provider when missing.

## 3. Memory Efficient Routing

- **Lock-Free Config Lookup:** Reads routing state from an atomic lockless configuration.
- **Stack-Buffered Radix Matching:** Formats the hostname and path in a stack buffer and matches against a [radix tree](https://crates.io/crates/matchit).
- **Catch-All Efficiency:** Keeps the root path statically built and processes path rewrites up to 62 bytes inline on the stack, falling back to heap strings for longer paths.

## 4. Upstream Forwarding, Sanitization, & Upgrades

- **Per-Route Bulkhead:** Every route has a maximum allowed concurrent connections semaphore (default 256) preventing stalled backends from exhausting global proxy connections and operational backends from connection floods. This also enables aggressive keep-alives with backend services to reduce latency.
- **Dual Connection Pools:** Routes are processed using a trusted connection pool (WebPKI roots + optional custom CA). Optionally, a route can use an insecure connection pool trusting backend certificates when `tls_insecure_skip_verify = true` is defined.
- **Header Hygiene & IP Forwarding:** Torii strips standard hop-by-hop headers plus dynamic [Connection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Connection) headers (rejecting requests exceeding 16 dynamic headers). The `X-Forwarded-For` header is injected for every request using a stack buffer and security headers (`HSTS`, `nosniff`, `SAMEORIGIN`, `Server: Torii`, `Alt-Svc`). WebSockets are processed when an [upgrade header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/101) is sent, upon upgrade keep-alive headers are stripped.
