# RFC & Standards Compliance

[Hyper](https://crates.io/crates/hyper), [Quinn](https://crates.io/crates/quinn), and [Rustls](https://crates.io/crates/rustls) with [aws-lc-rs](https://crates.io/crates/aws-lc-rs) handle connection flow, cryptography, and responses while Torii enforces header removal and insertion, SNI peeking, ACME, and authentication structure.

| Standard | Area | Role in Torii |
| :--- | :--- | :--- |
| [RFC 9110](https://www.rfc-editor.org/info/rfc9110/) | HTTP Semantics | Request/response routing, status handling, and header forwarding |
| [RFC 9112](https://www.rfc-editor.org/info/rfc9112/) | HTTP/1.1 | Connection keep-alive, header timeouts, and hop-by-hop handling |
| [RFC 9113](https://www.rfc-editor.org/info/rfc9113/) | HTTP/2 | ALPN multiplexing (`h2`), flow control, and stream limits |
| [RFC 9114](https://www.rfc-editor.org/info/rfc9114/) | HTTP/3 | QUIC-backed HTTP/3 edge listener and `Alt-Svc` advertisement |
| [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) | QUIC Transport | Encrypted HTTP/3 transport and Shinshi reverse-tunnel streams |
| [RFC 9846](https://www.rfc-editor.org/info/rfc9846/) | TLS 1.3 | Edge/origin TLS termination and `ClientHello` structure |
| [RFC 6066](https://www.rfc-editor.org/info/rfc6066/) | TLS Extensions | Unencrypted SNI hostname inspection for sidecar passthrough |
| [RFC 6455](https://www.rfc-editor.org/info/rfc6455/) | WebSockets | `101 Switching Protocols` upgrade validation and bidirectional splicing |
| [RFC 8555](https://www.rfc-editor.org/info/rfc8555/) | ACME | Automated DNS-01 TLS certificate issuance and 30-day renewal |
| [RFC 6749](https://www.rfc-editor.org/info/rfc6749/) | OAuth 2.0 / OIDC | Authorization code flow, endpoint discovery, and token exchange |
| [RFC 7517](https://www.rfc-editor.org/info/rfc7517/) / [RFC 7519](https://www.rfc-editor.org/info/rfc7519/) | JWK & JWT | Upstream OIDC ID token signature and claims verification |
| [RFC 6265](https://www.rfc-editor.org/info/rfc6265/) | HTTP Cookies | `HttpOnly; Secure; SameSite=Lax` Biscuit session cookie enforcement |
| [RFC 1035](https://www.rfc-editor.org/info/rfc1035/) / [RFC 1123](https://www.rfc-editor.org/info/rfc1123/) / [RFC 2181](https://www.rfc-editor.org/info/rfc2181/) | DNS Hostnames | Strict route domain label validation (`Route` parser) |
| [W3C Fetch Metadata](https://www.w3.org/TR/fetch-metadata/) | CSRF Defense | `Sec-Fetch-Site` and `Sec-Fetch-Dest` request filtering |
