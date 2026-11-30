# wscall

WSCALL is a lightweight WebSocket API framework with a custom binary frame protocol, connection-level authentication, built-in rate limiting, a reusable Rust server crate, a reusable Rust client crate, a JavaScript client SDK, and a facade crate for consumers that prefer a single dependency.

## When To Use WSCALL

WSCALL targets **real-time, bidirectional, connection-oriented** communication where a single long-lived WebSocket carries both request/response RPC and server-pushed events.

**Ideal project profiles:**

- **Real-time dashboards & monitoring** — server pushes metric/state updates over the same connection that the client uses for queries; no polling, no separate subscription transport.
- **Chat / collaboration backends** — message delivery, typing indicators, presence broadcasts, and file sharing all flow through one protocol with built-in event ACK.
- **IoT & device management** — persistent connections with heartbeat keep-alive, binary-efficient framing, and per-connection encryption suit constrained or mobile networks.
- **Game servers & live sessions** — low-latency bidirectional messaging with concurrent in-flight requests and zero-copy broadcast to many recipients.
- **Internal micro-service RPC** — teams that want typed routes, validation, and exception mapping without pulling in a heavy IDL/codegen toolchain.
- **Browser ↔ backend APIs** — the companion JS SDK (`wscall-client-js`) runs in both Node.js and browsers, making WSCALL a single-protocol choice for full-stack TypeScript/Rust architectures.

**You probably want WSCALL when:**

1. You need server push *and* client RPC on the same connection.
2. You value a compact binary wire format over human-readable HTTP/JSON.
3. You want built-in encryption (ChaCha20/AES-256-GCM/ECDH), optionally stacked on transport TLS that the framework terminates itself.
4. You need token-based connection authentication with per-connection identity context visible to every handler.
5. You prefer “routes + filters + events” framework ergonomics over raw WebSocket handling.
6. You need automatic reconnection with failover across multiple server nodes.

## Comparison With Traditional RPC Frameworks

| Dimension | WSCALL | gRPC | JSON-RPC over HTTP | REST |
|-----------|--------|------|--------------------|------|
| Transport | WebSocket (persistent, bidirectional) | HTTP/2 (streaming) | HTTP (request/response) | HTTP (request/response) |
| Per-message overhead | 5-byte frame header + compact JSON (single-letter keys, numeric IDs); attachments as raw binary (zero Base64 tax) | 5-byte gRPC frame + HTTP/2 HEADERS per stream; Protobuf varint fields | Full HTTP headers per request (~200–500 B) + verbose JSON keys (`"jsonrpc"`, `"method"`, `"params"`) | Full HTTP headers per request + verbose JSON; file uploads need multipart or Base64 |
| Server push | Native event broadcast & targeted push | Server streaming (per-call) | Not built-in | Not built-in (needs SSE/WS) |
| Wire format | Compact binary frame + JSON envelope | Protobuf (IDL-required) | JSON text | JSON text |
| Schema / IDL | None required (dynamic JSON params) | `.proto` + codegen | None | OpenAPI (optional) |
| Encryption | Built-in ChaCha20 / AES-256-GCM / ECDH at frame level, optional TLS (rustls) on the transport | TLS (transport level) | TLS | TLS |
| Authentication | Built-in credential handshake during connection setup, identity context injected into handlers | Per-service (tokens/mTLS, app-managed) | App-managed (headers) | App-managed (headers) |
| Connection model | Long-lived, heartbeat keep-alive, auto-reconnect | Per-call or long-lived streams | Stateless per-request | Stateless per-request |
| Bidirectionality | Full-duplex on a single connection | Full-duplex via streams | Client-initiated only | Client-initiated only |
| Browser support | Native (WebSocket API + JS SDK) | Requires gRPC-Web proxy | Yes | Yes |
| Setup complexity | Low (no codegen, no proxy) | Medium (protoc, codegen, sometimes Envoy) | Low | Low |
| Best fit | Real-time bidirectional apps | High-throughput polyglot micro-services | Simple remote procedure calls | CRUD resource APIs |

**Key differentiators:**

1. **Zero-codegen developer experience** — define a route with a closure; no `.proto` files, no build-step code generation. Typed params are opt-in via `typed_route` / `validated_route`.
2. **Events as a first-class citizen** — `broadcast_event` / `send_event_to` / `on_event` / event ACK are protocol-level primitives, not an afterthought layered on top of streaming.
3. **Frame-level encryption with or without TLS** — the cipher layer works on a plain `ws://` socket, which is useful for intranet deployments and WebSocket tunnels through plain proxies; since 0.7.1 the two layers can also be combined, so a hard proxy-independent payload guarantee and transport TLS are not mutually exclusive.
4. **Handshake-time authentication** — credentials are verified before a connection goes live, and the resulting identity context (user ID, roles, permissions…) is available to every route and event handler with zero-copy reads.
5. **Single dependency, small footprint** — the facade crate `wscall` with `features = ["full"]` pulls in the entire framework; no sidecar proxies, no external schema registry.
6. **Rust + JavaScript dual SDK** — the same binary protocol serves Rust backends and browser/Node.js frontends without a translation layer.

## Workspace Layout

The repository is organized as a Cargo workspace:

```text
crates/
    wscall-protocol/
    wscall-server/
    wscall-client/
    wscall/
```

Each crate has a clear responsibility:

1. `wscall-protocol`: shared frame codec, envelope types, file attachment model, ECDH key agreement, and protocol errors.
2. `wscall-server`: reusable WebSocket server framework with routes, filters, validation, exception mapping, authentication, rate limiting, and server push events.
3. `wscall-client`: reusable client SDK with request correlation, event ACK correlation, credential handshake, and server event subscriptions.
4. `wscall`: facade crate that re-exports protocol plus optional server and client APIs behind features.

## Protocol Summary

Each WebSocket binary message is encoded as (protocol v3, 5-byte header):

```text
| frame_len:u32 | message_type:u8 | payload |
```

The encryption mode is a connection-level property (determined by PSK config or ECDH handshake at connection time); it is not carried per-frame.

The `payload` is a binary composite frame:

```text
| meta_len:u32 | JSON envelope bytes | att_count:u8 | [attachment binary sections] |
```

Message types:

1. `0x00 Api` — request/response RPC (`ApiRequest` / `ApiResponse`).
2. `0x01 Event` — event emit/ack (`EventEmit` / `EventAck`).
3. `0x02 Auth` — connection authentication (`AuthRequest` / `AuthResponse`), exchanged once during the handshake.

Transport behavior:

1. Plaintext mode stores the composite frame directly in `payload`.
2. `ChaCha20` and `AES256` modes store `12-byte nonce + ciphertext` in `payload`.
3. The declared `frame_len` is validated in O(1) before any decode/decryption work (fast-reject of malformed frames).
4. The whole-frame size limit is configurable via `with_max_frame_bytes` (default `100 MiB`); oversized inbound frames get a `413` (`frame_too_large`) error response without closing the connection.
5. File parameters use `{"$file": "<id>"}` JSON references; attachment payloads travel as raw binary sections (no Base64 overhead).
6. The JSON envelope uses compact single-letter keys and a numeric `k` discriminator to minimize per-frame overhead.
7. `request_id`/`event_id` are per-connection `u64` counters serialized as JSON numbers (1–6 bytes).
8. `connection_id` uses UUIDv7 (time-ordered, generated once per connection).
9. Event `data` (`d`) is always a JSON object; `metadata` (`m`) is optional and omitted when empty.

### Key Agreement Modes

The framework supports two key modes, determined at connection time:

**PSK (Pre-Shared Key)** — all connections share a single `ChaCha20-Poly1305` or `AES-256-GCM` key configured on both sides. Suitable for trusted environments where keys can be pre-distributed.

**ECDH Dynamic Key Agreement** — based on X25519, each connection negotiates a unique 32-byte `ChaCha20-Poly1305` session key via an in-band handshake immediately after the WebSocket upgrade. The session key is never transmitted over the wire. This mode provides forward secrecy and is suitable for zero-trust deployments.

- Server: `WscallServer::new().with_ecdh()`
- Rust client: `WscallClient::connect(url, WscallClientConfig::ecdh())`
- JS client: `WscallClient.connect(url, WscallClientConfig.ecdh())`

The handshake exchanges 32-byte raw public keys as binary WebSocket messages, then derives `SHA-256("wscall-ecdh-v1" || shared_secret)` as the session key.

### Connection Authentication (0.6.0+)

An optional credential handshake runs after key agreement and before the connection goes live:

```text
TCP → WS Upgrade → IP-Ban Check → ECDH (optional) → Auth (optional) → ready
```

- The client submits its credential (e.g. a token) as an **encrypted** `AuthRequest` frame; browser clients need no custom HTTP headers.
- The server validates it in an `auth_handler` and either accepts (replying `AuthResponse { ok: true }`) or rejects (the connection is closed, and the client surfaces `ClientError::AuthFailed`).
- On success the handler may return a **session timeout** (per-connection idle timeout overriding the global 45s default) and an **identity context** map (user ID, roles, permissions, …).
- The identity context is shared via `Arc` and accessible from every route/event handler via `ctx.auth_context()` — zero-copy reads.
- A server without `auth_handler` requires no authentication; existing 0.5.x deployments interoperate unchanged.

Server side:

```rust
use wscall::{ApiError, AuthOutput, WscallServer};

let mut server = WscallServer::new().with_ecdh();

server.auth_handler(|ctx| async move {
    match verify_token(&ctx.credential).await {
        Some(identity) => {
            let mut context = serde_json::Map::new();
            context.insert("user_id".into(), serde_json::json!(identity.user_id));
            context.insert("roles".into(), serde_json::json!(identity.roles));
            Ok(AuthOutput::new()
                .with_session_timeout(std::time::Duration::from_secs(300))
                .with_context(context))
        }
        None => Err(ApiError::unauthorized("invalid token")),
    }
});

server.route("whoami", |ctx| async move {
    Ok(ctx.auth_context()
        .map(|auth| serde_json::Value::Object(auth.clone()))
        .unwrap_or_default())
});
```

Client side (Rust):

```rust
let client = WscallClient::connect(
    url,
    WscallClientConfig::ecdh().with_credential("my-token"),
).await?;
```

Client side (JS):

```js
const client = await WscallClient.connect(
  url,
  WscallClientConfig.ecdh().withCredential('my-token'),
);
```

### Rate Limiting & Abuse Protection (0.6.0+)

`WscallServer::with_rate_limiter` enables per-connection and per-IP limits with optional banning:

```rust
use std::time::Duration;
use wscall::{RateLimitConfig, RateLimiter, WscallServer};

let server = WscallServer::new()
    .with_ecdh()
    .with_rate_limiter(
        RateLimiter::new()
            // Per connection: max 50 messages and 1 MiB per second.
            .connection(
                RateLimitConfig::new(Duration::from_secs(1))
                    .max_messages(50)
                    .max_bytes(1024 * 1024),
            )
            // Per IP (aggregates all connections from the same IP):
            // max 200 messages and 5 MiB per 10 seconds.
            .ip(RateLimitConfig::new(Duration::from_secs(10))
                .max_messages(200)
                .max_bytes(5 * 1024 * 1024))
            // Ban offenders for 30 seconds.
            .ban_duration(Duration::from_secs(30)),
    );
```

Ban behavior: banned IPs are rejected at the TCP level before the WebSocket handshake; route requests on existing connections receive `503 service_busy`; events are silently dropped. Combined with the O(1) frame-header fast-reject, malformed or abusive traffic costs almost nothing to discard.

### Server Tuning (timeouts, pacing, backpressure)

The server's timing and pacing knobs mirror the client-side configuration. Defaults match the previous built-in constants, so upgrading alone changes nothing:

```rust
use std::time::Duration;
use wscall::WscallServer;

let server = WscallServer::new()
    .with_ecdh()
    // Inbound idle timeout (default 45s). An auth handler's per-connection
    // `session_timeout` still takes precedence for authenticated connections.
    .with_idle_timeout(Duration::from_secs(90))
    // ECDH key exchange + auth handshake timeout (default 10s). Raise for
    // slow networks or heavily loaded clients.
    .with_handshake_timeout(Duration::from_secs(20))
    // Server-initiated keep-alive ping interval (default 15s). Keep it well
    // below idle timeouts on both sides.
    .with_heartbeat_interval(Duration::from_secs(10))
    // Per-connection outbound queue capacity (default 256 frames). Raise
    // when broadcasting large attachment-heavy events to slow consumers.
    .with_outbound_queue_capacity(1024);
```

Together with the client knobs (`request_timeout`, `heartbeat_interval`, `idle_timeout`, …) both ends of a deployment can now be tuned consistently: e.g. a long-idle-timeout setup raises `idle_timeout` + `heartbeat_interval` on both sides, while long-running handlers rely on the client's `request_timeout` / per-call `CallOptions` timeouts.

### Transport TLS (0.7.1+)

The server can terminate TLS itself, so clients dial `wss://<host>:<port>/socket` on the framework's own port instead of relying on a reverse proxy to do the handshake. This is opt-in: without the feature, nothing from rustls is compiled in.

```toml
[dependencies]
wscall = { version = "0.7.1", features = ["server", "tls"] }
```

```rust
use wscall::WscallServer;

let server = WscallServer::new()
    .with_ecdh()
    .with_tls_pem(
        &std::fs::read("/etc/myservice/tls/fullchain.pem").unwrap(),
        &std::fs::read("/etc/myservice/tls/privkey.pem").unwrap(),
    )
    .unwrap();

// From here on the listener speaks wss://.
// server.listen("0.0.0.0:9001").await?;
```

- `with_tls_pem` parses the material immediately, so a mismatched certificate/key pair fails while the server is still being assembled rather than when the first client arrives. A fullchain file from an ACME client works as-is, and PKCS#8 or SEC1 keys are both accepted.
- `with_tls_config(Arc<rustls::ServerConfig>)` is the escape hatch for ALPN, several hostnames via SNI, or client certificates. `wscall_server::rustls` is re-exported so callers do not have to pin a matching rustls version themselves.
- The handshake is bounded by `handshake_timeout`, the same budget the ECDH and auth phases get, and it runs inside the per-connection task so a client that stalls mid-handshake cannot block the accept loop.
- Because connections reach this process directly, `peer_ip()` reports the real client address again: the per-IP rate limiter, IP bans, and IP-bound credentials behave as they would without a proxy in front.
- Rotating a certificate requires a restart, since the configuration is captured once when the server is built. Hot reload, an SNI resolver, OCSP stapling, and client-certificate validation are all out of scope for this release.

## Use As Crates

Depend on only what you need:

```toml
[dependencies]
wscall-server = "0.7.1"
wscall-client = "0.7.1"
```

Or use the facade crate:

```toml
[dependencies]
wscall = { version = "0.7.1", features = ["full"] }
```

## Quick Start

Minimal server:

```rust
use serde_json::json;
use wscall::WscallServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut server = WscallServer::new();

    server.route("system.echo", |ctx| async move {
        Ok(json!({
            "route": ctx.route(),
            "params": ctx.params(),
        }))
    });

    server.listen("127.0.0.1:9001").await?;
    Ok(())
}
```

Minimal client:

```rust
use serde_json::json;
use wscall::{WscallClient, WscallClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WscallClient::connect(
        "ws://127.0.0.1:9001/socket",
        WscallClientConfig::plaintext(),
    ).await?;
    client
        .on_connected(|event| async move {
            println!("connected: {}", event.url);
        })
        .await;
    client
        .on_disconnected(|event| async move {
            println!("disconnected: {}", event.reason);
        })
        .await;
    let response = client
        .call("system.echo", json!({ "message": "hello" }), Vec::new())
        .await?;

    println!("response: {response}");
    client.close().await?;
    Ok(())
}
```

ECDH client (recommended default, no pre-shared key needed):

```rust
let client = WscallClient::connect(url, WscallClientConfig::ecdh()).await?;
```

Authenticated client (server with `auth_handler`):

```rust
let client = WscallClient::connect(
    url,
    WscallClientConfig::ecdh().with_credential("my-token"),
).await?;
```

Failover across multiple servers:

```rust
let config = WscallClientConfig::ecdh()
    .with_failover_url("ws://backup1:9001/socket")
    .with_failover_url("ws://backup2:9001/socket");
let client = WscallClient::connect("ws://primary:9001/socket", config).await?;
```

Tunable timeouts and pacing. Long-running workloads (large file transfers,
heavy computation, big database queries) routinely exceed the built-in 10s
request timeout — raise the client-wide default, or opt a single call into its
own timeout with `call_with`:

```rust
use std::time::Duration;
use wscall::{CallOptions, WscallClient, WscallClientConfig};

let client = WscallClient::connect(
    url,
    WscallClientConfig::ecdh()
        // Client-wide default for `call` / `send_event` (default: 10s)
        .with_request_timeout(Duration::from_secs(60))
        // ECDH + auth handshake timeout (default: 10s)
        .with_handshake_timeout(Duration::from_secs(15))
        // Keep-alive ping interval (default: 15s)
        .with_heartbeat_interval(Duration::from_secs(10))
        // Inbound idle timeout (default: 45s)
        .with_idle_timeout(Duration::from_secs(60))
        // Reconnect backoff range (defaults: 3s..30s)
        .with_reconnect_base_delay(Duration::from_secs(1))
        .with_reconnect_max_delay(Duration::from_secs(60)),
).await?;

// A single slow operation with its own timeout (e.g. a large export)
let report = client
    .call_with(
        "reports.export",
        json!({ "format": "csv" }),
        Vec::new(),
        CallOptions::new().with_timeout(Duration::from_secs(300)),
    )
    .await?;
```

The JS SDK exposes the same knobs: `withTimeout`, `withHeartbeatInterval`,
`withIdleTimeout`, `withReconnectBaseDelay`, `withReconnectMaxDelay`,
`withAuthTimeout`, plus per-call `options.timeout`.

Client reconnect behavior:

1. Unexpected disconnects trigger automatic reconnect attempts (controlled by `WscallClientConfig.auto_reconnect`, default `true`).
2. The first retry waits 3 seconds (configurable via `reconnect_base_delay`).
3. Each later retry doubles the delay (exponential backoff: 3s → 6s → 12s …).
4. The retry delay is capped at 30 seconds (configurable via `reconnect_max_delay`).
5. A random sub-second jitter is added to each retry to avoid thundering-herd reconnect storms.
6. Calling `close()` stops reconnect attempts.
7. Use `WscallClientConfig::default().with_auto_reconnect(false)` to disable automatic reconnection.
8. When `failover_urls` is configured, each reconnect cycle iterates through all URLs (starting from the last successful one) before applying backoff delay.

Runnable end-to-end quick start:

```bash
cargo run -p wscall --example quick_start --features full
```

## Run The Demos

Start the demo server:

```bash
# PSK (ChaCha20) mode
cargo run -p wscall --example demo_server --features server

# ECDH mode
cargo run -p wscall --example demo_server --features server -- --ecdh

# ECDH mode with rate limiting (per-connection + per-IP, 30s bans)
cargo run -p wscall --example demo_server --features server -- --ecdh --rate-limit

# ECDH mode over wss:// (needs --features tls; any PEM pair works, self-signed is fine locally)
cargo run -p wscall --example demo_server --features server,tls -- --ecdh --cert cert.pem --key key.pem
```

In another terminal, run the demo client:

```bash
# PSK (ChaCha20) mode
cargo run -p wscall --example demo_client --features client

# ECDH mode
cargo run -p wscall --example demo_client --features client -- --ecdh
```

A JavaScript demo client is also available in the `wscall-client-js` repository:

```bash
# PSK mode
node demo/demo.js

# ECDH mode
node demo/demo.js --ecdh
```

Both demo clients hard-code a `ws://` endpoint, and the Rust client validates a server certificate
against the webpki-roots set — so reaching the `wss://` demo server from Node means swapping the
URL in `demo/demo.js` and exporting the self-signed certificate as a trust anchor
(`NODE_EXTRA_CA_CERTS=cert.pem`). The automated coverage for that path lives in `tests/tls.rs`:

```bash
cargo test -p wscall --features full,tls --test tls
```

The demos exercise:

1. `system.echo` API.
2. `files.inspect` API with inline attachment.
3. `chat.message` event emit and broadcast.
4. `chat.history` API query.
5. End-to-end ChaCha20 frame encryption using the demo key wired in both examples.
6. ECDH mode (`--ecdh` flag) demonstrates dynamic per-connection key agreement without any pre-shared key.
7. Rate-limit mode (`--rate-limit` flag) demonstrates per-connection and per-IP windows with automatic IP banning.

## Security & Resilience Highlights

1. **Connection authentication** — credentials verified at handshake time; unauthenticated connections never reach your routes.
2. **Encrypted credential transport** — the auth frame travels under the ECDH/PSK session cipher; no tokens in URLs or HTTP headers.
3. **Identity context** — auth output (user ID, roles, permissions) shared via `Arc` and readable from all handlers via `ctx.auth_context()`.
4. **Rate limiting with IP banning** — per-connection and per-IP message/byte windows; offenders banned at the TCP level.
5. **O(1) frame-header fast-reject** — malformed frames discarded before decryption/decoding, limiting amplification attacks.
6. **Forward secrecy via ECDH** — each connection negotiates a unique X25519 session key; reconnects generate fresh keys automatically.

## Performance Highlights

1. **Concurrent request handling**: each inbound API request/event runs in its own `tokio::spawn` task with a per-connection semaphore (default 64 in-flight), eliminating head-of-line blocking.
2. **Zero-copy broadcast**: `broadcast_event` encodes the frame once and shares it as `Bytes` across all recipients.
3. **Pre-encoded outbound**: all frames are encoded at dispatch time; the writer task only ships bytes.
4. **Lock-free hot paths**: `DashMap` connection table, `ArcSwapOption` writer handle, `DashMap<u64>` pending correlation map.
5. **Cached ciphers**: AES-256-GCM and ChaCha20-Poly1305 key schedules are computed once and shared via `Arc`.
6. **Compact wire format**: single-letter JSON keys + numeric `k` tag + `u64` counters for IDs minimize per-frame byte overhead.
7. **Low latency**: `TCP_NODELAY` on accept, `tracing` instead of `println!` on hot paths.
8. **Zero-copy typed routing**: `typed_route` / `validated_route` move params out of the context instead of deep-cloning the JSON tree per request.
9. **Single-buffer codec**: frames are encoded in a single buffer and decoded in a single JSON pass, minimizing per-frame allocations and copies.
10. **Concurrent lifecycle hooks**: server `on_connected` / `on_disconnected` handlers run concurrently and never delay connection setup.
11. **Zero-copy identity context**: the auth context is an `Arc<Map>` cloned per request — one atomic increment, no data copy.

See `framework-instruction.md` for the full architecture and performance model documentation.

## Quality Gates

Recommended checks before publishing or merging:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features

# `tls` is opt-in, so the feature-off paths need their own pass
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Publishing Checklist

Before publishing the crates to crates.io:

1. Confirm the configured `repository` and `homepage` metadata still match the canonical repository.
2. Run the quality gates locally.
3. Update all workspace crate versions and internal dependency pins to the target release version.
4. Run `cargo package` for `wscall-protocol` to validate the root dependency crate.
5. Publish in dependency order: `wscall-protocol`, `wscall-server`, `wscall-client`, then `wscall`.
6. After each publish, wait for the crates.io index to catch up before packaging or publishing the next dependent crate.

For any release that introduces a new unpublished dependency version, downstream crates such as `wscall-server`, `wscall-client`, and `wscall` must still be published in dependency order so crates.io can resolve the freshly published versions.

See `RELEASE.md` for a release sequence that matches this dependency chain.

Version history is tracked in `CHANGELOG.md`.

## Current Constraints

1. `ChaCha20` and `AES256-GCM` are implemented in `FrameCodec`; the demos default to `ChaCha20`.
2. `ECDH` mode uses X25519 via `x25519-dalek` (Rust) and `@noble/curves` (JS); session keys are always `ChaCha20-Poly1305`.
3. Attachments are inline binary sections (protocol v3) suited to small and medium files.
4. Large-file chunking is not part of the current core protocol.
5. The auth handshake requires both ends on 0.6.0+ (or newer); servers without `auth_handler` interoperate with older clients unchanged.
6. Rate-limit windows use fixed periods (counters reset when the window elapses); sliding-window accounting is not implemented.
7. JavaScript client SDK is available at `wscall-client-js`; it supports PSK and ECDH modes, plus the credential handshake.
8. TLS is terminated with a single configuration captured at build time: no hot reload (rotating a certificate means a restart), no SNI resolver, OCSP stapling, or client-certificate validation. `with_tls_config` covers the cases that need more control.
9. The client-side `tls` feature trusts the webpki-roots set; a private CA needs `with_tls_config`-style injection, which the client does not expose yet.
