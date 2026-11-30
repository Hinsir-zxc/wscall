# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog and the project follows Semantic Versioning.

## [Unreleased]

## [0.7.1] - 2026-12-01

> **Transport TLS release.** The server can now terminate TLS itself via rustls, and the Rust client can dial `wss://`. Both are opt-in feature flags, so a default build still links no crypto backend at all. **Wire protocol unchanged (v3)** — TLS sits below the frame codec, so 0.7.1 nodes interoperate with 0.7.0 nodes exactly as before. Everything here is additive: no signature, no default behavior, and no existing build changes, so a 0.7.0 consumer upgrades without touching its code. It ships on the patch slot deliberately — the release only *adds*, and `wscall-protocol` has no source changes, so the family can move without a protocol republish. The consequence to know about: caret consumers (`wscall = "0.7"`) pick this up on a plain `cargo update`, which is the first time rustls and ring enter their dependency graph.

### Added

1. **Server-side TLS termination** — `WscallServer::with_tls_pem(cert_pem, key_pem)` enables `wss://` on the framework's own port, so a reverse proxy is no longer required for transport security. The PEM material is parsed while the server is still being assembled (a mismatched certificate/key pair, an empty file, or a keyless certificate fails immediately instead of on the first handshake); fullchain files from an ACME client work as-is, and both PKCS#8 and SEC1 keys are accepted. The internal stream type is now `MaybeTlsStream`, which is why the server crate's `tls` feature exists.
2. **`WscallServer::with_tls_config(Arc<rustls::ServerConfig>)`** — the escape hatch for anything the PEM helper does not cover: ALPN, several hostnames through SNI, custom cipher suites, client certificates. `wscall_server::rustls` (and `wscall::rustls` through the facade) is re-exported from the `tls` feature so callers do not have to pin a matching rustls version to build a config.
3. **`WscallServer::is_tls()`** — reports whether the listener will speak `wss://` or `ws://`; it always returns `false` in a build without the `tls` feature, so calling code does not need its own `cfg` guard. `listen()` now prints the matching scheme in its startup log line.
4. **`tls` feature on `wscall-client`** — pulls in the rustls backend for `tokio-tungstenite`, so `WscallClient::connect("wss://…")` works. No client code changed: the URL scheme was already passed straight through to `connect_async`. Trust anchors come from webpki-roots.
5. **`tls` feature on the `wscall` facade** — enables it on whichever half is selected (`features = ["server", "tls"]`, `["client", "tls"]`, or `["full", "tls"]`).
6. **`demo_server` accepts `--cert <path> --key <path>`** — drives the new TLS path locally; if the binary was built without the `tls` feature the flags fail fast with an explicit message rather than silently listening in plaintext.
7. Integration tests: `tls.rs` (six cases — a full authenticated RPC round trip over `wss://`, a plaintext client refused by a TLS listener, invalid TLS material rejected before `listen()`, an untrusted certificate refused by the client, a stalled handshake reclaimed without harming the listener, and `is_tls()` tracking the configured mode). Self-signed fixtures come from `rcgen`, and the untrusted-certificate case proves the client actually validates rather than silently accepting.

### Changed

1. **`demo_server` example accepts `--port <n>`** — it used to bind `127.0.0.1:9001` unconditionally, which is the same port a local chat server listens on, so the two could not run side by side. The default is unchanged (9001), the bound address is now printed, and `wscall-client-js/scripts/e2e-browser-bundle.mjs` uses the flag to drive its ECDH and PSK runs on 9002 / 9003.
2. **Server connections are upgraded inside their own task** — the TLS handshake runs after `accept()` returns, inside the per-connection task and bounded by the existing `handshake_timeout` (default 10s). A client that stalls mid-handshake therefore cannot delay the next incoming connection.
3. **CI now also builds the feature-off paths** — `cargo clippy --workspace --all-targets` and `cargo test --workspace` joined the all-features runs, since the `tls` feature is opt-in and an earlier cfg mistake would only have surfaced for downstream users who build without TLS.

### Compatibility

- **Wire protocol**: unchanged (v3). TLS is a transport layer below the frame codec, and the two features are independent — `wss://` with a plaintext frame codec, or `ws://` with ECDH frames, both still work.
- **Server public API**: additive — `with_tls_pem`, `with_tls_config`, and `is_tls` are new methods, and the stream type that carries TLS (`MaybeTlsStream`) stays `pub(crate)`. One narrow caveat for consumers that turn the new feature on: `ServerError` gains a `TlsConfig(String)` variant, so an exhaustive `match` written against 0.7.x needs a new arm *once `tls` is enabled*. Default builds do not see the variant, and the enum is otherwise unchanged; `WscallServer` fields stay private and no existing signature moved.
- **Client public API**: additive only — a `tls` feature, no signature changes.
- **Peer addressing**: with a TLS listener in place, connections arrive directly at this process, so `peer_ip()` reports the real client address again instead of a proxy's. Rate-limit windows, IP bans, and IP-bound credentials follow the same rule as an unproxied deployment; existing `trust_proxy` / forwarded-header behavior is untouched.
- **Default builds**: `cargo tree -p wscall-server` without the feature pulls in no rustls crates, and the client keeps its previous dependency set.
- **Workspace**: `wscall-protocol` has no source changes in this release, so every pin on it stays at `0.7.0` and the crate does not need to be republished. `wscall-server`, `wscall-client`, and the `wscall` facade move to `0.7.1` together because the workspace shares one version field, and the facade's pins on server/client must carry `0.7.1`: its `tls` feature forwards into theirs, and a pin low enough to resolve to the published 0.7.0 fails feature resolution instead.

## [0.7.0] - 2026-08-29

> **Client/server configurability release.** Opens up the previously hard-coded timing and pacing knobs in both the Rust client, the Rust server, and the JS SDK. All defaults are unchanged (10s request/handshake timeouts, 15s heartbeat, 45s idle, 3s–30s reconnect backoff), so upgrading alone does not change behavior. Wire protocol unchanged (v3).

### Added

1. **`WscallClientConfig` timing/pacing knobs (Rust)** — `request_timeout` (default 10s, applies to `call` / `send_event`), `handshake_timeout` (ECDH key exchange + auth handshake, default 10s), `heartbeat_interval` (default 15s), `idle_timeout` (default 45s), `reconnect_base_delay` / `reconnect_max_delay` (defaults 3s / 30s), and `metadata` (default outbound metadata object), each with a `with_*` builder. Long-running workloads (large file transfers, heavy computation, big database queries) no longer hit the fixed 10s ceiling.
2. **Per-call overrides (Rust)** — new `CallOptions` (`with_timeout` / `with_metadata`) passed via `WscallClient::call_with` / `send_event_with`; `call` / `send_event` keep their signatures and fall back to the config defaults.
3. **`WscallClientConfig` tuning knobs (JS)** — `heartbeatIntervalMs`, `idleTimeoutMs`, `reconnectBaseDelayMs`, `reconnectMaxDelayMs`, `authTimeoutMs` fields with `withHeartbeatInterval` / `withIdleTimeout` / `withReconnectBaseDelay` / `withReconnectMaxDelay` / `withAuthTimeout` builders (the existing `timeout` / `withTimeout` and per-call `options.timeout` already covered request timeouts).
4. **`WscallServer` tuning knobs (Rust)** — `with_idle_timeout` (server-wide inbound idle timeout, default 45s; previously only reachable via an auth handler's per-connection `session_timeout`), `with_handshake_timeout` (ECDH key exchange + auth frame wait, default 10s; previously hard-coded in two places), `with_heartbeat_interval` (server-initiated pings, default 15s), and `with_outbound_queue_capacity` (per-connection outbound queue, default 256). `WscallServer` fields are private, so this is fully non-breaking.
5. Integration tests: `client_config.rs` (request-timeout config, per-call timeout overrides, default-constant preservation, custom/per-call metadata propagation, degenerate timing values) and `server_config.rs` (server-wide idle timeout without auth, handshake timeout on a silent ECDH client, configurable heartbeat cadence).

### Fixed

1. **JS SDK: ChaCha20/AES cipher backends now load automatically** — `@noble/ciphers` is a required dependency, but the encrypt/decrypt paths previously required a manual `initCiphers()` call before any encrypted connection worked (the README quick-start examples would throw on first use). The backends are now lazy-loaded on demand, mirroring the existing `@noble/curves` pattern; `initCiphers()` remains exported for injecting custom backends.
2. **Degenerate timing configs no longer panic or busy-loop** — a zero `heartbeat_interval` would panic the heartbeat/writer tasks (`tokio::time::interval` rejects zero durations) and a zero `reconnect_base_delay` would degenerate the backoff into a reconnect busy loop. Both are now floored at 1ms on the Rust side; the JS SDK additionally normalizes non-finite values back to the defaults. A zero server `outbound_queue_capacity` is clamped to 1 (a zero-capacity channel stalls every outbound send).

### Compatibility

- **Wire protocol**: unchanged (v3).
- **Rust public API**: `WscallClientConfig` gains new public fields, which breaks exhaustive struct-literal construction of the config (same 0.x rule as the 0.6.0 enum variants; use `..Default::default()` or the builders). Everything else is additive — `CallOptions`, `call_with`, `send_event_with` are new; existing `call` / `send_event` / `connect` signatures unchanged.
- **JS SDK API**: additive — new config fields, builders, and constructor options; plain options-object connections keep working.
- **Server public API**: additive only — four new `with_*` builders on `WscallServer`; the auth handler's per-connection `session_timeout` still overrides the server-wide `idle_timeout`.

## [0.6.0] - 2026-08-02

> **Security & resilience release.** Introduces connection-level authentication (auth_handler), a server-side rate limiter with IP banning, and O(1) frame-header fast-reject validation. **Wire protocol stays at v3**: 0.6.0 nodes interoperate with 0.5.1 nodes as long as the new auth handshake is not used. The Rust public API gains new `PacketBody`/`MessageType` enum variants, which is a SemVer breaking change under 0.x for exhaustive matches — all four crates must be upgraded **together**. The companion `wscall-client-js` SDK received matching auth support.

### Added

1. **Connection-level authentication** — `WscallServer::auth_handler(F)` registers a handler invoked during the handshake (after ECDH, before the connection goes live). The client submits its credential as an encrypted `AuthRequest` frame; the server validates it and replies with `AuthResponse`. Servers without an `auth_handler` require no authentication (full backward compatibility).
2. `AuthContext` (credential, peer_addr, connection_id) passed to the auth handler; `AuthOutput` returned on success with `with_session_timeout(d)` (per-connection idle timeout overriding the global 45s default) and `with_context(map)` (identity data such as user_id/roles/permissions).
3. **Identity context propagation** — the `AuthOutput.context` map is shared via `Arc` (zero-copy) and accessible from every route/event handler via `ctx.auth_context() -> Option<&Map<String, Value>>`; `ServerConnectionContext` also exposes the authenticated identity in `on_connected`.
4. **Client credential support** — `WscallClientConfig.credential` field with `with_credential()` builder (Rust) and `withCredential()` (JS). The credential is sent after the ECDH handshake as an encrypted frame; authentication failure surfaces as `ClientError::AuthFailed(ErrorPayload)` from `connect`.
5. **Protocol: auth frame type** — `MessageType::Auth = 0x02`; packet kinds `K_AUTH_REQUEST = 4` (`{ k, c }`) and `K_AUTH_RESPONSE = 5` (`{ k, o, st?, er? }`); `PacketBody::AuthRequest` / `PacketBody::AuthResponse` variants.
6. `ApiError::unauthorized(message)` convenience constructor (code `unauthorized`, HTTP status 401) and `ServerError::AuthFailed` variant.
7. **Rate limiter** — `WscallServer::with_rate_limiter(RateLimiter)` with `RateLimitConfig::new(period).max_messages(n).max_bytes(n)`. Supports per-connection and per-IP windows (IP limits aggregate all connections from the same address). Offenders can be banned via `ban_duration(d)`: banned IPs are rejected at the TCP level before the WebSocket handshake, route requests on existing connections receive `503 service_busy`, and events are silently dropped.
8. **Frame-header fast-reject validation** — the declared `frame_len` (first 4 bytes, big-endian u32) is validated in O(1) before any decode/decryption work; malformed frames (`frame_too_short` / `frame_length_mismatch`) are rejected without spending cipher or JSON work, mitigating resource-exhaustion attacks.
9. Integration tests: `auth_handler.rs` (7 tests covering success, rejection, no-handler compatibility, session timeout, missing-credential timeout, and auth-context access in route/event handlers) and `rate_limiter.rs`.
10. `demo_server` example gains a `--rate-limit` flag demonstrating per-connection + per-IP limits with 30s bans.

### Compatibility

- **Wire protocol**: unchanged (v3). 0.6.0 and 0.5.1 nodes interoperate when the server has no `auth_handler` and the client sends no credential. An auth-configured server closes connections from clients that skip the auth frame.
- **Rust public API**: breaking for exhaustive matches — `PacketBody` and `MessageType` gain new variants; `ApiContext` / `EventContext` / `ServerConnectionContext` gain an `auth_context` field. All other signatures unchanged.
- **JS SDK API**: additive — `WscallClientConfig.credential` / `withCredential()`, `K_AUTH_REQUEST` / `K_AUTH_RESPONSE` / `buildAuthRequest` exports.

## [0.5.1] - 2026-07-28

> **Protocol v3** (wire-format change): the per-frame `encryption` byte has been removed from the frame header. Encryption mode is now a connection-level property determined at connection setup (PSK config or ECDH handshake). Frame header shrinks from 6 bytes to 5 bytes (`frame_len:u32 | message_type:u8`). **0.5.1 nodes cannot interoperate with ≤0.5.0 nodes at the wire level.** The Rust public API signatures are unchanged.

### Changed

1. **Frame header reduced to 5 bytes** — removed the `encryption:u8` byte; the frame layout is now `frame_len:u32 | message_type:u8 | payload`. Every frame saves 1 byte of fixed overhead.
2. **`FrameCodec` gains `wire_encryption` field** — the connection-level encryption mode is stored in the codec instance. `with_chacha20_key()` / `with_aes256_key()` automatically set it. `encode()` and `decode()` use `self.wire_encryption` instead of a per-frame byte.
3. **`FrameCodec::wire_encryption()` accessor** added.
4. JS SDK `FrameCodec`: `encode(body)` no longer accepts an `encryption` parameter; the codec's `wireEncryption` property (set by `withChaCha20Key` / `withAes256Key`) governs encryption. `decode()` returns `{ messageType, body }` (no `encryption` field).
5. Documentation (README, framework-instruction, plan) updated to reference Protocol v3.

### Compatibility

- **Wire protocol**: breaking (v3 ≠ v2 frame offsets). All endpoints (Rust server, Rust client, JS client) must be upgraded together.
- **Rust public API**: non-breaking — `PacketEnvelope.encryption` field retained as metadata; all method signatures unchanged.
- **JS SDK API**: `FrameCodec.encode()` drops the second parameter (internal usage only; `WscallClient` callers unaffected).

## [0.5.0] - 2026-07-27

> **⚠️ BREAKING RELEASE**: This release introduces public API breaking changes (SemVer minor bump under 0.x). The wire protocol is **unchanged** — 0.5.0 nodes interoperate with 0.4.x nodes at the protocol level. However, the Rust public API and the JS SDK API have changed; downstream code must be updated. All four Rust crates must be upgraded **together**. The companion `wscall-client-js` SDK received matching changes.

### Breaking Changes

1. **`FileAttachment.data` is now `Bytes`** — changed from `Vec<u8>` to `bytes::Bytes` (reference-counted immutable buffer). Clone is a cheap refcount bump; `Bytes::slice()` enables zero-copy sub-range access. Manual `Serialize`/`Deserialize` impl (wire format unchanged).
2. **`FrameCodec::decode` accepts `Bytes` by value** — signature changed from `decode(&self, frame: &[u8])` to `decode(&self, frame: Bytes)`. The plaintext path uses `frame.slice(6..)` for zero-copy payload extraction (no allocation); the encrypted path decrypts into a fresh `Bytes`. Aligns with tungstenite 0.30's `Message::Binary(Bytes)`.
3. **`on_event` handler receives `Arc<EventMessage>`** — the event handler signature changed from `Fn(EventMessage)` to `Fn(Arc<EventMessage>)`. Multiple handlers share the same allocation via `Arc::clone` (refcount bump) instead of per-handler deep copies.
4. **Unified `WscallClient::connect(url, config)`** — a new `WscallClientConfig` struct bundles `codec`, `default_encryption`, `auto_reconnect`, and `use_ecdh`. The single `connect(url, config)` entry point replaces the previous six connect variants.
5. **Deprecated legacy connect methods** — `connect(url)`, `connect_with_auto_reconnect`, `connect_with_chacha20`, `connect_with_aes256`, `connect_with_ecdh`, and `connect_with_settings` are all `#[deprecated(since = "0.5.0")]` and forward to the new unified path.

### Added

1. `WscallClientConfig` struct with `Default` (ECDH + ChaCha20 + auto-reconnect), convenience constructors (`ecdh()`, `plaintext()`, `psk_chacha20(key)`, `psk_aes256(key)`), and builder methods (`with_codec`, `with_default_encryption`, `with_auto_reconnect`, `with_use_ecdh`).
2. **Client-side failover** — `WscallClientConfig.failover_urls` field (with `with_failover_url` / `with_failover_urls` builders) accepts backup server URLs. On connect and reconnect the client iterates through `[primary] + failover_urls` starting from the last successfully connected index (sticky failover), providing automatic failover for multi-node deployments without external load balancers.
3. `wscall-protocol` now depends on the `bytes` crate (workspace dependency).
4. `FileAttachment::inline_bytes` accepts `impl Into<Bytes>` for ergonomic construction.
5. JS SDK: `WscallClientConfig` class with static factories (`ecdh()`, `plaintext()`, `pskChaCha20(key)`, `pskAes256(key)`) and builder methods (including `withFailoverUrl` / `withFailoverUrls`); unified `WscallClient.connect(url, config)` entry point with matching failover support.

### Changed

1. Protocol decode path: plaintext frames use `Bytes::slice()` for zero-copy payload access; attachment binary sections use `data.slice(pos..pos+len)` instead of `to_vec()`.
2. Client `WscallClient` struct stores a single `config: WscallClientConfig` field instead of four separate fields.
3. `decode_frame` free function signature updated to accept `Bytes`.

## [0.4.1] - 2026-07-26

A non-breaking performance release. Fully compatible with `0.4.0` — no public API or wire-protocol changes; the four crates interoperate with `0.4.0` nodes and can be upgraded independently. The companion `wscall-client-js` received matching codec optimizations in its own repository.

### Changed

1. **Protocol single-pass deserialization** — `PacketBody::deserialize` parses the JSON object once and moves fields out directly, removing the previous `Value::deserialize` + `serde_json::from_value` double traversal of nested `params` / `data` / `metadata` / `receipt` trees.
2. **Protocol single-buffer frame encoding** — the plaintext path builds the final frame in one buffer (`serde_json::to_writer` straight into the frame with in-place length backpatching), eliminating the intermediate JSON buffer and repeated full-buffer copies; the encrypted path drops the intermediate JSON buffer as well.
3. **Zero-copy typed routes** — `typed_route` / `validated_route` now bind params by moving the `Value` out of the context (`mem::take`) instead of deep-cloning the whole params tree on every request. Public `bind` / `bind_and_validate` / `bind_validated` are unchanged.
4. **Concurrent server lifecycle handlers** — `on_connected` / `on_disconnected` handlers now run concurrently via `join_all`, so a slow handler no longer delays connection establishment or teardown.
5. **Stronger reconnect jitter** — client reconnect jitter now uses OS randomness (`getrandom`) instead of wall-clock nanoseconds, de-correlating clients that reconnect in the same instant.
6. **Spawned client event dispatch** — inbound `EventEmit` packets are handled in a dedicated task so a slow event handler cannot block the read loop; API responses / event acks stay inline.
7. **Static client metadata** — outbound request/event metadata is built once behind a `OnceLock` and cloned thereafter, avoiding repeated JSON object construction per call.

### Added

1. `wscall-client` now depends on `getrandom` (workspace dependency) for reconnect jitter randomness.

## [0.4.0] - 2026-07-27

> **⚠️ BREAKING RELEASE**: This release upgrades the wire protocol to "protocol v2" (binary composite frames) and reworks the on-wire format of event data and attachments. It is **incompatible** with 0.3.0 and earlier: old clients/servers cannot interoperate with 0.4.0 nodes. `wscall`, `wscall-server`, `wscall-client`, and `wscall-protocol` must all be upgraded **together**, and the companion JS SDK must be a `wscall-client-js` build that supports protocol v2. Read the breaking changes below before upgrading.

### Breaking Changes

1. **Protocol v2: binary composite frames** — the frame payload changed from plain JSON text to a composite layout of `meta_len:u32 + JSON bytes + att_count:u8 + raw binary attachment sections`, eliminating Base64 encoding overhead for attachments. The wire format is incompatible with 0.3.0.
2. **Attachments no longer use the JSON `a` field** — attachments travel as raw binary sections within the frame; the `a` key no longer appears in the JSON envelope. Parameters reference attachments via `{"$file": "<id>"}`.
3. **Removed the `si` (storage_id) field** — `PacketBody::EventEmit` drops the `storage_id: Option<u64>` field; the `si` key no longer appears in the JSON envelope.
4. **Event `d` (data) is now strictly a JSON object** — `PacketBody::EventEmit.data` changed from `serde_json::Value` to `Map<String, Value>`: it always serializes as a JSON object and rejects strings and other non-object types on deserialization.
5. **`m` (metadata) is now optional** — the field is omitted from serialization when metadata is empty (`null` or `{}`).
6. **Removed persisted-event push APIs** — `ServerHandle::broadcast_persisted_event` and `ServerHandle::send_persisted_event_to` are gone (their capability is folded into `broadcast_event` / `send_event_to`).
7. **Removed storage_id accessors** — the server-side `EventContext::storage_id()` accessor and the client-side `EventMessage.storage_id` field are removed.
8. **Event push signatures changed** — the `data` parameter of `ServerHandle::broadcast_event` / `send_event_to` and `WscallClient::send_event` changed from `Value` to `Map<String, Value>`; `EventContext::data()` now returns `&Map<String, Value>`.

### Added

1. `FrameCodec` binary composite-frame codec, built via `plaintext()` / `with_chacha20_key()` / `with_aes256_key()` and `with_max_frame_bytes()`.
2. `FileAttachment` type (`inline_text` / `inline_bytes` / `param_ref` / `size`) transmitted as raw binary sections.
3. `MessageType` / `EncryptionKind` enums and the attachment-carrying `PacketEnvelope` / `PacketBody` packet structures.
4. Dynamic frame size limit: `DEFAULT_MAX_FRAME_BYTES` (default 100 MiB), configurable on the server via `WscallServer::with_max_frame_bytes()`.
5. Oversized inbound frames now return a 413 error response frame (`request_id=0`, `code="frame_too_large"`) **without closing the connection**, so subsequent requests still work; the integration test `frame_size_limit.rs` covers this behavior.

### Changed

1. The WebSocket-layer `max_message_size` / `max_frame_size` is set to `max_frame_bytes + 1 MiB` of headroom so oversized frames reach the WSCALL-layer check.
2. Event data `d` is always a JSON object; internal events such as the `system.notice` connection notification now use object payloads.

## [0.3.0] - 2026-07-26

### Added

1. **ECDH dynamic key agreement** — X25519-based per-connection session key negotiation. No pre-shared key required; each connection derives a unique 32-byte ChaCha20-Poly1305 key via `SHA-256("wscall-ecdh-v1" || shared_secret)`.
2. `WscallServer::with_ecdh()` builder to enable ECDH mode on the server.
3. `WscallClient::connect_with_ecdh(url)` for ECDH client connections.
4. `EcdhKeypair` type in `wscall-protocol` for X25519 keypair generation and session key derivation.
5. `derive_session_key(shared_secret)` and `parse_peer_public(bytes)` helper functions in `wscall-protocol`.
6. `ECDH_DOMAIN_TAG` and `ECDH_KEY_LEN` constants in `wscall-protocol`.
7. `ServerOutbound::Packet` variant for per-connection codec encoding in ECDH mode.
8. `ClientEntry` struct in `wscall-server` storing per-connection codec and encryption kind.
9. `ProtocolError::InvalidEcdhPublicKey` and `ProtocolError::EcdhHandshake` error variants.
10. `--ecdh` command-line flag on `demo_server` and `demo_client` examples for ECDH mode.
11. ECDH re-export in the `wscall` facade crate (`EcdhKeypair`, `ECDH_DOMAIN_TAG`, `ECDH_KEY_LEN`, `derive_session_key`, `parse_peer_public`).

### Changed

1. Server connection table now stores `ClientEntry` (sender + optional per-connection codec + encryption) instead of bare `mpsc::Sender`.
2. In ECDH mode, `broadcast_event` and `send_event_to` dispatch `ServerOutbound::Packet` so the writer task encodes with the per-connection session codec.
3. New workspace dependencies: `x25519-dalek` (ECDH) and `sha2` (session key KDF).

### Security

1. ECDH mode provides forward secrecy: each connection uses a fresh X25519 keypair; reconnects generate new session keys automatically.
2. Session keys are never transmitted over the wire — only public keys are exchanged.

## [0.2.0] - 2026-07-25

### Breaking Changes

1. `PacketBody::ApiRequest.request_id` and `PacketBody::ApiResponse.request_id` changed from `String` to `u64`.
2. `PacketBody::EventEmit.event_id` and `PacketBody::EventAck.event_id` changed from `String` to `u64`.
3. `PacketBody::EventEmit` gained a new `storage_id: Option<u64>` field.
4. `ApiContext::request_id()` now returns `u64` instead of `&str`.
5. `EventContext::event_id()` now returns `u64` instead of `&str`.
6. `ExceptionContext.request_id` changed from `Option<String>` to `Option<u64>`.
7. `EventMessage.event_id` changed from `String` to `u64`.
8. `wscall-client` no longer depends on the `uuid` crate.

### Added

1. Compact JSON wire format with single-letter keys and numeric `k` discriminator (`0`=ApiRequest, `1`=EventEmit, `2`=ApiResponse, `3`=EventAck), reducing per-frame overhead.
2. Per-connection `AtomicU64` counters for `request_id`/`event_id`, serialized as JSON numbers (1–6 bytes) instead of 26-byte UUIDv7 strings.
3. Optional `si` (Storage ID) field on `EventEmit` for server-pushed persisted events (e.g. chat messages stored in a database).
4. `ServerHandle::broadcast_persisted_event(name, data, attachments, storage_id)` for broadcasting events with a storage ID.
5. `ServerHandle::send_persisted_event_to(connection_id, name, data, attachments, storage_id)` for targeted push with a storage ID.
6. `EventContext::storage_id()` accessor on the server side.
7. `EventMessage.storage_id` field on the client side.
8. `WscallClient::connect_with_auto_reconnect(url, auto_reconnect)` for explicit control over reconnection behavior.
9. `auto_reconnect` parameter (default `true`) governing whether the client supervisor retries after unexpected disconnects.
10. `framework-instruction.md` comprehensive framework documentation covering protocol, server, client, and performance model.

### Changed

1. `connection_id` now uses UUIDv7 (time-ordered) instead of UUIDv4, improving index locality.
2. Client reconnect strategy upgraded from linear (+1s per attempt) to exponential backoff (3s → 6s → 12s …, cap 30s) with random sub-second jitter to avoid thundering-herd reconnect storms.
3. Server request/event handling is now fully concurrent: each inbound API request or event spawns an independent `tokio::spawn` task with a per-connection semaphore (`max_in_flight`, default 64), eliminating head-of-line blocking.
4. `broadcast_event` encodes the frame exactly once and shares it as `Bytes` across all recipients (zero-copy broadcast).
5. All outbound frames are pre-encoded at dispatch time; the writer task only ships bytes.
6. Client pending map replaced `Mutex<HashMap>` with lock-free `DashMap<u64, PendingSender>`.
7. Client writer handle replaced `RwLock<Option<Sender>>` with `ArcSwapOption` for lockless reads.
8. Client event handlers now run concurrently via `join_all` instead of serially.
9. Protocol codec caches cipher instances (`Arc<Aes256Gcm>` / `Arc<ChaCha20Poly1305>`) to avoid repeated key schedules.
10. Frame decode borrows the plaintext payload slice directly (`Cow`) instead of cloning.
11. Server connection table uses `DashMap` for lock-free concurrent reads during broadcast.
12. Server sets `TCP_NODELAY` on accept for low-latency small-frame RPC.
13. Server supports `with_max_connections(n)` to cap concurrent connections with natural backpressure.
14. Hot-path logging migrated from `println!` to `tracing` to avoid stdout lock contention.

### Removed

1. `uuid` dependency removed from `wscall-client` (no longer needed after counter-based IDs).

## [0.1.1] - 2026-04-12

### Added

1. Explicit client lifecycle callbacks with `on_connected` and `on_disconnected`.
2. Explicit server lifecycle callbacks with `on_connected` and `on_disconnected`.
3. Integration tests covering lifecycle notifications and client reconnection recovery.

### Changed

1. Client connections now automatically reconnect after unexpected disconnects.
2. Reconnect retry delay now starts at 3 seconds, increases by 1 second per attempt, and caps at 30 seconds.
3. README, release guide, and crate usage examples now document the lifecycle APIs and `0.1.1` installation versions.

## [0.1.0] - 2026-04-09

### Added

1. Initial public WSCALL workspace release.
2. Cargo workspace with `wscall-protocol`, `wscall-server`, `wscall-client`, and facade crate `wscall`.
3. Shared protocol crate for frame codec, encryption, packet envelope, and attachment model.
4. Protocol support for plaintext, ChaCha20-Poly1305, and AES256-GCM frame transport.
5. API request-response and event emit-ack message flows.
6. Inline Base64 attachment transport with JSON file references.
7. Reusable server framework with routes, filters, validation helpers, exception mapping, and event broadcasting.
8. Reusable client SDK with request correlation, event acknowledgement handling, and event subscriptions.
9. Facade crate examples for demo server, demo client, and end-to-end quick start.
10. CI workflow for formatting, clippy, and tests.
11. Release documentation and publish-order guidance for the crate family.