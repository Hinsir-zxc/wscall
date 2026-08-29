use std::time::Duration;

use serde_json::{Map, Value};
use thiserror::Error;
use wscall_protocol::{
    EncryptionKind, ErrorPayload, FileAttachment, FrameCodec, PacketEnvelope, ProtocolError,
};

pub(crate) enum ClientOutbound {
    Packet(PacketEnvelope),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Default request/response timeout for `call` / `send_event`.
///
/// Long-running workloads (large file transfers, heavy computation, big
/// database queries) routinely exceed this; override with
/// [`WscallClientConfig::with_request_timeout`] or per-call via
/// [`CallOptions::with_timeout`].
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle timeout before an unanswered connection is dropped.
pub(crate) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Default heartbeat (protocol ping) interval.
pub(crate) const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Default reconnect exponential backoff base delay.
pub(crate) const DEFAULT_RECONNECT_BASE_DELAY: Duration = Duration::from_secs(3);
/// Default reconnect exponential backoff upper bound.
pub(crate) const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
/// Default timeout for the ECDH key exchange and auth handshake phases.
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for establishing a [`WscallClient`](crate::WscallClient) connection.
///
/// Bundles all user-tunable connection parameters into a single value type.
/// Use [`WscallClientConfig::default()`] for the recommended secure defaults
/// (ECDH dynamic key agreement + ChaCha20-Poly1305 + auto-reconnect), or
/// construct a custom configuration with the builder-style `with_*` methods.
///
/// Timeout and pacing knobs (`request_timeout`, `handshake_timeout`,
/// `heartbeat_interval`, `idle_timeout`, `reconnect_base_delay`,
/// `reconnect_max_delay`) all default to the previous built-in constants, so
/// upgrading does not change behavior unless you override them.
///
/// # Examples
///
/// ```rust
/// use std::time::Duration;
/// use wscall_client::WscallClientConfig;
///
/// // Default: ECDH + ChaCha20 + auto-reconnect
/// let config = WscallClientConfig::default();
///
/// // Long-running workloads need a longer request timeout
/// let config = WscallClientConfig::ecdh()
///     .with_request_timeout(Duration::from_secs(120));
///
/// // Pre-shared ChaCha20 key, no ECDH
/// let config = WscallClientConfig::psk_chacha20([0x42; 32]);
///
/// // Plaintext (no encryption, useful for development)
/// let config = WscallClientConfig::plaintext();
/// ```
#[derive(Clone, Debug)]
pub struct WscallClientConfig {
    /// Frame codec carrying encryption keys and size limits.
    pub codec: FrameCodec,
    /// Encryption mode applied to outbound frames.
    pub default_encryption: EncryptionKind,
    /// Whether the supervisor automatically reconnects after an unexpected
    /// disconnect (exponential backoff + jitter).
    pub auto_reconnect: bool,
    /// Whether to perform an ECDH X25519 handshake on connect. When `true`,
    /// the `codec` field is ignored for key material; a fresh session key is
    /// negotiated per connection.
    pub use_ecdh: bool,
    /// Failover server URLs tried in order when the primary URL (passed to
    /// [`WscallClient::connect`](crate::WscallClient::connect)) is unreachable.
    /// On each connection attempt the client iterates through
    /// `[primary] + failover_urls` starting from the last successfully
    /// connected index, providing automatic failover for multi-node deployments.
    pub failover_urls: Vec<String>,
    /// Optional credential string (e.g. a token) submitted to the server
    /// during the handshake phase. When the server has an `auth_handler`
    /// configured, it validates this credential before the connection is
    /// fully established. Leave as `None` when the server does not require
    /// authentication.
    pub credential: Option<String>,
    /// Default timeout applied to `call` / `send_event` while waiting for a
    /// response or event ACK. Defaults to 10s; raise it for long-running
    /// workloads (large file transfers, heavy computation, big database
    /// queries). Individual calls can override this via
    /// [`CallOptions::with_timeout`].
    pub request_timeout: Duration,
    /// Timeout for the ECDH key exchange and the auth handshake during
    /// connection setup. Defaults to 10s.
    pub handshake_timeout: Duration,
    /// Interval between protocol-level keep-alive pings. Defaults to 15s.
    /// Must stay well below `idle_timeout` (and the server's idle timeout)
    /// or the connection will be dropped as idle.
    pub heartbeat_interval: Duration,
    /// Drop the connection when no inbound frame arrives within this window.
    /// Defaults to 45s.
    pub idle_timeout: Duration,
    /// Base delay of the reconnect exponential backoff (with jitter).
    /// Defaults to 3s.
    pub reconnect_base_delay: Duration,
    /// Upper bound of the reconnect exponential backoff. Defaults to 30s.
    pub reconnect_max_delay: Duration,
    /// Default metadata object attached to every outbound request/event.
    /// `None` keeps the built-in default (`{"client_name": "rust-demo"}`).
    pub metadata: Option<Map<String, Value>>,
}

impl Default for WscallClientConfig {
    /// Recommended secure defaults: ECDH dynamic key agreement (ChaCha20-Poly1305)
    /// with automatic reconnection enabled.
    fn default() -> Self {
        Self {
            codec: FrameCodec::plaintext(),
            default_encryption: EncryptionKind::ChaCha20,
            auto_reconnect: true,
            use_ecdh: true,
            failover_urls: Vec::new(),
            credential: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            reconnect_base_delay: DEFAULT_RECONNECT_BASE_DELAY,
            reconnect_max_delay: DEFAULT_RECONNECT_MAX_DELAY,
            metadata: None,
        }
    }
}

impl WscallClientConfig {
    /// Creates a configuration with the recommended secure defaults
    /// (identical to [`Default`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Convenience: ECDH dynamic key agreement (the default).
    pub fn ecdh() -> Self {
        Self::default()
    }

    /// Convenience: plaintext transport with no encryption.
    /// Suitable for local development and testing only.
    pub fn plaintext() -> Self {
        Self {
            codec: FrameCodec::plaintext(),
            default_encryption: EncryptionKind::None,
            use_ecdh: false,
            ..Self::default()
        }
    }

    /// Convenience: pre-shared ChaCha20-Poly1305 key (no ECDH handshake).
    pub fn psk_chacha20(key: [u8; 32]) -> Self {
        Self {
            codec: FrameCodec::plaintext().with_chacha20_key(key),
            default_encryption: EncryptionKind::ChaCha20,
            use_ecdh: false,
            ..Self::default()
        }
    }

    /// Convenience: pre-shared AES-256-GCM key (no ECDH handshake).
    pub fn psk_aes256(key: [u8; 32]) -> Self {
        Self {
            codec: FrameCodec::plaintext().with_aes256_key(key),
            default_encryption: EncryptionKind::Aes256,
            use_ecdh: false,
            ..Self::default()
        }
    }

    /// Builder: override the frame codec.
    pub fn with_codec(mut self, codec: FrameCodec) -> Self {
        self.codec = codec;
        self
    }

    /// Builder: override the default outbound encryption mode.
    pub fn with_default_encryption(mut self, encryption: EncryptionKind) -> Self {
        self.default_encryption = encryption;
        self
    }

    /// Builder: enable or disable automatic reconnection.
    pub fn with_auto_reconnect(mut self, enabled: bool) -> Self {
        self.auto_reconnect = enabled;
        self
    }

    /// Builder: enable or disable ECDH dynamic key agreement.
    pub fn with_use_ecdh(mut self, enabled: bool) -> Self {
        self.use_ecdh = enabled;
        self
    }

    /// Builder: append a single failover URL (can be called multiple times).
    ///
    /// When the primary URL is unreachable, the client tries failover URLs
    /// in the order they were added.
    pub fn with_failover_url(mut self, url: impl Into<String>) -> Self {
        self.failover_urls.push(url.into());
        self
    }

    /// Builder: set the full failover URL list (replaces any previously added).
    pub fn with_failover_urls(mut self, urls: Vec<String>) -> Self {
        self.failover_urls = urls;
        self
    }

    /// Builder: set the credential string submitted to the server during the
    /// handshake phase.
    ///
    /// When the server has an `auth_handler` configured, it validates this
    /// credential (e.g. a bearer token) before the connection is fully
    /// established. Authentication failures surface as
    /// [`ClientError::AuthFailed`] from `connect`.
    pub fn with_credential(mut self, credential: impl Into<String>) -> Self {
        self.credential = Some(credential.into());
        self
    }

    /// Builder: override the default request/event-ACK timeout.
    ///
    /// Defaults to 10s. Raise it for long-running workloads (large file
    /// transfers, heavy computation, big database queries); individual calls
    /// can still deviate via [`CallOptions::with_timeout`].
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Builder: override the ECDH / auth handshake timeout.
    ///
    /// Defaults to 10s. Covers both the X25519 public key exchange and the
    /// AuthRequest -> AuthResponse round trip during connection setup.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Builder: override the keep-alive ping interval.
    ///
    /// Defaults to 15s. Keep it well below `idle_timeout` (and the server's
    /// idle timeout) or the connection will be dropped as idle. Values below
    /// 1ms are clamped to 1ms.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Builder: override how long to wait for an inbound frame before
    /// treating the connection as idle and dropping it.
    ///
    /// Defaults to 45s.
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Builder: override the reconnect exponential backoff base delay.
    ///
    /// Defaults to 3s. The actual sleep is `base * 2^(attempt-1)` capped at
    /// `reconnect_max_delay`, plus a random sub-second jitter. Values below
    /// 1ms are clamped to 1ms to avoid a reconnect busy loop.
    pub fn with_reconnect_base_delay(mut self, delay: Duration) -> Self {
        self.reconnect_base_delay = delay;
        self
    }

    /// Builder: override the reconnect exponential backoff upper bound.
    ///
    /// Defaults to 30s.
    pub fn with_reconnect_max_delay(mut self, delay: Duration) -> Self {
        self.reconnect_max_delay = delay;
        self
    }

    /// Builder: set the default metadata object attached to every outbound
    /// request/event.
    ///
    /// Defaults to `{"client_name": "rust-demo"}`. Individual calls can
    /// override it via [`CallOptions::with_metadata`].
    pub fn with_metadata(mut self, metadata: Map<String, Value>) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Per-call overrides for [`WscallClient::call_with`](crate::WscallClient::call_with)
/// and [`WscallClient::send_event_with`](crate::WscallClient::send_event_with).
///
/// Mirrors the JS SDK's per-call `options` argument. All fields are optional;
/// unset fields fall back to the client-wide
/// [`WscallClientConfig`] defaults.
///
/// # Examples
///
/// ```rust,no_run
/// # use std::time::Duration;
/// # use wscall_client::{CallOptions, WscallClient, WscallClientConfig};
/// # async fn example(client: &WscallClient) {
/// // A single slow operation with its own timeout (e.g. a large export)
/// let options = CallOptions::new().with_timeout(Duration::from_secs(300));
/// let _ = client
///     .call_with("reports.export", serde_json::json!({}), Vec::new(), options)
///     .await;
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct CallOptions {
    /// Timeout for this call only; overrides
    /// [`WscallClientConfig::request_timeout`].
    pub timeout: Option<Duration>,
    /// Metadata attached to this request/event only; overrides
    /// [`WscallClientConfig::metadata`].
    pub metadata: Option<Map<String, Value>>,
}

impl CallOptions {
    /// Creates an empty options set (everything falls back to defaults).
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: override the timeout for this call only.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Builder: override the metadata for this call only.
    pub fn with_metadata(mut self, metadata: Map<String, Value>) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// Lifecycle payload emitted when the client establishes a websocket session.
#[derive(Clone, Debug)]
pub struct ClientConnectionEvent {
    /// Connected websocket URL.
    pub url: String,
}

/// Lifecycle payload emitted when the client loses its websocket session.
#[derive(Clone, Debug)]
pub struct ClientDisconnectEvent {
    /// Disconnected websocket URL.
    pub url: String,
    /// Human-readable disconnect reason.
    pub reason: String,
    /// Whether the client will keep trying to reconnect.
    pub will_reconnect: bool,
    /// Delay before the next reconnect attempt when reconnect is enabled.
    pub retry_after: Option<Duration>,
}

/// Server-originated event delivered to a registered client event handler.
#[derive(Clone)]
pub struct EventMessage {
    /// Event correlation id (per-connection u64 counter).
    pub event_id: u64,
    /// Event name.
    pub name: String,
    /// Event data object.
    pub data: Map<String, Value>,
    /// Attachments sent with the event.
    pub attachments: Vec<FileAttachment>,
    /// Raw metadata payload.
    pub metadata: Value,
}

/// Errors produced by the reusable WSCALL client.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("websocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("client disconnected")]
    Disconnected,
    #[error("connection closed: {0}")]
    ConnectionClosed(String),
    #[error("connection idle timeout")]
    IdleTimeout,
    #[error("request timed out")]
    Timeout,
    #[error("remote error: {0:?}")]
    Remote(ErrorPayload),
    #[error("authentication failed: {0:?}")]
    AuthFailed(ErrorPayload),
}
