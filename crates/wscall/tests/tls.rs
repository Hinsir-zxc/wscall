#![cfg(all(feature = "client", feature = "server", feature = "tls"))]

//! TLS termination inside the server: what the listener accepts, what it rejects,
//! and how a stalled handshake is reclaimed.
//!
//! The certificate is a throwaway self-signed one generated per test, so the
//! client side builds its own rustls connector around it instead of relying on
//! the webpki root bundle.

use std::io;
use std::marker::Unpin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async, connect_async};
// The rustls re-export is exercised here on purpose: downstream code is meant to
// reach the provider through the facade rather than pin a matching version itself.
use wscall::rustls::{
    self, RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use wscall::{EncryptionKind, FrameCodec, PacketBody, PacketEnvelope, ServerError, WscallServer};

/// Distinct from the other suites' ranges so a full `cargo test` run never
/// collides on a port.
static NEXT_PORT: AtomicU16 = AtomicU16::new(29700);

fn next_port() -> u16 {
    NEXT_PORT.fetch_add(1, Ordering::Relaxed)
}

/// A self-signed certificate for `localhost` plus its private key, both in the
/// PEM shape an ACME client writes.
struct TestCert {
    cert_pem: String,
    key_pem: String,
    der: CertificateDer<'static>,
}

impl TestCert {
    fn new() -> Self {
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed certificate should be generated");
        Self {
            cert_pem: issued.cert.pem(),
            key_pem: issued.key_pair.serialize_pem(),
            der: issued.cert.der().clone(),
        }
    }
}

/// A connector that trusts exactly the supplied certificate, or no certificate at
/// all when passed `None`.
fn tls_connector(root: Option<CertificateDer<'static>>) -> Arc<TlsConnector> {
    let mut roots = RootCertStore::empty();
    if let Some(root) = root {
        roots
            .add(root)
            .expect("test certificate should be a trust anchor");
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("supported protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(TlsConnector::from(Arc::new(config)))
}

/// Performs the TCP plus TLS half of a client connection.
async fn tls_stream(port: u16, connector: &Arc<TlsConnector>) -> io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("tcp connect");
    let name = ServerName::try_from("localhost").expect("localhost is a valid server name");
    connector.connect(name, tcp).await
}

/// Reads frames until the next API response arrives, skipping server-pushed
/// events, for any stream the WebSocket layer was built on.
async fn next_api_response<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> PacketBody
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let codec = FrameCodec::plaintext();
    loop {
        let message = timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("timed out waiting for a frame")
            .expect("connection closed unexpectedly")
            .expect("websocket error");
        let Message::Binary(bytes) = message else {
            continue;
        };
        let packet = codec.decode(bytes).expect("frame should decode");
        if matches!(packet.body, PacketBody::ApiResponse { .. }) {
            return packet.body;
        }
    }
}

fn echo_request(route: &str, message: &str) -> PacketEnvelope {
    PacketEnvelope::with_encryption(
        PacketBody::ApiRequest {
            request_id: 1,
            route: route.to_string(),
            params: json!({ "message": message }),
            attachments: Vec::new(),
            metadata: json!({}),
        },
        EncryptionKind::None,
    )
}

/// A TLS listener serves the full request path, proving application frames travel
/// inside the encrypted session rather than the socket merely upgrading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_listener_carries_a_full_rpc_round_trip() {
    let port = next_port();
    let address = format!("127.0.0.1:{port}");
    let cert = TestCert::new();

    let mut server = WscallServer::new()
        .with_tls_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())
        .expect("tls material should be accepted");
    assert!(server.is_tls(), "a configured acceptor must be reported");
    server.route("system.echo", |ctx| async move {
        Ok(json!({ "message": ctx.param("message") }))
    });
    tokio::spawn(async move { server.listen(&address).await });
    sleep(Duration::from_millis(150)).await;

    let connector = tls_connector(Some(cert.der.clone()));
    let (mut ws, _) = client_async(
        format!("wss://localhost:{port}/socket"),
        tls_stream(port, &connector)
            .await
            .expect("tls handshake should succeed"),
    )
    .await
    .expect("websocket upgrade over tls");

    let codec = FrameCodec::plaintext();
    let frame = codec
        .encode(&echo_request("system.echo", "over tls"))
        .expect("encode");
    ws.send(Message::Binary(frame.into()))
        .await
        .expect("send request");

    match next_api_response(&mut ws).await {
        PacketBody::ApiResponse {
            ok,
            status,
            data,
            request_id,
            ..
        } => {
            assert!(ok, "rpc over tls should succeed");
            assert_eq!(status, 200);
            assert_eq!(request_id, 1);
            assert_eq!(data["message"], json!("over tls"));
        }
        other => panic!("expected an api response, got {other:?}"),
    }
}

/// A plaintext client must not be able to drive a TLS listener, and must learn
/// that quickly rather than sitting on the socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_client_is_rejected_by_a_tls_listener() {
    let port = next_port();
    let address = format!("127.0.0.1:{port}");
    let cert = TestCert::new();

    let server = WscallServer::new()
        .with_tls_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())
        .expect("tls material should be accepted")
        .with_handshake_timeout(Duration::from_millis(500));
    tokio::spawn(async move { server.listen(&address).await });
    sleep(Duration::from_millis(150)).await;

    let outcome = timeout(
        Duration::from_secs(5),
        connect_async(format!("ws://localhost:{port}/socket")),
    )
    .await;
    match outcome {
        Err(_) => panic!("the plaintext upgrade hung instead of failing fast"),
        Ok(Ok(_)) => panic!("a plaintext upgrade must not succeed against a tls listener"),
        Ok(Err(_)) => {}
    }
}

/// Bad certificate material is reported while the server is being assembled, so a
/// deployment typo cannot wait until a client shows up.
#[tokio::test]
async fn broken_tls_material_fails_before_listen() {
    let cert = TestCert::new();
    let other = TestCert::new();

    let mismatched =
        WscallServer::new().with_tls_pem(cert.cert_pem.as_bytes(), other.key_pem.as_bytes());
    let error = match mismatched {
        Ok(_) => panic!("a mismatched certificate/key pair must be rejected"),
        Err(error) => error,
    };
    match error {
        ServerError::TlsConfig(message) => {
            assert!(!message.is_empty(), "the error should explain the failure");
        }
        other => panic!("expected a tls configuration error, got {other}"),
    }

    let empty = WscallServer::new().with_tls_pem(b"", b"");
    assert!(
        matches!(empty, Err(ServerError::TlsConfig(_))),
        "empty PEM input must be rejected"
    );

    let keyless = WscallServer::new().with_tls_pem(cert.cert_pem.as_bytes(), b"");
    assert!(
        matches!(keyless, Err(ServerError::TlsConfig(_))),
        "a certificate without a private key must be rejected"
    );
}

/// Verification is real: a client that does not trust the leaf certificate is
/// turned away, so enabling TLS cannot silently degrade into "ignore the cert".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_certificate_is_not_accepted_by_the_client() {
    let port = next_port();
    let address = format!("127.0.0.1:{port}");
    let cert = TestCert::new();

    let server = WscallServer::new()
        .with_tls_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())
        .expect("tls material should be accepted");
    tokio::spawn(async move { server.listen(&address).await });
    sleep(Duration::from_millis(150)).await;

    let untrusting = tls_connector(None);
    let error = tls_stream(port, &untrusting)
        .await
        .expect_err("an unknown certificate must fail verification");
    assert!(
        !error.to_string().is_empty(),
        "the handshake failure should carry a reason"
    );
}

/// A client that finishes the TCP connect but never sends a ClientHello must be
/// dropped once the handshake budget runs out, without stalling the accept loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_tls_handshake_is_reclaimed_and_the_listener_stays_usable() {
    let port = next_port();
    let address = format!("127.0.0.1:{port}");
    let cert = TestCert::new();

    let server = WscallServer::new()
        .with_tls_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())
        .expect("tls material should be accepted")
        .with_handshake_timeout(Duration::from_millis(300));
    let listen_address = address.clone();
    tokio::spawn(async move { server.listen(&listen_address).await });
    sleep(Duration::from_millis(150)).await;

    let mut stalled = TcpStream::connect(&address).await.expect("tcp connect");
    let mut sink = [0u8; 16];
    let read = timeout(Duration::from_secs(5), stalled.read(&mut sink))
        .await
        .expect("the stalled connection should be closed rather than held open");
    assert_eq!(
        read.expect("reading the close should succeed"),
        0,
        "the server is expected to close a handshake it gave up on"
    );

    // The listener must still accept a well-behaved connection afterwards.
    let connector = tls_connector(Some(cert.der.clone()));
    let (mut ws, _) = timeout(
        Duration::from_secs(5),
        client_async(
            format!("wss://localhost:{port}/socket"),
            tls_stream(port, &connector)
                .await
                .expect("tls handshake should succeed"),
        ),
    )
    .await
    .expect("the accept loop should still be running")
    .expect("websocket upgrade over tls after a stalled attempt");
    ws.close(None).await.ok();
}

/// `is_tls` is the contract callers use to pick a scheme, and it has to exist and
/// report false when no acceptor was configured.
#[tokio::test]
async fn is_tls_tracks_the_configured_listener_mode() {
    let plain = WscallServer::new();
    assert!(!plain.is_tls(), "the default listener stays plaintext");

    let cert = TestCert::new();
    let secured = plain
        .with_tls_pem(cert.cert_pem.as_bytes(), cert.key_pem.as_bytes())
        .expect("tls material should be accepted");
    assert!(secured.is_tls());
}
