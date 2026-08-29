#![cfg(all(feature = "client", feature = "server"))]

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use wscall::{WscallClient, WscallClientConfig, WscallServer};

static NEXT_PORT: AtomicU16 = AtomicU16::new(29400);

fn next_address() -> (String, String) {
    let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    (
        format!("127.0.0.1:{port}"),
        format!("ws://127.0.0.1:{port}/socket"),
    )
}

async fn recv_event<T>(rx: &mut mpsc::UnboundedReceiver<T>, secs: u64) -> T {
    timeout(Duration::from_secs(secs), rx.recv())
        .await
        .expect("timed out waiting for event")
        .expect("event channel closed unexpectedly")
}

/// The server-wide `idle_timeout` must be tunable even without an
/// `auth_handler` (the auth path already had per-connection overrides).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_idle_timeout_config_without_auth() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        // Very short server-wide idle timeout: the server closes the
        // connection ~300ms after the last inbound frame.
        server = server.with_idle_timeout(Duration::from_millis(300));
        server.route("system.echo", |_ctx| async move { Ok(json!({})) });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    // The client sends no frames for a while (heartbeats are every 15s), so
    // the server's idle timeout must kick in and close the socket.
    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext().with_auto_reconnect(false),
    )
    .await
    .expect("client should connect");

    let (disc_tx, mut disc_rx) = mpsc::unbounded_channel();
    client
        .on_disconnected(move |event| {
            let disc_tx = disc_tx.clone();
            async move {
                let _ = disc_tx.send(event.reason);
            }
        })
        .await;

    // First call works while the connection is alive.
    client
        .call("system.echo", json!({}), Vec::new())
        .await
        .expect("call should succeed before idle timeout");

    // Far below the 45s default; proves the configured value is applied.
    let started = Instant::now();
    let reason = recv_event(&mut disc_rx, 10).await;
    assert!(!reason.trim().is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "disconnect should follow the configured idle timeout, not the 45s default"
    );

    server_task.abort();
}

/// The handshake timeout must cover the ECDH public key exchange: a client
/// that connects but never sends its key is dropped after the configured
/// window instead of the hard-coded 10s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_handshake_timeout_on_silent_client() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new()
            .with_ecdh()
            .with_handshake_timeout(Duration::from_millis(300));
        server.route("system.echo", |_ctx| async move { Ok(json!({})) });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    // Raw client: complete the WebSocket upgrade, then stay silent (never
    // sends the 32-byte X25519 public key).
    let (websocket, _response) = connect_async(&url)
        .await
        .expect("ws upgrade should succeed");
    let (_sink, mut stream) = websocket.split();

    let started = Instant::now();
    // The server drops the connection after its handshake timeout.
    let closed = timeout(Duration::from_secs(5), stream.next()).await;
    assert!(
        closed.is_ok(),
        "server should close the silent connection within the handshake timeout"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "drop should follow the configured handshake timeout, not the 10s default"
    );

    server_task.abort();
}

/// The server-initiated heartbeat interval must be tunable: a raw client
/// observes pings at the configured cadence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_heartbeat_interval_config() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new().with_heartbeat_interval(Duration::from_millis(100));
        server.route("system.echo", |_ctx| async move { Ok(json!({})) });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    let (websocket, _response) = connect_async(&url)
        .await
        .expect("ws upgrade should succeed");
    let (mut sink, mut stream) = websocket.split();

    // Count protocol pings within a 1s window (far below the 15s default;
    // at 100ms cadence we expect ~10).
    let mut pings = 0usize;
    let deadline = Duration::from_secs(1);
    let started = Instant::now();
    while started.elapsed() < deadline {
        let remaining = deadline - started.elapsed();
        match timeout(remaining, stream.next()).await {
            Ok(Some(Ok(Message::Ping(_)))) => pings += 1,
            Ok(Some(Ok(_))) => {}
            _ => break,
        }
    }
    let _ = sink.close().await;

    assert!(
        pings >= 3,
        "expected pings at the configured 100ms cadence, got {pings} in 1s"
    );

    server_task.abort();
}
