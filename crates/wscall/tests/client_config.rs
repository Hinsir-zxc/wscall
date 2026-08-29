#![cfg(all(feature = "client", feature = "server"))]

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::time::sleep;
use wscall::{CallOptions, ClientError, WscallClient, WscallClientConfig, WscallServer};

static NEXT_PORT: AtomicU16 = AtomicU16::new(29300);

fn next_address() -> (String, String) {
    let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    (
        format!("127.0.0.1:{port}"),
        format!("ws://127.0.0.1:{port}/socket"),
    )
}

#[test]
fn client_config_defaults_match_previous_builtin_constants() {
    let config = WscallClientConfig::default();
    assert_eq!(config.request_timeout, Duration::from_secs(10));
    assert_eq!(config.handshake_timeout, Duration::from_secs(10));
    assert_eq!(config.heartbeat_interval, Duration::from_secs(15));
    assert_eq!(config.idle_timeout, Duration::from_secs(45));
    assert_eq!(config.reconnect_base_delay, Duration::from_secs(3));
    assert_eq!(config.reconnect_max_delay, Duration::from_secs(30));
    assert!(config.metadata.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_timeout_config_shorter_than_handler_succeeds() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        // Simulate a slow operation (large query / heavy computation).
        server.route("slow.query", |_ctx| async move {
            sleep(Duration::from_millis(300)).await;
            Ok(json!({ "done": true }))
        });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    // The default 10s timeout would also pass; a raised timeout must not
    // regress the happy path, and a config below the handler duration
    // must time out.
    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext()
            .with_auto_reconnect(false)
            .with_request_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("client should connect");

    let response = client
        .call("slow.query", json!({}), Vec::new())
        .await
        .expect("call within request_timeout should succeed");
    assert_eq!(response["done"], true);

    client.close().await.expect("close should succeed");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_timeout_config_expires_on_slow_handler() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        server.route("slow.query", |_ctx| async move {
            sleep(Duration::from_millis(300)).await;
            Ok(json!({ "done": true }))
        });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext()
            .with_auto_reconnect(false)
            .with_request_timeout(Duration::from_millis(100)),
    )
    .await
    .expect("client should connect");

    let error = client
        .call("slow.query", json!({}), Vec::new())
        .await
        .expect_err("call should time out");
    assert!(matches!(error, ClientError::Timeout), "got: {error:?}");

    client.close().await.expect("close should succeed");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_call_timeout_overrides_and_extends_config_default() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        server.route("slow.query", |_ctx| async move {
            sleep(Duration::from_millis(300)).await;
            Ok(json!({ "done": true }))
        });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext()
            .with_auto_reconnect(false)
            // Config default too short for this handler...
            .with_request_timeout(Duration::from_millis(100)),
    )
    .await
    .expect("client should connect");

    // ...but a single long-running call opts into its own timeout.
    let response = client
        .call_with(
            "slow.query",
            json!({}),
            Vec::new(),
            CallOptions::new().with_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("per-call timeout should override the config default");
    assert_eq!(response["done"], true);

    // A per-call timeout below the config default must still expire.
    let error = client
        .call_with(
            "slow.query",
            json!({}),
            Vec::new(),
            CallOptions::new().with_timeout(Duration::from_millis(100)),
        )
        .await
        .expect_err("short per-call timeout should expire");
    assert!(matches!(error, ClientError::Timeout), "got: {error:?}");

    client.close().await.expect("close should succeed");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extreme_timing_values_do_not_break_the_client() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        server.route("system.echo", |ctx| async move {
            Ok(json!({ "route": ctx.route() }))
        });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    // Degenerate timing values must be clamped (heartbeat floors at 1ms so
    // the ticker task cannot panic; the reconnect base floors at 1ms so a
    // reconnect cannot busy-loop) instead of killing the client.
    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext()
            .with_auto_reconnect(false)
            .with_heartbeat_interval(Duration::ZERO)
            .with_reconnect_base_delay(Duration::ZERO)
            .with_request_timeout(Duration::from_secs(5)),
    )
    .await
    .expect("client should connect with degenerate timing values");

    let response = client
        .call("system.echo", json!({}), Vec::new())
        .await
        .expect("call should succeed");
    assert_eq!(response["route"], "system.echo");

    client.close().await.expect("close should succeed");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_metadata_reaches_server_and_per_call_overrides() {
    let (address, url) = next_address();

    let server_task = tokio::spawn(async move {
        let mut server = WscallServer::new();
        // Echo the request metadata back so the client can assert on it.
        server.route("meta.echo", |ctx| async move {
            Ok(Value::Object(
                ctx.metadata().as_object().cloned().unwrap_or_default(),
            ))
        });
        server.listen(&address).await
    });
    sleep(Duration::from_millis(100)).await;

    let mut default_metadata = Map::new();
    default_metadata.insert("tenant".to_string(), json!("acme"));
    let client = WscallClient::connect(
        &url,
        WscallClientConfig::plaintext()
            .with_auto_reconnect(false)
            .with_metadata(default_metadata),
    )
    .await
    .expect("client should connect");

    // Config-level default metadata is attached to every call.
    let response = client
        .call("meta.echo", json!({}), Vec::new())
        .await
        .expect("call should succeed");
    assert_eq!(response["tenant"], "acme");

    // A per-call metadata object replaces the default for that call only.
    let mut per_call = Map::new();
    per_call.insert("tenant".to_string(), json!("globex"));
    per_call.insert("request_id".to_string(), json!(42));
    let response = client
        .call_with(
            "meta.echo",
            json!({}),
            Vec::new(),
            CallOptions::new().with_metadata(per_call),
        )
        .await
        .expect("call_with should succeed");
    assert_eq!(response["tenant"], "globex");
    assert_eq!(response["request_id"], 42);

    client.close().await.expect("close should succeed");
    server_task.abort();
}
