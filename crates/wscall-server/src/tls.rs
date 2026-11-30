//! TLS plumbing for the listening socket.
//!
//! [`MaybeTlsStream`] is always available so the per-connection pipeline can be
//! written once against a single type; only the `Tls` variant and the
//! configuration helpers disappear when the crate's `tls` feature is off. With
//! the feature off, nothing in this module pulls in rustls and the server keeps
//! accepting plain TCP exactly as before.

use std::io;
use std::pin::Pin;
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[cfg(feature = "tls")]
use rustls::ServerConfig;
#[cfg(feature = "tls")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
#[cfg(feature = "tls")]
use tokio_rustls::server::TlsStream;

#[cfg(feature = "tls")]
use crate::ServerError;

/// An accepted connection before the WebSocket upgrade: either plain TCP or a
/// TCP stream that already carries a TLS session.
///
/// Modelling this as a two-variant enum instead of making the upgrade, the ECDH
/// exchange and the reader/writer split generic over the stream keeps a type
/// parameter out of every signature in the crate, at the cost of one `match` per
/// IO trait method.
#[derive(Debug)]
pub(crate) enum MaybeTlsStream {
    Plain(TcpStream),
    // Boxed: the TLS session is far larger than the socket it wraps, and this
    // enum is moved into every spawned connection task.
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream<TcpStream>>),
}

// Re-pinning each field is sound because `TcpStream` is `Unpin`, which makes the
// `TlsStream` wrapper `Unpin` too.
impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            MaybeTlsStream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            MaybeTlsStream::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            MaybeTlsStream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            MaybeTlsStream::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            MaybeTlsStream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "tls")]
            MaybeTlsStream::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            MaybeTlsStream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            MaybeTlsStream::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Builds a server configuration from PEM-encoded certificate material.
///
/// `cert_pem` holds the leaf certificate followed by any intermediates (an
/// ACME "fullchain" file works as-is); `key_pem` holds the private key in
/// PKCS#8 or SEC1 form, which covers what certbot writes out.
///
/// A certificate/key mismatch surfaces here rather than at `listen` time, so a
/// broken deployment fails while the server is still being assembled instead of
/// after routes and handlers have already been registered.
#[cfg(feature = "tls")]
pub(crate) fn server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, ServerError> {
    let mut cert_reader = cert_pem;
    let mut key_reader = key_pem;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(ServerError::TlsConfig(
            "no certificate found in the PEM input".to_string(),
        ));
    }
    let key = rustls_pemfile::private_key(&mut key_reader)?.ok_or_else(|| {
        ServerError::TlsConfig("no private key found in the PEM input".to_string())
    })?;
    server_config(certs, key)
}

/// Assembles a [`ServerConfig`] from already parsed PEM items.
#[cfg(feature = "tls")]
fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, ServerError> {
    // An explicit provider is required: `ServerConfig::builder()` reads the
    // process-wide default provider, which panics when more than one provider
    // is linked into the binary, and the rustls that tokio-tungstenite depends
    // on is declared with `default-features = false` and so carries no provider
    // of its own.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ServerError::TlsConfig(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| {
            ServerError::TlsConfig(format!("certificate and key were rejected: {error}"))
        })?;
    Ok(Arc::new(config))
}
