//! IAM service library: application assembly and integration-test surface.
//!
//! Layering (dependencies point inward only):
//! `adapters -> application -> ports -> domain`.

pub mod adapters;
pub mod application;
pub mod bootstrap;
pub mod config;
pub mod domain;
pub mod ports;
pub mod security;
pub mod telemetry;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::{Extension, Router};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::Sleep;
use tower::ServiceExt as _;

pub use crate::adapters::inbound::cli;
use crate::adapters::inbound::http::{RouterError, build_router};
use crate::config::Settings;

/// Errors raised while running the HTTP server.
#[derive(Debug, Error)]
pub enum ServeError {
    /// The server terminated with an I/O error.
    #[error("http server error: {0}")]
    Io(#[from] std::io::Error),
}

/// Assembles the application router from validated settings.
///
/// # Errors
///
/// Returns [`RouterError`] when the router cannot be configured.
pub fn build_app(settings: Arc<Settings>) -> Result<Router, RouterError> {
    let (state, worker) =
        bootstrap::build_state(settings).map_err(RouterError::StateInitialization)?;

    let (_stop_tx, stop_rx) = watch::channel(false);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(worker.run(stop_rx));
    }

    build_router(state)
}

/// Builds the router for the dedicated metrics listener
/// (`server.metrics_addr`): `GET /metrics` only, no application state.
pub fn build_metrics_router() -> Router {
    Router::new().route(
        "/metrics",
        axum::routing::get(adapters::inbound::http::handlers::metrics::metrics),
    )
}

/// Maximum time a client may take to deliver a complete request head
/// (request line + headers) before the connection is dropped. Defends against
/// slow-loris style resource exhaustion; `TimeoutLayer` only starts counting
/// once the head has been parsed.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default for [`ConnectionLimits::max_open_connections`].
pub const MAX_OPEN_CONNECTIONS: usize = 8192;

/// What a client may hold on to before and between requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Time allowed for protocol detection and for a complete HTTP/1.1 request head.
    pub header_read_timeout: Duration,
    /// Open connections per listener. Further clients wait in the kernel's accept queue.
    pub max_open_connections: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: HEADER_READ_TIMEOUT,
            max_open_connections: MAX_OPEN_CONNECTIONS,
        }
    }
}

/// Serves `app` on `listener` until `shutdown` resolves, then drains in-flight
/// requests for at most `grace` before returning.
///
/// # Errors
///
/// Returns [`ServeError::Io`] when the server fails.
pub async fn serve<F>(
    listener: TcpListener,
    app: Router,
    shutdown: F,
    grace: Duration,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with_limits(listener, app, shutdown, grace, ConnectionLimits::default()).await
}

/// First bytes of every HTTP/2 connection (RFC 9113 section 3.4).
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A stream that fails with `TimedOut` unless the client reveals its protocol in time.
///
/// hyper's `header_read_timeout` belongs to the HTTP/1 state machine, which only exists once
/// the protocol is known. Protocol detection itself waits without a limit for as long as the
/// bytes received so far (possibly none) are a prefix of the HTTP/2 preface, so an idle
/// socket would be held forever.
struct DetectionDeadline<S> {
    stream: S,
    /// `None` once detection is over; the stream is a plain pass-through from then on.
    deadline: Option<Pin<Box<Sleep>>>,
    /// How many preface bytes the client has sent so far.
    matched: usize,
}

impl<S> DetectionDeadline<S> {
    fn new(stream: S, limit: Duration) -> Self {
        Self {
            stream,
            deadline: Some(Box::pin(tokio::time::sleep(limit))),
            matched: 0,
        }
    }

    /// Accounts for newly received bytes and disarms the deadline once they settle the protocol.
    fn observe(&mut self, received: &[u8]) {
        let expected = HTTP2_PREFACE.get(self.matched..).unwrap_or_default();
        let still_ambiguous = received.len() < expected.len() && expected.starts_with(received);
        if still_ambiguous {
            self.matched = self.matched.saturating_add(received.len());
        } else {
            self.deadline = None;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DetectionDeadline<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let already_filled = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        let Some(deadline) = this.deadline.as_mut() else {
            return polled;
        };
        match polled {
            Poll::Ready(Ok(())) => {
                let received = buf.filled().get(already_filled..).unwrap_or_default();
                this.observe(received);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if deadline.as_mut().poll(cx).is_ready() => {
                Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DetectionDeadline<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Like [`serve`], with an explicit request-head read timeout.
///
/// # Errors
///
/// Returns [`ServeError::Io`] when the server fails.
pub async fn serve_with_limits<F>(
    listener: TcpListener,
    app: Router,
    shutdown: F,
    grace: Duration,
    limits: ConnectionLimits,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let ConnectionLimits {
        header_read_timeout,
        max_open_connections,
    } = limits;
    let slots = Arc::new(Semaphore::new(
        max_open_connections.min(Semaphore::MAX_PERMITS),
    ));

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));

    let graceful = GracefulShutdown::new();
    let mut shutdown = Box::pin(shutdown);

    loop {
        // Taken before accepting: at the limit, new clients stay in the kernel's queue instead
        // of using up file descriptors that the database and Redis pools need as well.
        let slot = tokio::select! {
            slot = slots.clone().acquire_owned() => match slot {
                Ok(slot) => slot,
                // The semaphore is never closed.
                Err(_) => break,
            },
            () = &mut shutdown => break,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(error) => {
                    // Typically EMFILE/ENFILE: back off instead of spinning.
                    tracing::warn!(%error, "failed to accept connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        // Best effort: latency tuning only.
        let _ = stream.set_nodelay(true);

        let service = TowerToHyperService::new(
            app.clone()
                .layer(Extension(ConnectInfo(peer)))
                .map_request(|request: Request<Incoming>| request.map(Body::new)),
        );
        let stream = DetectionDeadline::new(stream, header_read_timeout);
        let connection = graceful.watch(
            builder
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .into_owned(),
        );
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%peer, %error, "connection terminated with an error");
            }
            drop(slot);
        });
    }

    // Stop accepting, then drain in-flight requests for at most `grace`.
    drop(listener);
    tokio::select! {
        () = graceful.shutdown() => {}
        () = tokio::time::sleep(grace) => {
            tracing::warn!(
                grace_secs = grace.as_secs(),
                "graceful shutdown period elapsed; terminating remaining connections"
            );
        }
    }
    Ok(())
}

/// Resolves when the process receives `SIGINT` (Ctrl-C) or `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
