//! Slow-client (slow-loris) protection of the HTTP server loop (KRG-SEC-18).

use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn start(
    header_timeout: Duration,
) -> Result<(std::net::SocketAddr, tokio::sync::oneshot::Sender<()>), Box<dyn std::error::Error>> {
    start_with_limit(header_timeout, korgan::MAX_OPEN_CONNECTIONS).await
}

async fn start_with_limit(
    header_timeout: Duration,
    max_open_connections: usize,
) -> Result<(std::net::SocketAddr, tokio::sync::oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let app = Router::new().route("/ping", get(|| async { "pong" }));
    tokio::spawn(async move {
        let _ = korgan::serve_with_limits(
            listener,
            app,
            async {
                let _ = rx.await;
            },
            Duration::from_secs(2),
            korgan::ConnectionLimits {
                header_read_timeout: header_timeout,
                max_open_connections,
            },
        )
        .await;
    });
    Ok((addr, tx))
}

#[tokio::test]
async fn connection_with_incomplete_headers_is_closed_after_the_header_timeout() -> TestResult {
    let (addr, _stop) = start(Duration::from_millis(500)).await?;

    let mut slow = TcpStream::connect(addr).await?;
    slow.write_all(b"GET /ping HTTP/1.1\r\nHost: x\r\nX-Slow: ")
        .await?;

    let started = Instant::now();
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(5), slow.read(&mut buf)).await?;
    // Either an HTTP 408 or a plain close is acceptable; what matters is that
    // the server gave up long before our own 5 s patience ran out.
    assert!(read.is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "server kept an incomplete-header connection open for {:?}",
        started.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn well_behaved_clients_are_unaffected_and_shutdown_is_graceful() -> TestResult {
    let (addr, stop) = start(Duration::from_millis(500)).await?;

    let mut ok = TcpStream::connect(addr).await?;
    ok.write_all(b"GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await?;
    let mut body = String::new();
    ok.read_to_string(&mut body).await?;
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.ends_with("pong"), "{body}");

    let _ = stop.send(());
    // New connections are refused (or immediately dropped) after shutdown.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let refused = TcpStream::connect(addr).await.is_err();
    assert!(refused, "listener must be closed after shutdown");
    Ok(())
}

/// Returns how long the server kept `stream` open after `prefix` was sent.
async fn time_until_closed(
    addr: std::net::SocketAddr,
    prefix: &[u8],
) -> Result<Option<Duration>, Box<dyn std::error::Error>> {
    let mut slow = TcpStream::connect(addr).await?;
    if !prefix.is_empty() {
        slow.write_all(prefix).await?;
    }
    let started = Instant::now();
    let mut buf = Vec::new();
    // Reads until EOF; an HTTP/2 server may send a SETTINGS frame first.
    match tokio::time::timeout(Duration::from_secs(4), slow.read_to_end(&mut buf)).await {
        Ok(_) => Ok(Some(started.elapsed())),
        Err(_) => Ok(None),
    }
}

/// KRG-SEC-30: the request-head timeout belongs to the HTTP/1 state machine,
/// which only starts once the protocol has been detected. A client that sends
/// nothing, or a strict prefix of the HTTP/2 preface, must not be able to pin
/// a socket and a task forever before that point.
#[tokio::test]
async fn sec_30_connection_silent_before_protocol_detection_is_closed() -> TestResult {
    let (addr, _stop) = start(Duration::from_millis(500)).await?;
    for (label, prefix) in [
        ("no bytes at all", &b""[..]),
        ("one preface byte", &b"P"[..]),
        ("partial preface", &b"PRI * HTTP/2.0\r\n\r\nSM"[..]),
    ] {
        let closed = time_until_closed(addr, prefix).await?;
        assert!(closed.is_some(), "{label}: connection was never closed");
    }
    Ok(())
}

/// KRG-SEC-39: open connections are capped. A client over the limit waits in the kernel's queue
/// and is served as soon as a connection closes; shutdown still works while the server is full.
#[tokio::test]
async fn sec_39_open_connections_are_capped() -> TestResult {
    async fn ping(stream: &mut TcpStream) -> Result<String, Box<dyn std::error::Error>> {
        stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        let mut buf = [0u8; 512];
        let read = stream.read(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf[..read]).into_owned())
    }

    // The header timeout is long, so only the cap can explain the waiting.
    let (addr, stop) = start_with_limit(Duration::from_secs(30), 2).await?;
    let mut first = TcpStream::connect(addr).await?;
    let mut second = TcpStream::connect(addr).await?;
    assert!(ping(&mut first).await?.starts_with("HTTP/1.1 200"));
    assert!(ping(&mut second).await?.starts_with("HTTP/1.1 200"));

    let mut third = TcpStream::connect(addr).await?;
    let early = tokio::time::timeout(Duration::from_millis(500), ping(&mut third)).await;
    assert!(early.is_err(), "the connection over the limit was served");

    drop(first);
    let mut buf = [0u8; 512];
    let read = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf)).await??;
    assert!(buf[..read].starts_with(b"HTTP/1.1 200"));

    // Full again: the accept loop is waiting for a slot and must still notice the shutdown.
    let _ = stop.send(());
    let read = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf)).await??;
    assert_eq!(read, 0, "idle connections are closed on shutdown");
    Ok(())
}
