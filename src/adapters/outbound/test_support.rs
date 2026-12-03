//! Loopback HTTP server used by adapter tests to assert what really goes over the wire.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A canned response: status line text and JSON body.
pub(crate) struct Canned {
    pub(crate) status: &'static str,
    pub(crate) body: String,
}

impl Canned {
    pub(crate) fn ok(body: &str) -> Self {
        Self {
            status: "200 OK",
            body: body.to_owned(),
        }
    }
}

/// Serves `script` in order, one connection per entry, then resolves to every raw request
/// (headers and body, lower-cased) in the order received.
///
/// # Errors
///
/// Returns an error if the loopback listener cannot be bound.
pub(crate) async fn serve_script(
    script: Vec<Canned>,
) -> Result<(String, JoinHandle<Result<Vec<String>, std::io::Error>>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let handle = tokio::spawn(async move {
        let mut seen = Vec::with_capacity(script.len());
        for canned in script {
            let (mut socket, _) = listener.accept().await?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            let mut expected: Option<usize> = None;
            loop {
                let read = socket.read(&mut chunk).await?;
                if read == 0 {
                    break;
                }
                buf.extend_from_slice(chunk.get(..read).unwrap_or_default());
                if expected.is_none()
                    && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head =
                        String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).to_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    expected = Some(end.saturating_add(4).saturating_add(length));
                }
                if expected.is_some_and(|total| buf.len() >= total) {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                canned.status,
                canned.body.len(),
                canned.body
            );
            socket.write_all(response.as_bytes()).await?;
            socket.shutdown().await?;
            seen.push(String::from_utf8_lossy(&buf).to_lowercase());
        }
        Ok(seen)
    });
    Ok((base, handle))
}
