use super::*;
use std::{
    io::Cursor,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::ReadBuf;
use tokio_rustls::rustls::server::Acceptor;

const MAX_PREFIX: usize = 64 * 1024;

// The transparent ingress must be able to replay the bytes consumed while
// identifying the protocol, even when it chooses an opaque TCP tunnel.
struct Prefixed<S> {
    io: S,
    prefix: Bytes,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn tls_host<S: AsyncRead + Unpin>(io: &mut S, prefix: &mut Vec<u8>) -> Option<String> {
    let mut acceptor = Acceptor::default();
    let mut chunk = [0; 4096];
    while prefix.len() < MAX_PREFIX {
        let n = io.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        prefix.extend_from_slice(&chunk[..n]);
        let mut cursor = Cursor::new(&chunk[..n]);
        while (cursor.position() as usize) < n {
            if acceptor.read_tls(&mut cursor).ok()? == 0 {
                return None;
            }
            if let Some(accepted) = acceptor.accept().ok()? {
                return accepted
                    .client_hello()
                    .server_name()
                    .map(str::to_ascii_lowercase);
            }
        }
    }
    None
}

async fn is_http<S: AsyncRead + Unpin>(io: &mut S, prefix: &mut Vec<u8>) -> bool {
    let mut chunk = [0; 256];
    while prefix.len() < 32 {
        let Ok(n) = io.read(&mut chunk).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        prefix.extend_from_slice(&chunk[..n]);
        if let Some(space) = prefix.iter().position(|b| *b == b' ') {
            return space > 0 && space <= 32 && Method::from_bytes(&prefix[..space]).is_ok();
        }
        if prefix.iter().any(|b| !b.is_ascii_graphic()) {
            return false;
        }
    }
    false
}

pub(super) async fn serve<S>(mut io: S, destination: SocketAddr, c: Context)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let mut prefix = Vec::new();
    if destination.port() == 80 {
        let http = timeout(Duration::from_secs(3), is_http(&mut io, &mut prefix))
            .await
            .unwrap_or(false);
        let io = Prefixed {
            io,
            prefix: prefix.into(),
        };
        if http {
            serve_http(io, destination, c).await;
        } else {
            tunnel(io, destination, None, c, start).await;
        }
        return;
    }

    let host = timeout(Duration::from_secs(5), tls_host(&mut io, &mut prefix))
        .await
        .ok()
        .flatten();
    let io = Prefixed {
        io,
        prefix: prefix.into(),
    };
    if let Some(host) = host.as_ref() {
        let inspect = c.db.tls.read().unwrap().should_inspect(host);
        let tls = if inspect {
            c.db.ca
                .read()
                .unwrap()
                .as_ref()
                .and_then(|ca| ca.acceptor(host).ok())
        } else {
            None
        };
        if let Some(tls) = tls {
            let rec = Record {
                row: Row {
                    ts: now(),
                    method: "CONNECT".into(),
                    url: format!("https://{host}/"),
                    source: c.source.clone(),
                    protocol: "TLS".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
            serve_inspected_tls(io, c, host.clone(), host.clone(), tls, rec, start).await;
            return;
        }
    }
    tunnel(io, destination, host.as_deref(), c, start).await;
}

async fn serve_http<S>(io: S, destination: SocketAddr, c: Context)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: Request<Incoming>| {
        let c = c.clone();
        async move {
            let authority = req
                .uri()
                .authority()
                .map(|v| v.as_str())
                .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
                .map(str::to_owned)
                .unwrap_or_else(|| destination.to_string());
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            let Ok(auth) = authority.parse::<hyper::http::uri::Authority>() else {
                return Ok::<_, Infallible>(reply(400, "Invalid Host"));
            };
            if !path.starts_with('/')
                || auth.as_str().contains('@')
                || looped(auth.host(), auth.port_u16().unwrap_or(80), &c)
            {
                return Ok(reply(400, "Invalid transparent HTTP target"));
            }
            let url = format!("http://{auth}{path}");
            Ok(if is_ws_upgrade(&req) {
                websocket_proxy(req, c, url.replacen("http://", "ws://", 1), false).await
            } else {
                forward(req, c, url).await
            })
        }
    });
    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(io), service)
        .await;
}

async fn tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    destination: SocketAddr,
    host: Option<&str>,
    c: Context,
    start: Instant,
) {
    let upstream = timeout(Duration::from_secs(15), TcpStream::connect(destination)).await;
    let connected = matches!(upstream, Ok(Ok(_)));
    if !c.db.is_paused(&c.source_key) {
        c.db.record(Record {
            row: Row {
                ts: now(),
                method: "CONNECT".into(),
                url: format!(
                    "{}://{}/",
                    if destination.port() == 443 {
                        "https"
                    } else {
                        "http"
                    },
                    host.map(str::to_owned)
                        .unwrap_or_else(|| destination.to_string())
                ),
                source: c.source.clone(),
                protocol: "TCP".into(),
                status: if connected { 200 } else { 502 },
                note: if connected {
                    "透明 TCP 隧道，未解析正文".into()
                } else {
                    "无法连接原始目标".into()
                },
                ms: start.elapsed().as_millis() as u64,
                ..Default::default()
            },
            ..Default::default()
        });
    }
    if let Ok(Ok(mut upstream)) = upstream {
        let _ = tokio::io::copy_bidirectional(&mut io, &mut upstream).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn identifies_tls_without_losing_client_hello() {
        use tokio_rustls::rustls::{
            pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore,
        };
        let config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("api.example.com").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let mut input = hello.as_slice();
        let mut prefix = Vec::new();
        assert_eq!(
            tls_host(&mut input, &mut prefix).await.as_deref(),
            Some("api.example.com")
        );
        let mut replay = Prefixed {
            io: input,
            prefix: prefix.into(),
        };
        let mut bytes = Vec::new();
        replay.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, hello);
    }

    #[tokio::test]
    async fn authenticated_transparent_http_uses_existing_capture_store() {
        let db = Store::new(":memory:").unwrap();
        let server = listen(
            "127.0.0.1:0".parse().unwrap(),
            "mu1".into(),
            "MuMu 1".into(),
            None,
            db.clone(),
        )
        .await
        .unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (io, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(io),
                    service_fn(|_| async { Ok::<_, Infallible>(reply(200, "transparent-ok")) }),
                )
                .await;
        });

        async fn connect(server: &Server, token: &str) -> (TcpStream, String) {
            let mut stream = TcpStream::connect(server.addr).await.unwrap();
            stream.write_all(format!("CONNECT 192.0.2.1:80 HTTP/1.1\r\nHost: 192.0.2.1:80\r\nX-FlowLens-Transparent: {token}\r\n\r\n").as_bytes()).await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(stream.read_u8().await.unwrap());
            }
            (stream, String::from_utf8(header).unwrap())
        }
        let (_, denied) = connect(&server, "incorrect").await;
        assert!(denied.starts_with("HTTP/1.1 403"));
        let (mut stream, accepted) = connect(&server, &server.transparent_token).await;
        assert!(accepted.starts_with("HTTP/1.1 200"));
        stream
            .write_all(
                format!("GET /direct HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&response).contains("transparent-ok"));
        let rows = db.list(0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].url, format!("http://{target}/direct"));
        assert_eq!(rows[0].source, "MuMu 1");
    }
}
