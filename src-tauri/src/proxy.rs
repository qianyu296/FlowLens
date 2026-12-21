use crate::store::*;
use futures_util::StreamExt;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Bytes, Frame, Incoming},
    service::service_fn,
    HeaderMap, Method, Request, Response,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    convert::Infallible,
    io::Read,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
type Out = UnsyncBoxBody<Bytes, std::io::Error>;
const LIMIT: usize = 512 * 1024;
pub struct Server {
    pub addr: SocketAddr,
    token: CancellationToken,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.token.cancel()
    }
}
#[derive(Clone)]
struct Context {
    source_key: String,
    source: String,
    addr: SocketAddr,
    db: Arc<Store>,
    client: reqwest::Client,
    token: CancellationToken,
}
fn client() -> Res<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(err)
}
pub async fn listen(
    addr: SocketAddr,
    source_key: String,
    source: String,
    allowed: Option<IpAddr>,
    db: Arc<Store>,
) -> Res<Server> {
    listen_with(addr, source_key, source, allowed, db, client()?).await
}
async fn listen_with(
    addr: SocketAddr,
    source_key: String,
    source: String,
    allowed: Option<IpAddr>,
    db: Arc<Store>,
    client: reqwest::Client,
) -> Res<Server> {
    if !addr.ip().is_loopback()
        && !allowed.is_some_and(|i| matches!(i,IpAddr::V4(v) if v.is_private()))
    {
        return Err("请指定测试设备的局域网 IPv4 地址".into());
    }
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!(
                "端口 {} 已被其他程序占用，请更换监听端口后重试",
                addr.port()
            )
        } else {
            err(e)
        }
    })?;
    let addr = listener.local_addr().map_err(err)?;
    let token = CancellationToken::new();
    let ctx = Context {
        db,
        source_key,
        source,
        addr,
        client,
        token: token.clone(),
    };
    tokio::spawn(async move {
        let limit = Arc::new(tokio::sync::Semaphore::new(256));
        loop {
            let result = tokio::select! {
                _ = ctx.token.cancelled() => break,
                result = listener.accept() => result
            };
            let (stream, peer) = match result {
                Ok(pair) => pair,
                Err(e) => {
                    *ctx.db.error.lock().unwrap() = format!("监听异常，正在重试 · {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };
            if allowed.is_some_and(|ip| ip != peer.ip()) {
                continue;
            }
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                continue;
            };
            let c = ctx.clone();
            let cancel = ctx.token.clone();
            tokio::spawn(async move {
                let _guard = permit;
                let service = service_fn(move |req| entry(req, c.clone()));
                let server = hyper::server::conn::http1::Builder::new();
                let work = server
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades();
                tokio::select! {_=cancel.cancelled()=>{},_=work=>{}}
            });
        }
    });
    Ok(Server { addr, token })
}
fn reply(code: u16, text: &str) -> Response<Out> {
    Response::builder()
        .status(code)
        .body(
            Full::new(Bytes::copy_from_slice(text.as_bytes()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}
fn looped(host: &str, port: u16, c: &Context) -> bool {
    port == c.addr.port()
        && (c.addr.ip().is_unspecified()
            || host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip == c.addr.ip()))
}
fn reply_cert(der: &[u8]) -> Response<Out> {
    Response::builder()
        .status(200)
        .header("content-type", "application/x-x509-ca-cert")
        .header(
            "content-disposition",
            "attachment; filename=\"FlowLens-Local.cer\"",
        )
        .body(
            Full::new(Bytes::copy_from_slice(der))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}
async fn entry(mut req: Request<Incoming>, c: Context) -> Result<Response<Out>, Infallible> {
    if req.uri().to_string() == "/ping" {
        return Ok(reply(200, "FlowLens ready"));
    }
    let is_cert_req = req.method() == Method::GET
        && ((req.uri().host().is_none() && matches!(req.uri().path(), "/cert" | "/flowlens-ca.cer"))
            || req.uri().host().is_some_and(|h| {
                h.eq_ignore_ascii_case("flowlens.local") || h.eq_ignore_ascii_case("flowlens.cert")
            }));
    if is_cert_req {
        return Ok(match c.db.ca.read().unwrap().as_ref() {
            Some(ca) => reply_cert(&ca.der),
            None => reply(503, "FlowLens CA not initialized yet"),
        });
    }
    if req.method() != Method::CONNECT {
        let Some(host) = req.uri().host() else {
            return Ok(reply(400, "FlowLens expects a proxy request"));
        };
        if req.uri().scheme_str() != Some("http")
            || looped(host, req.uri().port_u16().unwrap_or(80), &c)
        {
            return Ok(reply(400, "Unsupported proxy target"));
        }
        let url = req.uri().to_string();
        return Ok(forward(req, c, url).await);
    }
    let Some(auth) = req.uri().authority().cloned() else {
        return Ok(reply(400, "Missing host"));
    };
    let host = auth.host().trim_matches(['[', ']']).to_ascii_lowercase();
    let port = auth.port_u16().unwrap_or(443);
    if looped(&host, port, &c) || auth.as_str().contains('@') {
        return Ok(reply(400, "Invalid destination"));
    }
    let inspect = c.db.tls.read().unwrap().should_inspect(&host);
    let start = Instant::now();
    let mut rec = Record {
        row: Row {
            ts: now(),
            method: "CONNECT".into(),
            url: format!("https://{auth}/"),
            source: c.source.clone(),
            protocol: "TLS".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut upgrade = hyper::upgrade::on(&mut req);
    let cancel = c.token.clone();
    if inspect {
        let Ok(tls) =
            c.db.ca
                .read()
                .unwrap()
                .as_ref()
                .ok_or_else(|| "未启用证书".to_string())
                .and_then(|ca| ca.acceptor(&host))
        else {
            return Ok(reply(502, "Certificate unavailable"));
        };
        tokio::spawn(async move {
            let work = async {
                let Ok(io) = upgrade.await else { return };
                let io = match timeout(Duration::from_secs(15), tls.accept(TokioIo::new(io))).await
                {
                    Ok(Ok(io)) => io,
                    Err(_) => {
                        rec.row.note = "TLS 握手超时，客户端未完成连接".into();
                        rec.row.ms = start.elapsed().as_millis() as u64;
                        if !c.db.is_paused(&c.source_key) {
                            c.db.record(rec)
                        }
                        return;
                    }
                    Ok(Err(e)) => {
                        let msg = e.to_string();
                        rec.row.note = if msg.contains("AlertReceived")
                            || msg.contains("UnknownCa")
                            || msg.contains("CertificateUnknown")
                            || msg.contains("BadCertificate")
                            || msg.contains("unexpected eof")
                        {
                            format!("TLS 握手被客户端拒绝（未信任证书或存在证书固定） · {msg}")
                        } else {
                            format!("TLS 握手失败 · {msg}")
                        };
                        rec.row.ms = start.elapsed().as_millis() as u64;
                        if !c.db.is_paused(&c.source_key) {
                            c.db.record(rec)
                        }
                        return;
                    }
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/");
                    let url = format!("https://{auth}{path}");
                    let ctx = c.clone();
                    let ok = path.starts_with('/') && ctx.db.tls.read().unwrap().should_inspect(&host);
                    async move {
                        Ok::<_, Infallible>(if ok {
                            forward(req, ctx, url).await
                        } else {
                            reply(421, "Reconnect")
                        })
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(io), service)
                    .await;
            };
            tokio::select! {_=cancel.cancelled()=>{},_=work=>{}}
        });
    } else {
        let result = timeout(
            Duration::from_secs(15),
            TcpStream::connect((host.as_str(), port)),
        )
        .await;
        let ok = matches!(result, Ok(Ok(_)));
        rec.row.status = if ok { 200 } else { 502 };
        rec.row.ms = start.elapsed().as_millis() as u64;
        rec.row.note = if ok {
            "加密隧道，未解析正文"
        } else {
            "无法连接目标主机"
        }
        .into();
        if !c.db.is_paused(&c.source_key) {
            c.db.record(rec)
        }
        let Ok(Ok(mut dst)) = result else {
            return Ok(reply(502, "Connect failed"));
        };
        tokio::spawn(async move {
            tokio::select! {_=cancel.cancelled()=>{},_=async{if let Ok(io)=(&mut upgrade).await{let _=tokio::io::copy_bidirectional(&mut TokioIo::new(io),&mut dst).await;}}=>{}}
        });
    }
    Ok(reply(200, ""))
}

fn headers(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}
fn clean(mut h: HeaderMap) -> HeaderMap {
    if let Some(s) = h
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
    {
        for name in s.split(',') {
            h.remove(name.trim());
        }
    }
    for k in [
        "host",
        "proxy-connection",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
    ] {
        h.remove(k);
    }
    h
}
#[derive(Default)]
struct Preview {
    data: Vec<u8>,
    n: u64,
}
impl Preview {
    fn add(&mut self, b: &[u8]) {
        self.n += b.len() as u64;
        self.data
            .extend_from_slice(&b[..b.len().min(LIMIT - self.data.len())])
    }
    fn finish(&mut self, part: &mut Part) {
        part.bytes = self.n;
        part.truncated = self.n > LIMIT as u64;
        let enc = part
            .headers
            .iter()
            .find(|(k, _)| k == "content-encoding")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let mut data = std::mem::take(&mut self.data);
        if !enc.is_empty() && enc != "identity" {
            let decoder: Box<dyn Read> = match enc {
                "gzip" => Box::new(flate2::read::GzDecoder::new(&data[..])),
                "br" => Box::new(brotli::Decompressor::new(&data[..], 4096)),
                "deflate" => Box::new(flate2::read::ZlibDecoder::new(&data[..])),
                _ => {
                    part.truncated = true;
                    part.text = format!("[未解码的 {enc} 数据]");
                    return;
                }
            };
            let mut buf = vec![];
            if decoder
                .take(LIMIT as u64 + 1)
                .read_to_end(&mut buf)
                .is_err()
                || buf.len() > LIMIT
            {
                part.truncated = true
            }
            buf.truncate(LIMIT);
            data = buf;
        }
        if data.contains(&0) || (!part.truncated && std::str::from_utf8(&data).is_err()) {
            part.text = format!("[二进制内容 · {} 字节]", self.n);
            part.truncated = true
        } else {
            part.text = String::from_utf8_lossy(&data).into_owned()
        }
    }
}
struct Capture {
    db: Arc<Store>,
    record: Option<Record>,
    out: Preview,
    start: Instant,
    complete: bool,
}
impl Drop for Capture {
    fn drop(&mut self) {
        if let Some(mut r) = self.record.take() {
            self.out.finish(&mut r.response);
            r.row.ms = self.start.elapsed().as_millis() as u64;
            r.row.size = self.out.n;
            if !self.complete
                && r.response
                    .headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .and_then(|(_, v)| v.parse::<u64>().ok())
                    != Some(self.out.n)
            {
                r.row.note = "传输中断".into();
                r.response.truncated = true
            }
            self.db.record(r)
        }
    }
}
async fn forward(req: Request<Incoming>, c: Context, url: String) -> Response<Out> {
    let start = Instant::now();
    let enabled = !c.db.is_paused(&c.source_key);
    let (p, body) = req.into_parts();
    let mut r = Record::default();
    r.row = Row {
        ts: now(),
        method: p.method.to_string(),
        url: url.clone(),
        source: c.source.clone(),
        ..Default::default()
    };
    r.request.headers = headers(&p.headers);
    let mut builder = c
        .client
        .request(p.method.clone(), &url)
        .headers(clean(p.headers));
    let input = Arc::new(Mutex::new(Preview::default()));
    if !hyper::body::Body::is_end_stream(&body) {
        let cap = input.clone();
        builder = builder.body(reqwest::Body::wrap_stream(body.into_data_stream().inspect(
            move |b| {
                if enabled {
                    if let Ok(b) = b {
                        cap.lock().unwrap().add(b)
                    }
                }
            },
        )))
    }
    let result = builder.send().await;
    if enabled {
        input.lock().unwrap().finish(&mut r.request)
    }
    let res = match result {
        Ok(res) => res,
        Err(e) => {
            r.row.status = 502;
            r.row.ms = start.elapsed().as_millis() as u64;
            r.row.note = e.without_url().to_string();
            if enabled {
                c.db.record(r)
            }
            return reply(502, "FlowLens upstream failed");
        }
    };
    r.row.status = res.status().as_u16();
    r.row.protocol = format!("{:?}", res.version());
    r.response.headers = headers(res.headers());
    let mut out = Response::builder().status(res.status());
    *out.headers_mut().unwrap() = clean(res.headers().clone());
    let mut cap = Capture {
        db: c.db,
        record: enabled.then_some(r),
        start,
        out: Preview::default(),
        complete: p.method == Method::HEAD
            || res.content_length() == Some(0)
            || matches!(res.status().as_u16(), 204 | 304),
    };
    let mut stream = res.bytes_stream();
    let stream = futures_util::stream::poll_fn(move |cx| {
        use std::task::Poll;
        match stream.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(b))) => {
                if enabled {
                    cap.out.add(&b)
                }
                Poll::Ready(Some(Ok(Frame::data(b))))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(std::io::Error::other(e)))),
            Poll::Ready(None) => {
                cap.complete = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    });
    out.body(StreamBody::new(stream).boxed_unsync()).unwrap()
}
pub async fn replay(db: Arc<Store>, mut r: Record) -> Res<i64> {
    let start = Instant::now();
    let method = Method::from_bytes(r.row.method.as_bytes()).map_err(err)?;
    if method == Method::CONNECT || r.request.truncated {
        return Err("无法重放隧道或截断的请求".into());
    }
    let url = reqwest::Url::parse(&r.row.url).map_err(err)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("请输入不含凭据的 HTTP 或 HTTPS 地址".into());
    }
    let mut h = HeaderMap::new();
    for (k, v) in &r.request.headers {
        h.append(
            hyper::header::HeaderName::from_bytes(k.as_bytes()).map_err(err)?,
            v.parse().map_err(err)?,
        );
    }
    h = clean(h);
    h.remove("content-length");
    h.remove("content-encoding");
    r.request.headers = headers(&h);
    r.request.bytes = r.request.text.len() as u64;
    let body = r.request.text.clone();
    r.row = Row {
        ts: now(),
        source: "重放".into(),
        method: method.to_string(),
        url: url.to_string(),
        ..Default::default()
    };
    let mut res = client()?
        .request(method, url)
        .headers(h)
        .timeout(Duration::from_secs(45))
        .body(body)
        .send()
        .await
        .map_err(|e| err(e.without_url()))?;
    r.row.status = res.status().as_u16();
    r.row.protocol = format!("{:?}", res.version());
    r.response = Part {
        headers: headers(res.headers()),
        ..Default::default()
    };
    let mut data = Preview::default();
    while let Some(b) = res.chunk().await.map_err(err)? {
        data.add(&b)
    }
    data.finish(&mut r.response);
    r.row.size = data.n;
    r.row.ms = start.elapsed().as_millis() as u64;
    db.push(r)
}

#[tokio::test]
async fn scoped_tls_and_passthrough() {
    use crate::tls::Ca;
    let dir = std::env::temp_dir().join(format!("flowlens-https-{}", now()));
    std::fs::create_dir(&dir).unwrap();
    let server_ca = Ca::load(&dir).unwrap();
    let origin_tls = server_ca.acceptor("localhost").unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}/test",
        origin.local_addr().unwrap().port()
    );
    let cert = reqwest::Certificate::from_der(&server_ca.der).unwrap();
    tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = origin.accept().await.unwrap();
            let tls = origin_tls.clone();
            tokio::spawn(async move {
                let io = tls.accept(s).await.unwrap();
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(io),
                        service_fn(|_| async { Ok::<_, Infallible>(reply(200, "ok-tls")) }),
                    )
                    .await;
            });
        }
    });
    let db = Store::new(":memory:").unwrap();
    *db.ca.write().unwrap() = Some(server_ca);
    let upstream = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(cert.clone())
        .build()
        .unwrap();
    let server = listen_with(
        "127.0.0.1:0".parse().unwrap(),
        "test".into(),
        "测试".into(),
        None,
        db.clone(),
        upstream,
    )
    .await
    .unwrap();
    for inspect in [false, true] {
        if inspect {
            *db.tls.write().unwrap() = TlsConfig {
                mode: "list".into(),
                include: vec!["localhost".into()],
                bypass: vec![],
            };
        }
        let c = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{}", server.addr)).unwrap())
            .add_root_certificate(cert.clone())
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        let reply = c.get(&url).send().await.unwrap();
        assert_eq!(reply.version(), hyper::Version::HTTP_2);
        assert_eq!(reply.text().await.unwrap(), "ok-tls");
    }
    let rows = db.list(0).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].method, "CONNECT");
    assert_eq!(rows[1].method, "GET");
    assert_eq!(db.detail(rows[1].id).unwrap().response.text, "ok-tls");
    std::fs::remove_file(dir.join("debug-ca.dpapi")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
