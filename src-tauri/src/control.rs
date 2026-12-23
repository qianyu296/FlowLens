use crate::{devices::*, proxy, store::*, tls};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{hash_map::RandomState, BTreeMap},
    convert::Infallible,
    hash::BuildHasher,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, Mutex},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ControlInfo {
    pub addr: String,
    pub token: String,
    pub pid: u32,
    pub version: String,
}

pub struct ControlServer {
    #[allow(dead_code)]
    pub addr: SocketAddr,
    file: PathBuf,
    token: CancellationToken,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.token.cancel();
        let _ = std::fs::remove_file(&self.file);
    }
}

pub(crate) fn gen_token() -> String {
    let mut out = String::with_capacity(64);
    for i in 0u64..4 {
        let v = RandomState::new().hash_one(i ^ now());
        use std::fmt::Write;
        let _ = write!(&mut out, "{v:016x}");
    }
    out
}

fn json_resp(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    json_resp(status, json!({ "error": msg.into() }))
}

#[derive(Clone)]
struct Ctx {
    db: Arc<Store>,
    devices: Arc<Mutex<Devices>>,
    dir: PathBuf,
    secret: String,
}

pub async fn start(
    dir: PathBuf,
    db: Arc<Store>,
    devices: Arc<Mutex<Devices>>,
) -> Res<ControlServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(err)?;
    let addr = listener.local_addr().map_err(err)?;
    let secret = gen_token();
    let file = dir.join("control.json");
    let info = ControlInfo {
        addr: addr.to_string(),
        token: secret.clone(),
        pid: std::process::id(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    std::fs::write(&file, serde_json::to_string_pretty(&info).map_err(err)?).map_err(err)?;

    let cancel = CancellationToken::new();
    let ctx = Ctx {
        db,
        devices,
        dir,
        secret,
    };
    let loop_cancel = cancel.clone();
    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = loop_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accept else {
                continue;
            };
            let c = ctx.clone();
            let conn_cancel = loop_cancel.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(req, c.clone()));
                let work = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc);
                tokio::select! {
                    _ = conn_cancel.cancelled() => {}
                    _ = work => {}
                }
            });
        }
    });

    Ok(ControlServer {
        addr,
        file,
        token: cancel,
    })
}

fn ensure_ca(db: &Store, dir: &Path) -> Res<()> {
    let mut ca = db.ca.write().unwrap();
    if ca.is_none() {
        *ca = Some(tls::Ca::load(dir)?);
    }
    Ok(())
}

fn cert_status(db: &Store) -> Value {
    match db.ca.read().unwrap().as_ref() {
        Some(ca) => json!({
            "ready": true,
            "installed": ca.is_installed(),
            "fingerprint": ca.fingerprint
        }),
        None => json!({
            "ready": false,
            "installed": false,
            "fingerprint": ""
        }),
    }
}

fn parse_query(uri: &hyper::Uri) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(q) = uri.query() {
        for (k, v) in reqwest::Url::parse(&format!("http://localhost/?{q}"))
            .map(|u| {
                u.query_pairs()
                    .map(|(a, b)| (a.into_owned(), b.into_owned()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
        {
            map.insert(k, v);
        }
    }
    map
}

async fn read_json<T: for<'de> Deserialize<'de>>(req: Request<Incoming>) -> Res<T> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(err)?
        .to_bytes();
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("请求体超过 2 MB".into());
    }
    serde_json::from_slice(&bytes).map_err(err)
}

async fn handle(req: Request<Incoming>, c: Ctx) -> Result<Response<Full<Bytes>>, Infallible> {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", c.secret) {
        return Ok(err_resp(StatusCode::UNAUTHORIZED, "Unauthorized"));
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let qs = parse_query(req.uri());

    let res = match (method, path.as_str()) {
        (Method::GET, "/v1/status") => handle_status(&c),
        (Method::GET, "/v1/requests") => handle_list(&c, &qs),
        (Method::GET, p) if p.starts_with("/v1/requests/") => {
            let id_str = p.trim_start_matches("/v1/requests/");
            match id_str.parse::<i64>() {
                Ok(id) => handle_detail(&c, id, qs.get("raw").is_some_and(|v| v == "true" || v == "1")),
                Err(_) => Err("无效的请求 ID".into()),
            }
        }
        (Method::POST, p) if p.starts_with("/v1/requests/") && p.ends_with("/star") => {
            let id_str = p
                .trim_start_matches("/v1/requests/")
                .trim_end_matches("/star");
            match id_str.parse::<i64>() {
                Ok(id) => match read_json::<Value>(req).await {
                    Ok(v) => {
                        let star = v.get("star").and_then(|b| b.as_bool()).unwrap_or(true);
                        c.db.sessions("star", id, if star { "true" } else { "false" })
                            .map(|_| json!({ "ok": true, "id": id, "star": star }))
                    }
                    Err(e) => Err(e),
                },
                Err(_) => Err("无效的请求 ID".into()),
            }
        }
        (Method::POST, "/v1/pause") => match read_json::<Value>(req).await {
            Ok(v) => {
                let paused = v.get("paused").and_then(|b| b.as_bool()).unwrap_or(true);
                if let Some(key) = v.get("source").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
                    c.db.pause_source(key, paused);
                    Ok(json!({ "ok": true, "source": key, "paused": paused, "paused_sources": c.db.paused_source_list() }))
                } else {
                    c.db.pause(paused);
                    Ok(json!({ "ok": true, "paused": paused }))
                }
            }
            Err(e) => Err(e),
        },
        (Method::POST, "/v1/clear") => c.db.sessions("clear", 0, "").map(|_| json!({ "ok": true })),
        (Method::GET, "/v1/tls") => Ok(json!({
            "tls": *c.db.tls.read().unwrap(),
            "cert": cert_status(&c.db)
        })),
        (Method::POST, "/v1/tls") => match read_json::<TlsConfig>(req).await {
            Ok(cfg) => handle_set_tls(&c, cfg),
            Err(e) => Err(e),
        },
        (Method::GET, "/v1/sessions") => c.db.sessions("list", 0, "").map(|v| {
            json!({
                "sessions": v.into_iter().map(|(id, name, count)| json!({
                    "id": id,
                    "name": name,
                    "count": count
                })).collect::<Vec<_>>()
            })
        }),
        (Method::POST, "/v1/sessions") => match read_json::<Value>(req).await {
            Ok(v) => {
                let op = v.get("op").and_then(|s| s.as_str()).unwrap_or("list");
                let id = v.get("id").and_then(|n| n.as_i64()).unwrap_or(0);
                let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
                c.db.sessions(op, id, name).map(|list| {
                    json!({
                        "ok": true,
                        "sessions": list.into_iter().map(|(id, name, count)| json!({
                            "id": id,
                            "name": name,
                            "count": count
                        })).collect::<Vec<_>>()
                    })
                })
            }
            Err(e) => Err(e),
        },
        (Method::POST, "/v1/replay") => match read_json::<ReplayReq>(req).await {
            Ok(r) => handle_replay(&c, r).await,
            Err(e) => Err(e),
        },
        (Method::GET, "/v1/mumu") => tokio::task::spawn_blocking(scan)
            .await
            .map_err(err)
            .and_then(|r| r)
            .map(|list| json!({ "instances": list })),
        (Method::GET, "/v1/stats") => Ok(json!({
            "traffic": c.db.traffic_stats(),
            "storage": c.db.storage_stats()
        })),
        (Method::POST, "/v1/device") => match read_json::<DeviceReq>(req).await {
            Ok(r) => handle_device(&c, r).await,
            Err(e) => Err(e),
        },
        _ => return Ok(err_resp(StatusCode::NOT_FOUND, "Not found")),
    };

    Ok(match res {
        Ok(v) => json_resp(StatusCode::OK, v),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    })
}

fn handle_status(c: &Ctx) -> Res<Value> {
    let d = c.devices.lock().unwrap();
    let mut active = BTreeMap::new();
    for (k, (_, v)) in &d.active {
        active.insert(k.clone(), v.clone());
    }
    let pending = d.pending();
    let pending_items = d.pending_details();
    drop(d);
    let addr = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("192.0.2.1:80")?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip().to_string());
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "active": active,
        "pending": pending,
        "pending_items": pending_items,
        "ip": addr,
        "paused": c.db.paused.load(Ordering::Relaxed),
        "paused_sources": c.db.paused_source_list(),
        "warning": *c.db.error.lock().unwrap(),
        "tls": *c.db.tls.read().unwrap(),
        "cert": cert_status(&c.db),
        "count": c.db.count().unwrap_or(0)
    }))
}

fn handle_list(c: &Ctx, qs: &BTreeMap<String, String>) -> Res<Value> {
    let raw = qs.get("raw").is_some_and(|v| v == "true" || v == "1");
    let filter = QueryFilter {
        after: qs.get("after").and_then(|v| v.parse().ok()),
        limit: qs
            .get("limit")
            .and_then(|v| v.parse().ok())
            .unwrap_or(50),
        host: qs.get("host").cloned(),
        source: qs.get("source").cloned(),
        method: qs.get("method").cloned(),
        status: qs.get("status").cloned(),
        q: qs.get("q").cloned(),
        slow_ms: qs.get("slow_ms").and_then(|v| v.parse().ok()),
        starred: qs
            .get("starred")
            .map(|v| v == "true" || v == "1"),
        only_api: qs
            .get("only_api")
            .is_some_and(|v| v == "true" || v == "1"),
    };
    let mut rows = c.db.query(&filter)?;
    if !raw {
        for r in &mut rows {
            r.url = redact_url(&r.url);
        }
    }
    Ok(json!({
        "total": c.db.count().unwrap_or(0),
        "returned": rows.len(),
        "rows": rows
    }))
}

fn handle_detail(c: &Ctx, id: i64, raw: bool) -> Res<Value> {
    let rec = c.db.detail(id)?;
    let out = if raw { rec } else { redact_record(&rec) };
    Ok(serde_json::to_value(out).map_err(err)?)
}

fn handle_set_tls(c: &Ctx, cfg: TlsConfig) -> Res<Value> {
    let cfg = cfg.normalized()?;
    if cfg.active() {
        ensure_ca(&c.db, &c.dir)?;
    }
    cfg.save(&c.dir)?;
    *c.db.tls.write().unwrap() = cfg.clone();
    Ok(json!({
        "ok": true,
        "tls": cfg,
        "cert": cert_status(&c.db)
    }))
}

#[derive(Deserialize)]
struct ReplayReq {
    id: Option<i64>,
    method: Option<String>,
    url: Option<String>,
    headers: Option<Vec<(String, String)>>,
    body: Option<String>,
}

async fn handle_replay(c: &Ctx, req: ReplayReq) -> Res<Value> {
    let mut rec = if let Some(id) = req.id {
        c.db.detail(id)?
    } else {
        Record::default()
    };
    if let Some(m) = req.method {
        rec.row.method = m;
    }
    if let Some(u) = req.url {
        rec.row.url = u;
    }
    if let Some(h) = req.headers {
        rec.request.headers = h;
    }
    if let Some(b) = req.body {
        rec.request.text = b;
        rec.request.truncated = false;
    }
    let new_id = proxy::replay(c.db.clone(), rec).await?;
    let detail = redact_record(&c.db.detail(new_id)?);
    Ok(json!({
        "ok": true,
        "id": new_id,
        "record": detail
    }))
}

#[derive(Deserialize)]
struct DeviceReq {
    op: String,
    #[serde(default)]
    key: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    system: bool,
    #[serde(default)]
    ip: String,
}

fn default_port() -> u16 {
    8866
}

async fn handle_device(c: &Ctx, req: DeviceReq) -> Res<Value> {
    let devices = c.devices.clone();
    if req.op == "restore" {
        tokio::task::spawn_blocking(move || devices.lock().unwrap().recover())
            .await
            .map_err(err)??;
        c.db.error.lock().unwrap().clear();
        return handle_status(c);
    }
    if !valid(&req.key) {
        return Err("来源无效（支持 local、lan、mu0..）".into());
    }
    if req.op == "stop" {
        let key = req.key.clone();
        tokio::task::spawn_blocking(move || devices.lock().unwrap().stop(&key))
            .await
            .map_err(err)??;
        return handle_status(c);
    }
    if req.op != "start" {
        return Err("op 仅支持 start、stop、restore".into());
    }
    let (addr, label, allowed) = if req.key == "lan" || req.key.starts_with("lan") {
        let allow = req
            .ip
            .parse::<Ipv4Addr>()
            .map_err(|_| "请填写手机或 POS 的局域网 IPv4 地址")?;
        (
            format!("0.0.0.0:{}", req.port),
            format!("设备 {}", req.ip),
            Some(IpAddr::V4(allow)),
        )
    } else if req.key == "local" {
        (format!("127.0.0.1:{}", req.port), "本机".into(), None)
    } else {
        (
            "127.0.0.1:0".to_string(),
            format!("MuMu {}", &req.key[2..]),
            None,
        )
    };
    let server = proxy::listen(
        addr.parse().map_err(err)?,
        req.key.clone(),
        label.clone(),
        allowed,
        c.db.clone(),
    )
    .await?;
    let key = req.key.clone();
    let system = req.system;
    tokio::task::spawn_blocking(move || {
        devices.lock().unwrap().attach(&key, server, system, label)
    })
    .await
    .map_err(err)??;
    handle_status(c)
}
