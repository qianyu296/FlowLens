use super::*;
#[tokio::test]
async fn capture_roundtrip() {
    let db = store::Store::new(":memory:").unwrap();
    let srv = proxy::listen(
        "127.0.0.1:0".parse().unwrap(),
        "local".into(),
        "本机".into(),
        None,
        db.clone(),
    )
    .await
    .unwrap();
    assert!(proxy::listen(srv.addr, "local".into(), "冲突".into(), None, db.clone())
        .await
        .is_err());
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/sample?q=1", up.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..2 {
            let (mut s, _) = up.accept().await.unwrap();
            let mut b = [0; 2048];
            s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 700000\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            s.write_all(&vec![65; 700000]).await.unwrap();
        }
    });
    let c = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", srv.addr)).unwrap())
        .build()
        .unwrap();
    for paused in [false, true] {
        db.pause(paused);
        assert_eq!(
            c.get(&url)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .len(),
            700000
        );
    }
    let rows = db.list(0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].url, url);
    assert!(db.detail(rows[0].id).unwrap().response.truncated);
}

#[test]
fn sessions_and_rule() {
    let db = store::Store::new(":memory:").unwrap();
    *db.rule.write().unwrap() = store::Rule {
        domain: "dev.test".into(),
        path: "/order".into(),
        field: "ok".into(),
        equals: "false".into(),
        message: "msg".into(),
    };
    let mut r = store::Record::default();
    r.row.url = "http://dev.test/order".into();
    r.row.status = 200;
    r.response.text = r#"{"ok":false,"msg":"库存不足"}"#.into();
    let id = db.push(r).unwrap();
    assert_eq!(db.detail(id).unwrap().row.business, "库存不足");
    db.sessions("star", id, "true").unwrap();
    let saved = db.sessions("save", 0, "快照").unwrap();
    db.sessions("clear", 0, "").unwrap();
    assert!(db.list(0).unwrap().is_empty());
    db.sessions("load", saved[0].0, "").unwrap();
    assert!(db.list(0).unwrap()[0].star);
    assert_eq!(db.search("库存".into(), 0, i64::MAX).unwrap().len(), 1);
}
#[test]
fn local_ca() {
    let dir = std::env::temp_dir().join(format!("flowlens-test-{}", store::now()));
    std::fs::create_dir(&dir).unwrap();
    let ca = tls::Ca::load(&dir).unwrap();
    let ca2 = tls::Ca::load(&dir).unwrap();
    assert_eq!(ca.der, ca2.der);
    ca2.acceptor("localhost").unwrap();
    std::fs::remove_file(dir.join("debug-ca.dpapi")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]

fn mumu_info_and_ownership() {
    let v=devices::parse(r#"{"1":{"index":"1","name":"MuMu 1","is_android_started":true,"adb_port":16416},"0":{"index":"0","name":"MuMu","is_android_started":false}}"#).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].port, 16416);
    assert_eq!(v[0].port, 0);
    assert!(!devices::owns("127.0.0.1:8000", 8866));
    assert!(!devices::owns("", 8866));
    assert!(devices::owns("127.0.0.1:8866", 8866));
    assert!(devices::owns("http=127.0.0.1:8866;https=127.0.0.1:8866", 8866));
    assert!(!devices::owns("http=127.0.0.1:8866;https=127.0.0.1:7890", 8866));
    assert!(devices::valid("lan1"));
    assert!(devices::valid("lan2"));
    assert!(!devices::valid("lanx"));
}

#[tokio::test]
async fn independent_sources() {
    let db = store::Store::new(":memory:").unwrap();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/same", origin.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..4 {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut b = [0; 2048];
            let _ = s.read(&mut b).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                .await
                .unwrap();
        }
    });
    let visit = |key: &str, name: &str| {
        let key = key.to_owned();
        let label = name.to_owned();
        let db = db.clone();
        let url = url.clone();
        async move {
            let srv = proxy::listen("127.0.0.1:0".parse().unwrap(), key, label, None, db)
                .await
                .unwrap();
            let c = reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(format!("http://{}", srv.addr)).unwrap())
                .build()
                .unwrap();
            assert_eq!(
                c.get(url).send().await.unwrap().text().await.unwrap(),
                "hello"
            );
        }
    };
    tokio::join!(visit("mu1", "MuMu 1"), visit("mu2", "MuMu 2"));
    let rows = db.list(0).unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].source, rows[1].source);
    assert_eq!(
        db.search("hello".into(), rows[0].id, rows[1].id).unwrap(),
        vec![rows[1].id]
    );
    // Pause only mu1: mu2 must still record while mu1 is skipped.
    db.pause_source("mu1", true);
    tokio::join!(visit("mu1", "MuMu 1"), visit("mu2", "MuMu 2"));
    let rows_after = db.list(0).unwrap();
    assert_eq!(rows_after.len(), 3);
    assert_eq!(rows_after[2].source, "MuMu 2");
}

#[test]
fn tls_config_rules_and_persistence() {
    let list_cfg = store::TlsConfig {
        mode: "list".into(),
        include: vec!["*.example.com".into(), "api.demo.test".into()],
        bypass: vec!["pin.example.com".into()],
    }
    .normalized()
    .unwrap();
    assert!(list_cfg.should_inspect("example.com"));
    assert!(list_cfg.should_inspect("sub.example.com"));
    assert!(list_cfg.should_inspect("a.b.example.com"));
    assert!(!list_cfg.should_inspect("badexample.com"));
    assert!(!list_cfg.should_inspect("pin.example.com"));
    assert!(list_cfg.should_inspect("api.demo.test"));

    let all_cfg = store::TlsConfig {
        mode: "all".into(),
        include: vec![],
        bypass: vec!["*.apple.com".into(), "pinned.app".into()],
    }
    .normalized()
    .unwrap();
    assert!(all_cfg.should_inspect("api.github.com"));
    assert!(!all_cfg.should_inspect("gs.apple.com"));
    assert!(!all_cfg.should_inspect("pinned.app"));

    assert!(store::TlsConfig {
        mode: "list".into(),
        include: vec!["https://bad.com".into()],
        bypass: vec![],
    }
    .normalized()
    .is_err());

    let dir = std::env::temp_dir().join(format!("flowlens-tls-cfg-{}", store::now()));
    std::fs::create_dir(&dir).unwrap();
    all_cfg.save(&dir).unwrap();
    let loaded = store::TlsConfig::load(&dir);
    assert_eq!(loaded, all_cfg);
    let _ = std::fs::remove_file(dir.join("tls-config.json"));
    let _ = std::fs::remove_dir(dir);
}

#[tokio::test]
async fn query_redaction_and_control_api() {
    let dir = std::env::temp_dir().join(format!("flowlens-ctl-{}", store::now()));
    std::fs::create_dir(&dir).unwrap();
    let db = store::Store::new(":memory:").unwrap();
    let mut r = store::Record::default();
    r.row.method = "POST".into();
    r.row.url = "https://api.example.com/v1/orders?token=secret123&page=1".into();
    r.row.source = "本机".into();
    r.row.status = 500;
    r.row.ms = 1200;
    r.request.headers = vec![
        ("authorization".into(), "Bearer supersecret".into()),
        ("content-type".into(), "application/json".into()),
    ];
    r.response.text = r#"{"error":"boom"}"#.into();
    let id = db.push(r).unwrap();

    let devices = Arc::new(Mutex::new(devices::Devices {
        dir: dir.clone(),
        active: std::collections::BTreeMap::new(),
    }));
    let srv = control::start(dir.clone(), db.clone(), devices).await.unwrap();
    let info: control::ControlInfo =
        serde_json::from_str(&std::fs::read_to_string(dir.join("control.json")).unwrap()).unwrap();

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let unauth = http
        .get(format!("http://{}/v1/status", srv.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let list_text = http
        .get(format!("http://{}/v1/requests?status=5xx&q=boom&only_api=true", srv.addr))
        .bearer_auth(&info.token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let list: serde_json::Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(list["returned"], 1);
    assert!(list["rows"][0]["url"].as_str().unwrap().contains("token=%2A%2A%2A") || list["rows"][0]["url"].as_str().unwrap().contains("token=***"));

    let detail_text = http
        .get(format!("http://{}/v1/requests/{id}", srv.addr))
        .bearer_auth(&info.token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let detail: serde_json::Value = serde_json::from_str(&detail_text).unwrap();
    assert_eq!(detail["request"]["headers"][0][1], "***");

    drop(srv);
    assert!(!dir.join("control.json").exists());
    let _ = std::fs::remove_dir(dir);
}

#[tokio::test]
async fn ruleset_mock_rewrite_and_breakpoint() {
    let db = store::Store::new(":memory:").unwrap();
    // 1. Ordered business ruleset: first enabled rule wins.
    let rs = store::Ruleset {
        business: vec![
            store::BusinessRule {
                id: "b1".into(),
                name: "禁用规则".into(),
                enabled: false,
                domain: "*.demo.test".into(),
                path: "/v1".into(),
                field: "ok".into(),
                equals: "false".into(),
                message: "msg".into(),
            },
            store::BusinessRule {
                id: "b2".into(),
                name: "第二规则".into(),
                enabled: true,
                domain: "*.demo.test".into(),
                path: "/v1".into(),
                field: "ok".into(),
                equals: "false".into(),
                message: "msg".into(),
            },
        ],
        mocks: vec![
            store::MockRule {
                id: "m1".into(),
                name: "订单模拟".into(),
                enabled: true,
                kind: "mock".into(),
                domain: "mock.local".into(),
                path: "/orders".into(),
                method: "GET".into(),
                status: 201,
                content_type: "application/json".into(),
                headers: vec![("x-mock".into(), "yes".into())],
                body: r#"{"ok":false,"msg":"模拟库存不足"}"#.into(),
                delay_ms: 0,
            },
            store::MockRule {
                id: "rw1".into(),
                name: "改写响应".into(),
                enabled: true,
                kind: "rewrite".into(),
                domain: "127.0.0.1".into(),
                path: "/rw".into(),
                method: "".into(),
                status: 202,
                content_type: "".into(),
                headers: vec![("x-rewritten".into(), "1".into())],
                body: r#"{"rewritten":true}"#.into(),
                delay_ms: 0,
            },
        ],
        breakpoints: vec![],
    }
    .normalized()
    .unwrap();
    *db.ruleset.write().unwrap() = rs;

    let srv = proxy::listen(
        "127.0.0.1:0".parse().unwrap(),
        "local".into(),
        "本机".into(),
        None,
        db.clone(),
    )
    .await
    .unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", srv.addr)).unwrap())
        .build()
        .unwrap();

    // Test Mock (does not hit any real upstream server!)
    let mock_res = client.get("http://mock.local/orders").send().await.unwrap();
    assert_eq!(mock_res.status(), 201);
    assert_eq!(mock_res.headers().get("x-mock").unwrap(), "yes");
    assert_eq!(
        mock_res.text().await.unwrap(),
        r#"{"ok":false,"msg":"模拟库存不足"}"#
    );

    // Test Rewrite (hits local upstream and preserves original!)
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = up.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"original\":true}")
            .await
            .unwrap();
    });
    let rw_res = client
        .get(format!("http://{up_addr}/rw"))
        .send()
        .await
        .unwrap();
    assert_eq!(rw_res.status(), 202);
    assert_eq!(rw_res.text().await.unwrap(), r#"{"rewritten":true}"#);

    let rows = db.list(0).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].modified.contains("Mock"));
    assert!(rows[1].modified.contains("改写"));
    let rw_detail = db.detail(rows[1].id).unwrap();
    assert_eq!(
        rw_detail.original.unwrap().text,
        r#"{"original":true}"#
    );
}


#[test]
fn update_manifest_and_web_fallback_parsing() {
    let manifest = serde_json::json!({
        "version": "0.3.0",
        "tag": "v0.3.0",
        "commit": "abcdef1",
        "release_name": "FlowLens v0.3.0",
        "notes": "release notes",
        "published_at": "2026-12-21T15:00:00Z",
        "release_url": "https://github.com/qianyu296/FlowLens/releases/tag/v0.3.0",
        "download_url": "https://github.com/qianyu296/FlowLens/releases/download/v0.3.0/FlowLens_0.3.0_x64-setup.exe"
    });
    let res = super::eval_manifest_update(&manifest, "0.2.0", (0, 2, 0)).unwrap();
    assert_eq!(res["has_update"], true);
    assert_eq!(res["latest_version"], "v0.3.0");

    let dev_manifest = serde_json::json!({
        "version": "0.2.0",
        "tag": "latest",
        "commit": "5445c3f",
        "download_url": "https://github.com/qianyu296/FlowLens/releases/download/latest/FlowLens_0.2.0_x64-setup.exe"
    });
    let dev_res = super::eval_manifest_update(&dev_manifest, "0.2.0", (0, 2, 0)).unwrap();
    assert_eq!(dev_res["latest_version"], "latest (5445c3f)");
    if super::BUILD_COMMIT != "unknown" && !super::BUILD_COMMIT.eq_ignore_ascii_case("5445c3f") {
        assert_eq!(dev_res["has_update"], true);
    }

    let atom = r#"
<feed>
  <entry>
    <updated>2026-12-21T15:12:35Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/qianyu296/FlowLens/releases/tag/v0.2.0"/>
    <title>FlowLens v0.2.0</title>
  </entry>
  <entry>
    <updated>2026-12-21T14:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/qianyu296/FlowLens/releases/tag/latest"/>
    <title>FlowLens 最新开发版</title>
  </entry>
</feed>
"#;
    let entries = super::parse_releases_atom(atom);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, "v0.2.0");
    assert_eq!(entries[0].1, "FlowLens v0.2.0");

    let html = r#"<a href="/qianyu296/FlowLens/releases/download/v0.2.0/flowlens-cli.exe">cli</a><a href="/qianyu296/FlowLens/releases/download/v0.2.0/FlowLens_0.2.0_x64-setup.exe">setup</a>"#;
    let url = super::extract_setup_download_url(html, "v0.2.0").unwrap();
    assert_eq!(
        url,
        "https://github.com/qianyu296/FlowLens/releases/download/v0.2.0/FlowLens_0.2.0_x64-setup.exe"
    );
}

#[tokio::test]
async fn sse_ws_spill_capacity_and_stats() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = std::env::temp_dir().join(format!(
        "flowlens-v04-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("flowlens.db");
    let db = store::Store::new(db_path.to_str().unwrap()).unwrap();
    let spill_dir = tmp.join("blobs");
    assert!(spill_dir.exists() || std::fs::create_dir_all(&spill_dir).is_ok());

    let srv = proxy::listen(
        "127.0.0.1:0".parse().unwrap(),
        "local".into(),
        "本机".into(),
        None,
        db.clone(),
    )
    .await
    .unwrap();

    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();

    tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut s, _)) = up.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /sse ") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = s.write_all(b"event: token\ndata: hello\n\n").await;
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    let _ = s.write_all(b"event: done\ndata: world\n\n").await;
                } else if req.contains("GET /ws ") {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy-accept\r\n\r\n",
                        )
                        .await;
                    let mut frame = [0u8; 64];
                    let m = s.read(&mut frame).await.unwrap_or(0);
                    if m >= 6 {
                        let plen = (frame[1] & 0x7f) as usize;
                        let mask = &frame[2..6];
                        let msg: Vec<u8> = frame[6..6 + plen]
                            .iter()
                            .enumerate()
                            .map(|(i, b)| b ^ mask[i % 4])
                            .collect();
                        assert_eq!(String::from_utf8_lossy(&msg), "ping-ws");
                        let reply = b"pong-ws";
                        let mut out = vec![0x81u8, reply.len() as u8];
                        out.extend_from_slice(reply);
                        let _ = s.write_all(&out).await;
                    }
                    let mut close_buf = [0u8; 32];
                    let _ = s.read(&mut close_buf).await;
                } else if req.contains("GET /big ") {
                    let body = vec![b'X'; 700_000];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                }
            });
        }
    });

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", srv.addr)).unwrap())
        .build()
        .unwrap();

    // 1. SSE live capture test
    let sse_url = format!("http://{up_addr}/sse");
    let mut sse_res = client.get(&sse_url).send().await.unwrap();
    let first_chunk = sse_res.chunk().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first_chunk).contains("hello"));
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let active = db.active_streams().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].protocol, "SSE");
    assert_eq!(active[0].stream_state, "open");
    let sse_id = active[0].id;
    let early_events = db.stream_events(sse_id, 0).unwrap();
    assert!(early_events.iter().any(|e| e.text == "hello"));
    let _ = sse_res.bytes().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let sse_row = db.detail(sse_id).unwrap();
    assert_eq!(sse_row.row.stream_state, "closed");
    assert_eq!(sse_row.events.len(), 2);

    // 2. WebSocket bidirectional framing test
    let mut ws_sock = tokio::net::TcpStream::connect(srv.addr).await.unwrap();
    let ws_req = format!(
        "GET http://{up_addr}/ws HTTP/1.1\r\nHost: {up_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_sock.write_all(ws_req.as_bytes()).await.unwrap();
    let mut hs_buf = [0u8; 1024];
    let hn = ws_sock.read(&mut hs_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hs_buf[..hn]).contains("101 Switching Protocols"));

    let payload = b"ping-ws";
    let mask = [1u8, 2, 3, 4];
    let mut cli_frame = vec![0x81u8, 0x80 | (payload.len() as u8)];
    cli_frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        cli_frame.push(b ^ mask[i % 4]);
    }
    ws_sock.write_all(&cli_frame).await.unwrap();

    let mut srv_frame = [0u8; 64];
    let sn = ws_sock.read(&mut srv_frame).await.unwrap();
    assert!(sn >= 9);
    let rlen = (srv_frame[1] & 0x7f) as usize;
    assert_eq!(&srv_frame[2..2 + rlen], b"pong-ws");
    ws_sock.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
    drop(ws_sock);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 3. Large response spill-to-disk test
    let big_res = client
        .get(format!("http://{up_addr}/big"))
        .send()
        .await
        .unwrap();
    assert_eq!(big_res.bytes().await.unwrap().len(), 700_000);

    let tstats = db.traffic_stats();
    assert_eq!(tstats.sse_total, 1);
    assert_eq!(tstats.ws_total, 1);
    assert_eq!(tstats.large_spilled, 1);

    let rows = db.list(0).unwrap();
    let ws_row = rows.iter().find(|r| r.protocol == "WebSocket").unwrap();
    let ws_detail = db.detail(ws_row.id).unwrap();
    assert!(ws_detail.events.iter().any(|e| e.dir == "out" && e.text == "ping-ws"));
    assert!(ws_detail.events.iter().any(|e| e.dir == "in" && e.text == "pong-ws"));

    let big_row = rows.iter().find(|r| r.url.ends_with("/big")).unwrap();
    let big_detail = db.detail(big_row.id).unwrap();
    let blob_path = big_detail.response.blob_path.clone();
    assert!(!blob_path.is_empty());
    assert!(std::path::Path::new(&blob_path).exists());

    // 4. Capacity warning & manual snapshot protection
    db.sessions("save", 0, "manual-keep").unwrap();
    let orphan = spill_dir.join("orphan-test.bin");
    std::fs::write(&orphan, vec![0u8; 1_200_000]).unwrap();
    {
        let mut cap = db.capacity.write().unwrap();
        cap.max_disk_mb = 1;
    }
    let sstats = db.storage_stats();
    assert!(sstats.over_capacity);
    assert!(!sstats.warning.is_empty());
    assert_eq!(sstats.saved_sessions, 1);

    let after_clear = db.sessions("clear", 0, "").unwrap();
    assert_eq!(after_clear.len(), 1);
    assert!(!orphan.exists());
    assert!(std::path::Path::new(&blob_path).exists());

    let _ = std::fs::remove_dir_all(&tmp);
}
