use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, BufReader};

#[derive(Deserialize)]
struct ControlInfo {
    addr: String,
    token: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct TlsConfig {
    mode: String,
    include: Vec<String>,
    bypass: Vec<String>,
}

struct Client {
    http: reqwest::Client,
}

impl Client {
    fn new() -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { http })
    }

    fn control_path() -> Result<PathBuf, String> {
        if let Ok(p) = env::var("FLOWLENS_CONTROL_FILE") {
            if !p.trim().is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        #[cfg(target_os = "windows")]
        {
            let base = env::var("LOCALAPPDATA")
                .map_err(|_| "未找到 LOCALAPPDATA 环境变量".to_string())?;
            Ok(PathBuf::from(base)
                .join("dev.flowlens.desktop")
                .join("control.json"))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let base = env::var("XDG_DATA_HOME").or_else(|_| {
                env::var("HOME").map(|h| format!("{h}/.local/share"))
            }).map_err(|_| "无法定位 FlowLens 数据目录".to_string())?;
            Ok(PathBuf::from(base)
                .join("dev.flowlens.desktop")
                .join("control.json"))
        }
    }

    fn load_info() -> Result<ControlInfo, String> {
        let path = Self::control_path()?;
        let text = std::fs::read_to_string(&path).map_err(|_| {
            format!(
                "未检测到正在运行的 FlowLens 桌面端（未找到 {}），请先启动 FlowLens。",
                path.display()
            )
        })?;
        serde_json::from_str(&text).map_err(|e| format!("读取 control.json 失败: {e}"))
    }

    async fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, String> {
        let info = Self::load_info()?;
        let url = format!("http://{}{}", info.addr, path);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&info.token)
            .query(query)
            .send()
            .await
            .map_err(|e| format!("无法连接 FlowLens 桌面端（请确认程序正在运行）: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("读取响应失败: {e}"))?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("解析响应失败: {e}"))?;
        if !status.is_success() {
            return Err(v
                .get("error")
                .and_then(|s| s.as_str())
                .unwrap_or("请求失败")
                .to_string());
        }
        Ok(v)
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        let info = Self::load_info()?;
        let url = format!("http://{}{}", info.addr, path);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&info.token)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| format!("无法连接 FlowLens 桌面端（请确认程序正在运行）: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("读取响应失败: {e}"))?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("解析响应失败: {e}"))?;
        if !status.is_success() {
            return Err(v
                .get("error")
                .and_then(|s| s.as_str())
                .unwrap_or("请求失败")
                .to_string());
        }
        Ok(v)
    }
}

fn print_help() {
    println!(
        r#"FlowLens CLI & MCP Server v{}

用法:
  flowlens-cli <子命令> [选项]

子命令:
  status [--json]                         查看运行状态、活动代理、证书与 HTTPS 配置
  list [选项]                             列出最近抓取的请求
       --limit <N>                        返回条数（默认 30，最大 500）
       --host <域名>                      按域名过滤
       --source <设备>                    按来源设备过滤（如 本机 / MuMu）
       --method <方法>                    按 HTTP 方法过滤（如 GET / POST）
       --status <状态>                    按状态过滤（如 200 / 4xx / 5xx / error）
       --q <关键词>                       搜索 URL 或请求/响应正文
       --slow <毫秒>                      仅显示耗时 >= 阈值的请求
       --api                              仅显示接口请求（排除 CONNECT 与静态资源）
       --starred                          仅显示已收藏请求
       --raw                              不对 URL 参数脱敏
       --json                             输出 JSON
  show <id> [--raw] [--json]              查看单条请求的完整请求头、响应头和正文
  search <关键词> [--limit N] [--json]     全文搜索请求与响应正文
  watch [--host H] [--source S] [--api]   实时跟踪新到达的请求
  tls show [--json]                       查看 HTTPS 解析配置与证书信任状态
  tls set --mode <off|list|all> [--include a,b] [--bypass c,d]
                                          设置 HTTPS 解析模式与规则
  tls add <规则>                          将域名或通配符（如 *.example.com）加入解析
  tls bypass <规则>                       将域名加入直通跳过列表
  pause | resume | clear                  暂停记录 / 恢复记录 / 清空当前实时记录
  replay <id> [--json]                    重放指定 ID 的请求
  sessions [list | save <名称> | load <id>]
                                          管理本地 SQLite 历史快照
  device mumu                             扫描 MuMu 模拟器实例
  device start-local [--port 8866] [--system]
                                          启动本机代理（--system 临时接管系统代理）
  device stop <key>                       停止指定来源（local / lan / mu0）
  device restore                          尝试恢复上次未恢复的代理配置
  mcp                                     启动 MCP Server（stdio JSON-RPC 2.0）

示例:
  flowlens-cli status
  flowlens-cli list --api --limit 20
  flowlens-cli tls set --mode all
  flowlens-cli show 42
  flowlens-cli mcp"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn print_rows(rows: &[Value]) {
    if rows.is_empty() {
        println!("(无匹配请求)");
        return;
    }
    println!(
        "{:<6} {:<7} {:<6} {:<8} {:<8} {}",
        "ID", "METHOD", "STATUS", "MS", "SOURCE", "URL"
    );
    for r in rows {
        let id = r["id"].as_i64().unwrap_or(0);
        let method = r["method"].as_str().unwrap_or("");
        let status = r["status"].as_u64().unwrap_or(0);
        let ms = r["ms"].as_u64().unwrap_or(0);
        let source = r["source"].as_str().unwrap_or("");
        let url = r["url"].as_str().unwrap_or("");
        let note = r["note"].as_str().unwrap_or("");
        let biz = r["business"].as_str().unwrap_or("");
        let mut extra = String::new();
        if !biz.is_empty() {
            extra.push_str(&format!(" [业务失败: {biz}]"));
        }
        if !note.is_empty() && method == "CONNECT" {
            extra.push_str(&format!(" ({note})"));
        }
        println!(
            "{:<6} {:<7} {:<6} {:<8} {:<8} {}{}",
            id,
            method,
            if status == 0 {
                "ERR".to_string()
            } else {
                status.to_string()
            },
            format!("{ms}ms"),
            source,
            url,
            extra
        );
    }
}

fn print_detail(rec: &Value) {
    let row = &rec["row"];
    println!(
        "#{} {} {} -> {} ({}ms, {}, {})",
        row["id"].as_i64().unwrap_or(0),
        row["method"].as_str().unwrap_or(""),
        row["url"].as_str().unwrap_or(""),
        row["status"].as_u64().unwrap_or(0),
        row["ms"].as_u64().unwrap_or(0),
        row["protocol"].as_str().unwrap_or(""),
        row["source"].as_str().unwrap_or(""),
    );
    if let Some(note) = row["note"].as_str().filter(|s| !s.is_empty()) {
        println!("Note: {note}");
    }
    if let Some(biz) = row["business"].as_str().filter(|s| !s.is_empty()) {
        println!("Business Error: {biz}");
    }
    for (title, part) in [("Request", &rec["request"]), ("Response", &rec["response"])] {
        println!("\n=== {title} ({} bytes) ===", part["bytes"].as_u64().unwrap_or(0));
        if let Some(headers) = part["headers"].as_array() {
            for h in headers {
                if let (Some(k), Some(v)) = (h[0].as_str(), h[1].as_str()) {
                    println!("  {k}: {v}");
                }
            }
        }
        let body = part["text"].as_str().unwrap_or("");
        if !body.is_empty() {
            println!("\n{body}");
        }
    }
}

async fn run_cli(args: Vec<String>) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return Ok(());
    }
    if args[0] == "mcp" {
        return run_mcp().await;
    }
    let client = Client::new()?;
    let as_json = has_flag(&args, "--json");

    match args[0].as_str() {
        "status" => {
            let v = client.get("/v1/status", &[]).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("FlowLens v{} (PID {})", v["version"].as_str().unwrap_or(""), v["pid"].as_u64().unwrap_or(0));
                println!("记录数: {} | 状态: {}", v["count"], if v["paused"].as_bool().unwrap_or(false) { "已暂停" } else { "记录中" });
                let cert_ok = v["cert"]["installed"].as_bool().unwrap_or(false);
                println!("本机证书: {}", if cert_ok { "Windows 已信任" } else { "未安装信任" });
                println!("HTTPS 模式: {} (include: {}, bypass: {})",
                    v["tls"]["mode"].as_str().unwrap_or("off"),
                    v["tls"]["include"].as_array().map(|a| a.len()).unwrap_or(0),
                    v["tls"]["bypass"].as_array().map(|a| a.len()).unwrap_or(0),
                );
                if let Some(active) = v["active"].as_object() {
                    if active.is_empty() {
                        println!("活动来源: (无)");
                    } else {
                        println!("活动来源:");
                        for (k, d) in active {
                            println!("  - {} ({}) @ {}", k, d["name"].as_str().unwrap_or(""), d["addr"].as_str().unwrap_or(""));
                        }
                    }
                }
            }
        }
        "list" | "search" => {
            let mut q = Vec::new();
            if args[0] == "search" {
                let kw = args.get(1).ok_or("请提供搜索关键词")?;
                q.push(("q", kw.clone()));
            }
            let limit = flag_val(&args, "--limit").unwrap_or_else(|| "30".into());
            q.push(("limit", limit));
            if let Some(v) = flag_val(&args, "--host") {
                q.push(("host", v));
            }
            if let Some(v) = flag_val(&args, "--source") {
                q.push(("source", v));
            }
            if let Some(v) = flag_val(&args, "--method") {
                q.push(("method", v));
            }
            if let Some(v) = flag_val(&args, "--status") {
                q.push(("status", v));
            }
            if let Some(v) = flag_val(&args, "--q") {
                q.push(("q", v));
            }
            if let Some(v) = flag_val(&args, "--slow") {
                q.push(("slow_ms", v));
            }
            if has_flag(&args, "--api") {
                q.push(("only_api", "true".into()));
            }
            if has_flag(&args, "--starred") {
                q.push(("starred", "true".into()));
            }
            if has_flag(&args, "--raw") {
                q.push(("raw", "true".into()));
            }
            let v = client.get("/v1/requests", &q).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                let rows = v["rows"].as_array().cloned().unwrap_or_default();
                print_rows(&rows);
            }
        }
        "show" => {
            let id: i64 = args
                .get(1)
                .ok_or("请提供请求 ID，例如: flowlens-cli show 42")?
                .parse()
                .map_err(|_| "ID 必须为整数".to_string())?;
            let mut q = Vec::new();
            if has_flag(&args, "--raw") {
                q.push(("raw", "true".into()));
            }
            let v = client.get(&format!("/v1/requests/{id}"), &q).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                print_detail(&v);
            }
        }
        "watch" => {
            let latest = client.get("/v1/requests", &[("limit", "1".into())]).await?;
            let mut cursor = latest["rows"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|r| r["id"].as_i64())
                .unwrap_or(0);
            println!("正在实时监听 FlowLens 流量（Ctrl+C 退出）...");
            loop {
                let mut q = vec![("after", cursor.to_string()), ("limit", "50".into())];
                if let Some(v) = flag_val(&args, "--host") {
                    q.push(("host", v));
                }
                if let Some(v) = flag_val(&args, "--source") {
                    q.push(("source", v));
                }
                if has_flag(&args, "--api") {
                    q.push(("only_api", "true".into()));
                }
                if let Ok(v) = client.get("/v1/requests", &q).await {
                    if let Some(rows) = v["rows"].as_array() {
                        for r in rows {
                            cursor = cursor.max(r["id"].as_i64().unwrap_or(cursor));
                            println!(
                                "#{:<5} {:<7} {:<4} {:<6} {:<8} {}",
                                r["id"].as_i64().unwrap_or(0),
                                r["method"].as_str().unwrap_or(""),
                                r["status"].as_u64().unwrap_or(0),
                                format!("{}ms", r["ms"].as_u64().unwrap_or(0)),
                                r["source"].as_str().unwrap_or(""),
                                r["url"].as_str().unwrap_or(""),
                            );
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        }
        "tls" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("show");
            match sub {
                "show" => {
                    let v = client.get("/v1/tls", &[]).await?;
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                }
                "set" => {
                    let cur = client.get("/v1/tls", &[]).await?;
                    let mut cfg: TlsConfig =
                        serde_json::from_value(cur["tls"].clone()).map_err(|e| e.to_string())?;
                    if let Some(m) = flag_val(&args, "--mode") {
                        cfg.mode = m;
                    }
                    if let Some(inc) = flag_val(&args, "--include") {
                        cfg.include = inc
                            .split([',', ' ', ';'])
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    if let Some(byp) = flag_val(&args, "--bypass") {
                        cfg.bypass = byp
                            .split([',', ' ', ';'])
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    let v = client
                        .post("/v1/tls", serde_json::to_value(cfg).unwrap())
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                }
                "add" | "bypass" => {
                    let pattern = args
                        .get(2)
                        .ok_or("请提供域名或通配符，例如 *.example.com")?
                        .trim()
                        .to_ascii_lowercase();
                    let cur = client.get("/v1/tls", &[]).await?;
                    let mut cfg: TlsConfig =
                        serde_json::from_value(cur["tls"].clone()).map_err(|e| e.to_string())?;
                    if sub == "add" {
                        if cfg.mode == "off" {
                            cfg.mode = "list".into();
                        }
                        cfg.bypass.retain(|x| x != &pattern);
                        if cfg.mode == "list" && !cfg.include.contains(&pattern) {
                            cfg.include.push(pattern);
                        }
                    } else {
                        cfg.include.retain(|x| x != &pattern);
                        if !cfg.bypass.contains(&pattern) {
                            cfg.bypass.push(pattern);
                        }
                    }
                    let v = client
                        .post("/v1/tls", serde_json::to_value(cfg).unwrap())
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                }
                _ => return Err(format!("未知 tls 子命令: {sub}")),
            }
        }
        "pause" => {
            let v = client.post("/v1/pause", json!({ "paused": true })).await?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        "resume" => {
            let v = client.post("/v1/pause", json!({ "paused": false })).await?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        "clear" => {
            let v = client.post("/v1/clear", json!({})).await?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        "replay" => {
            let id: i64 = args
                .get(1)
                .ok_or("请提供要重放的请求 ID")?
                .parse()
                .map_err(|_| "ID 必须为整数".to_string())?;
            let v = client.post("/v1/replay", json!({ "id": id })).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                print_detail(&v["record"]);
            }
        }
        "sessions" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            let v = match sub {
                "list" => client.get("/v1/sessions", &[]).await?,
                "save" => {
                    let name = args.get(2).cloned().unwrap_or_else(|| "CLI 快照".into());
                    client
                        .post("/v1/sessions", json!({ "op": "save", "id": 0, "name": name }))
                        .await?
                }
                "load" => {
                    let id: i64 = args
                        .get(2)
                        .ok_or("请提供会话 ID")?
                        .parse()
                        .map_err(|_| "会话 ID 必须为整数".to_string())?;
                    client
                        .post("/v1/sessions", json!({ "op": "load", "id": id, "name": "" }))
                        .await?
                }
                _ => return Err(format!("未知 sessions 子命令: {sub}")),
            };
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        "device" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("mumu");
            let v = match sub {
                "mumu" => client.get("/v1/mumu", &[]).await?,
                "start-local" => {
                    let port: u16 = flag_val(&args, "--port")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(8866);
                    let system = has_flag(&args, "--system");
                    client
                        .post(
                            "/v1/device",
                            json!({ "op": "start", "key": "local", "port": port, "system": system }),
                        )
                        .await?
                }
                "stop" => {
                    let key = args.get(2).ok_or("请提供来源 key（如 local / lan / mu0）")?;
                    client
                        .post("/v1/device", json!({ "op": "stop", "key": key }))
                        .await?
                }
                "restore" => client.post("/v1/device", json!({ "op": "restore" })).await?,
                _ => return Err(format!("未知 device 子命令: {sub}")),
            };
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        other => return Err(format!("未知命令: {other}，运行 flowlens-cli --help 查看用法")),
    }
    Ok(())
}

// ======================= MCP Server (stdio JSON-RPC 2.0) =======================

fn mcp_tools() -> Value {
    json!([
        {
            "name": "flowlens_status",
            "description": "获取正在运行的 FlowLens 桌面端状态，包括活动代理来源、已抓请求总数、暂停状态、Windows 证书信任状态和 HTTPS 解析配置。",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "flowlens_list_requests",
            "description": "查询 FlowLens 当前实时抓取的 HTTP/HTTPS 请求列表（默认最新在前，支持按域名、设备来源、方法、状态码、关键词、慢请求和仅接口过滤）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "返回最大条数，默认 30，最大 500" },
                    "host": { "type": "string", "description": "域名过滤（包含匹配，例如 api.github.com）" },
                    "source": { "type": "string", "description": "来源过滤（如 本机、MuMu 0、重放）" },
                    "method": { "type": "string", "description": "HTTP 方法（如 GET、POST）" },
                    "status": { "type": "string", "description": "状态过滤：精确状态码（如 200）或 2xx/3xx/4xx/5xx/error" },
                    "query": { "type": "string", "description": "关键词，匹配 URL、业务错误或请求/响应正文" },
                    "only_api": { "type": "boolean", "description": "为 true 时过滤掉 CONNECT 隧道与图片/CSS/JS 等静态资源" },
                    "slow_ms": { "type": "integer", "description": "仅返回耗时 >= 指定毫秒数的请求" },
                    "starred": { "type": "boolean", "description": "为 true 时仅返回已收藏请求" }
                }
            }
        },
        {
            "name": "flowlens_get_request",
            "description": "按请求 ID 获取完整请求详情（请求头、响应头、请求体、响应体、耗时、业务状态）。默认自动脱敏敏感认证头与查询参数。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "请求 ID" },
                    "raw": { "type": "boolean", "description": "是否返回未脱敏的原始请求头和 URL，默认 false" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "flowlens_search_requests",
            "description": "在 FlowLens 实时流量中全文搜索 URL、请求正文和响应正文。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "要搜索的关键词" },
                    "limit": { "type": "integer", "description": "返回条数，默认 30" },
                    "host": { "type": "string", "description": "可选：限定域名" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "flowlens_configure_https",
            "description": "配置 FlowLens 的 HTTPS 解析模式（off 仅隧道、list 按规则白名单、all 全局解析）以及 include/bypass 规则（支持 *.example.com 通配符，自动持久化）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["off", "list", "all"], "description": "HTTPS 解析模式" },
                    "include": { "type": "array", "items": { "type": "string" }, "description": "白名单域名/通配符列表（mode=list 时生效）" },
                    "bypass": { "type": "array", "items": { "type": "string" }, "description": "直通跳过列表（遇到 SSL Pinning 时跳过解密）" }
                },
                "required": ["mode"]
            }
        },
        {
            "name": "flowlens_control_capture",
            "description": "控制 FlowLens 实时抓包记录：暂停（pause）、恢复（resume）或清空（clear）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["pause", "resume", "clear"], "description": "执行的操作" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "flowlens_replay_request",
            "description": "重放指定 ID 的历史请求（会真实向目标服务器发包），可选覆盖 method、url 或 body。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "原请求 ID" },
                    "method": { "type": "string", "description": "可选：覆盖 HTTP 方法" },
                    "url": { "type": "string", "description": "可选：覆盖目标 URL" },
                    "body": { "type": "string", "description": "可选：覆盖请求正文" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "flowlens_manage_sessions",
            "description": "管理本地 SQLite 历史会话快照（list 列表、save 保存当前记录、load 加载快照）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["list", "save", "load"], "description": "会话操作" },
                    "id": { "type": "integer", "description": "load 时必填的会话 ID" },
                    "name": { "type": "string", "description": "save 时的会话名称" }
                },
                "required": ["op"]
            }
        },
        {
            "name": "flowlens_manage_device",
            "description": "管理代理来源：扫描 MuMu 模拟器（mumu）、启动/停止本机或模拟器代理（start/stop）或恢复代理配置（restore）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["mumu", "start", "stop", "restore"], "description": "设备操作" },
                    "key": { "type": "string", "description": "来源 key：local / lan / mu0 等（start/stop 时必填）" },
                    "port": { "type": "integer", "description": "监听端口（默认 8866）" },
                    "system": { "type": "boolean", "description": "local 启动时是否接管 Windows 系统代理" },
                    "ip": { "type": "string", "description": "lan 启动时允许的设备局域网 IPv4" }
                },
                "required": ["op"]
            }
        }
    ])
}

async fn call_mcp_tool(client: &Client, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "flowlens_status" => client.get("/v1/status", &[]).await,
        "flowlens_list_requests" => {
            let mut q = Vec::new();
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(1, 500);
            q.push(("limit", limit.to_string()));
            for (arg_k, qs_k) in [
                ("host", "host"),
                ("source", "source"),
                ("method", "method"),
                ("status", "status"),
                ("query", "q"),
            ] {
                if let Some(s) = args.get(arg_k).and_then(|v| v.as_str()) {
                    if !s.is_empty() {
                        q.push((qs_k, s.to_string()));
                    }
                }
            }
            if let Some(ms) = args.get("slow_ms").and_then(|v| v.as_u64()) {
                q.push(("slow_ms", ms.to_string()));
            }
            if args.get("only_api").and_then(|v| v.as_bool()) == Some(true) {
                q.push(("only_api", "true".into()));
            }
            if args.get("starred").and_then(|v| v.as_bool()) == Some(true) {
                q.push(("starred", "true".into()));
            }
            client.get("/v1/requests", &q).await
        }
        "flowlens_get_request" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_i64())
                .ok_or("缺少参数 id")?;
            let mut q = Vec::new();
            if args.get("raw").and_then(|v| v.as_bool()) == Some(true) {
                q.push(("raw", "true".into()));
            }
            client.get(&format!("/v1/requests/{id}"), &q).await
        }
        "flowlens_search_requests" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 query")?;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(1, 500);
            let mut q = vec![("q", query.to_string()), ("limit", limit.to_string())];
            if let Some(h) = args.get("host").and_then(|v| v.as_str()) {
                if !h.is_empty() {
                    q.push(("host", h.to_string()));
                }
            }
            client.get("/v1/requests", &q).await
        }
        "flowlens_configure_https" => {
            let cur = client.get("/v1/tls", &[]).await?;
            let mut cfg: TlsConfig =
                serde_json::from_value(cur["tls"].clone()).map_err(|e| e.to_string())?;
            if let Some(m) = args.get("mode").and_then(|v| v.as_str()) {
                cfg.mode = m.to_string();
            }
            if let Some(arr) = args.get("include").and_then(|v| v.as_array()) {
                cfg.include = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            if let Some(arr) = args.get("bypass").and_then(|v| v.as_array()) {
                cfg.bypass = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            client
                .post("/v1/tls", serde_json::to_value(cfg).unwrap())
                .await
        }
        "flowlens_control_capture" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 action")?;
            match action {
                "pause" => client.post("/v1/pause", json!({ "paused": true })).await,
                "resume" => client.post("/v1/pause", json!({ "paused": false })).await,
                "clear" => client.post("/v1/clear", json!({})).await,
                _ => Err(format!("不支持的 action: {action}")),
            }
        }
        "flowlens_replay_request" => client.post("/v1/replay", args.clone()).await,
        "flowlens_manage_sessions" => {
            let op = args
                .get("op")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            if op == "list" {
                client.get("/v1/sessions", &[]).await
            } else {
                client.post("/v1/sessions", args.clone()).await
            }
        }
        "flowlens_manage_device" => {
            let op = args
                .get("op")
                .and_then(|v| v.as_str())
                .ok_or("缺少参数 op")?;
            if op == "mumu" {
                client.get("/v1/mumu", &[]).await
            } else {
                client.post("/v1/device", args.clone()).await
            }
        }
        other => Err(format!("未知工具: {other}")),
    }
}

async fn run_mcp() -> Result<(), String> {
    let client = Client::new()?;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let stdout = io::stdout();

    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_obj = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                let mut out = stdout.lock();
                let _ = writeln!(out, "{err_obj}");
                let _ = out.flush();
                continue;
            }
        };

        // Notifications have no "id" and expect no response.
        let Some(id) = req.get("id").cloned() else {
            continue;
        };
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        let response = match method {
            "initialize" => {
                let proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "flowlens",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": mcp_tools() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let tool_args = params.get("arguments").cloned().unwrap_or(json!({}));
                match call_mcp_tool(&client, tool_name, &tool_args).await {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": e }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        let mut out = stdout.lock();
        let _ = writeln!(out, "{response}");
        let _ = out.flush();
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(e) = run_cli(args).await {
        eprintln!("错误: {e}");
        std::process::exit(1);
    }
}
