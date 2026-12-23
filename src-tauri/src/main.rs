#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod control;
mod devices;
mod proxy;
mod store;
#[cfg(test)]
mod tests;
mod tls;
use devices::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr},
    os::windows::process::CommandExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use store::*;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
struct App {
    db: Arc<Store>,
    devices: Arc<Mutex<Devices>>,
    control: Mutex<Option<control::ControlServer>>,
    close_to_tray: AtomicBool,
}
#[tauri::command]
async fn rows(app: State<'_, App>, after: i64) -> Res<Vec<Row>> {
    app.db.list(after)
}
#[tauri::command]
async fn detail(app: State<'_, App>, id: i64) -> Res<Record> {
    app.db.detail(id)
}
#[tauri::command]
async fn search(app: State<'_, App>, q: String, after: i64, through: i64) -> Res<Vec<i64>> {
    let db = app.db.clone();
    tauri::async_runtime::spawn_blocking(move || db.search(q, after, through))
        .await
        .map_err(err)?
}
#[tauri::command]
async fn sessions(
    app: State<'_, App>,
    op: String,
    id: i64,
    name: String,
) -> Res<Vec<(i64, String, u64)>> {
    app.db.sessions(&op, id, &name)
}
#[tauri::command]
fn pause(app: State<'_, App>, value: bool) {
    app.db.pause(value)
}
#[tauri::command]
fn pause_source(app: State<'_, App>, key: String, value: bool) {
    app.db.pause_source(&key, value)
}
#[tauri::command]
async fn replay(app: State<'_, App>, record: Record) -> Res<i64> {
    proxy::replay(app.db.clone(), record).await
}
#[tauri::command]
async fn configure(app: State<'_, App>, rule: Rule, tls: TlsConfig) -> Res<()> {
    let tls = tls.normalized()?;
    if tls.active() {
        ensure_ca(&app)?;
    }
    let dir = app.devices.lock().unwrap().dir.clone();
    tls.save(&dir)?;
    *app.db.rule.write().unwrap() = rule;
    *app.db.tls.write().unwrap() = tls;
    Ok(())
}
fn ensure_ca(app: &App) -> Res<()> {
    let mut ca = app.db.ca.write().unwrap();
    if ca.is_none() {
        *ca = Some(tls::Ca::load(&app.devices.lock().unwrap().dir)?)
    }
    Ok(())
}
fn cert_info(db: &Store) -> Value {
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
#[tauri::command]
async fn cert_op(app: State<'_, App>, op: String) -> Res<Value> {
    let db = app.db.clone();
    match op.as_str() {
        "status" => Ok(cert_info(&db)),
        "install" => {
            ensure_ca(&app)?;
            let db2 = db.clone();
            tauri::async_runtime::spawn_blocking(move || {
                db2.ca
                    .read()
                    .unwrap()
                    .as_ref()
                    .ok_or_else(|| "未初始化证书".to_string())?
                    .install()
            })
            .await
            .map_err(err)??;
            Ok(cert_info(&db))
        }
        "uninstall" => {
            let db2 = db.clone();
            tauri::async_runtime::spawn_blocking(move || {
                if let Some(ca) = db2.ca.read().unwrap().as_ref() {
                    ca.uninstall()?;
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(err)??;
            Ok(cert_info(&db))
        }
        _ => Err("未知证书操作".into()),
    }
}
#[tauri::command]
fn get_rules(app: State<'_, App>) -> Value {
    json!({
        "ruleset": *app.db.ruleset.read().unwrap(),
        "can_rollback": app.db.prev_ruleset.read().unwrap().is_some()
    })
}
#[tauri::command]
fn save_rules(app: State<'_, App>, ruleset: Ruleset) -> Res<Value> {
    let next = ruleset.normalized()?;
    let dir = app.devices.lock().unwrap().dir.clone();
    let prev = app.db.ruleset.read().unwrap().clone();
    next.save(&dir)?;
    *app.db.prev_ruleset.write().unwrap() = Some(prev);
    let any_bp = next.breakpoints.iter().any(|b| b.enabled);
    *app.db.ruleset.write().unwrap() = next.clone();
    if !any_bp {
        app.db.release_all_breaks();
    }
    Ok(json!({
        "ruleset": next,
        "can_rollback": true
    }))
}
#[tauri::command]
fn rollback_rules(app: State<'_, App>) -> Res<Value> {
    let prev = app
        .db
        .prev_ruleset
        .write()
        .unwrap()
        .take()
        .ok_or("没有可回滚的上一版规则")?;
    let dir = app.devices.lock().unwrap().dir.clone();
    prev.save(&dir)?;
    *app.db.ruleset.write().unwrap() = prev.clone();
    Ok(json!({
        "ruleset": prev,
        "can_rollback": false
    }))
}
#[tauri::command]
fn resolve_break(app: State<'_, App>, id: String, decision: BreakDecision) -> Res<bool> {
    Ok(app.db.resolve_break(&id, decision))
}
#[tauri::command]
fn active_streams(app: State<'_, App>) -> Res<Vec<Row>> {
    app.db.active_streams()
}
#[tauri::command]
fn stream_events(app: State<'_, App>, id: i64, after_seq: u64) -> Res<Vec<StreamEvent>> {
    app.db.stream_events(id, after_seq)
}
#[tauri::command]
fn storage_stats(app: State<'_, App>) -> StorageStats {
    app.db.storage_stats()
}
#[tauri::command]
fn get_capacity(app: State<'_, App>) -> CapacityConfig {
    app.db.capacity.read().unwrap().clone()
}
#[tauri::command]
fn save_capacity(app: State<'_, App>, config: CapacityConfig) -> Res<Value> {
    let cap = config.normalized();
    let dir = app.devices.lock().unwrap().dir.clone();
    cap.save(&dir)?;
    *app.db.capacity.write().unwrap() = cap.clone();
    let _ = app.db.trim_live_to_capacity();
    Ok(json!({
        "config": cap,
        "stats": app.db.storage_stats()
    }))
}
#[tauri::command]
fn cleanup_blobs(app: State<'_, App>) -> StorageStats {
    app.db.prune_orphan_blobs();
    app.db.storage_stats()
}
#[tauri::command]
fn reveal_blob(app: State<'_, App>, path: String) -> Res<()> {
    let target = std::path::PathBuf::from(&path);
    let canon_target = fs::canonicalize(&target).map_err(|_| "文件不存在或已被清理".to_string())?;
    let spill_dir = app
        .db
        .spill_dir
        .as_ref()
        .ok_or("未配置落盘目录")?;
    let canon_dir = fs::canonicalize(spill_dir).map_err(err)?;
    if !canon_target.starts_with(&canon_dir) {
        return Err("仅允许定位 FlowLens 落盘目录内的文件".into());
    }
    std::process::Command::new("explorer.exe")
        .arg(format!("/select,{}", canon_target.display()))
        .creation_flags(0x08000000)
        .spawn()
        .map_err(err)?;
    Ok(())
}
#[tauri::command]
async fn traffic_stats(app: State<'_, App>) -> Res<TrafficStats> {
    let db = app.db.clone();
    tauri::async_runtime::spawn_blocking(move || db.traffic_stats())
        .await
        .map_err(err)
}
#[tauri::command]
async fn state(app: State<'_, App>) -> Res<Value> {
    let d = app.devices.lock().unwrap();
    let mut active = BTreeMap::new();
    for (k, (_, v)) in &d.active {
        active.insert(k, v);
    }
    let addr = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("192.0.2.1:80")?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip().to_string());
    let tls = app.db.tls.read().unwrap().clone();
    let cert = cert_info(&app.db);
    let rs = app.db.ruleset.read().unwrap();
    let rules_active = rs.business.iter().filter(|r| r.enabled).count()
        + rs.mocks.iter().filter(|m| m.enabled).count()
        + rs.breakpoints.iter().filter(|b| b.enabled).count();
    drop(rs);
    let storage = app.db.storage_stats();
    Ok(json!({
        "active": active,
        "pending": d.pending(),
        "pending_items": d.pending_details(),
        "ip": addr,
        "paused": app.db.paused.load(Ordering::Relaxed),
        "paused_sources": app.db.paused_source_list(),
        "warning": *app.db.error.lock().unwrap(),
        "tls": tls,
        "cert": cert,
        "pending_breaks": app.db.pending_breaks(),
        "rules_active": rules_active,
        "storage": storage
    }))
}
#[tauri::command]
async fn mumu() -> Res<Vec<Instance>> {
    tauri::async_runtime::spawn_blocking(scan)
        .await
        .map_err(err)?
}
#[tauri::command]
async fn device(
    app: State<'_, App>,
    op: String,
    key: String,
    port: u16,
    system: bool,
    ip: String,
) -> Res<()> {
    if !valid(&key) {
        return Err("来源无效".into());
    }
    let devices = app.devices.clone();
    if op == "stop" {
        app.db.pause_source(&key, false);
        return tauri::async_runtime::spawn_blocking(move || devices.lock().unwrap().stop(&key))
            .await
            .map_err(err)?;
    }
    if op == "restore" {
        tauri::async_runtime::spawn_blocking(move || devices.lock().unwrap().recover())
            .await
            .map_err(err)??;
        app.db.error.lock().unwrap().clear();
        return Ok(());
    }
    if op == "reattach" {
        let k2 = key.clone();
        let d2 = devices.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || d2.lock().unwrap().stop(&k2)).await;
    }
    let (addr, label, allowed) = if key == "lan" || key.starts_with("lan") {
        let allow = ip
            .parse::<Ipv4Addr>()
            .map_err(|_| "请填写手机或 POS 的局域网 IPv4 地址")?;
        (
            format!("0.0.0.0:{port}"),
            format!("设备 {ip}"),
            Some(IpAddr::V4(allow)),
        )
    } else if key == "local" {
        (format!("127.0.0.1:{port}"), "本机".into(), None)
    } else {
        (
            "127.0.0.1:0".to_string(),
            format!("MuMu {}", &key[2..]),
            None,
        )
    };
    let server = proxy::listen(
        addr.parse().map_err(err)?,
        key.clone(),
        label.clone(),
        allowed,
        app.db.clone(),
    )
    .await?;
    tauri::async_runtime::spawn_blocking(move || {
        devices.lock().unwrap().attach(&key, server, system, label)
    })
    .await
    .map_err(err)?
}
#[tauri::command]
async fn save_file(app: State<'_, App>, handle: AppHandle, cert: bool, text: String) -> Res<bool> {
    let (name, bytes) = if cert {
        ensure_ca(&app)?;
        (
            "FlowLens-Local.cer",
            app.db.ca.read().unwrap().as_ref().unwrap().der.clone(),
        )
    } else {
        ("FlowLens.har", text.into_bytes())
    };
    let Some(p) = handle
        .dialog()
        .file()
        .set_file_name(name)
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let path = p.into_path().map_err(err)?;
    if path.extension().and_then(|s| s.to_str()) != Some(if cert { "cer" } else { "har" }) {
        return Err("请保留原文件扩展名".into());
    }
    fs::write(path, bytes).map_err(err)?;
    Ok(true)
}
#[tauri::command]
async fn load_har(handle: AppHandle) -> Res<String> {
    let p = handle
        .dialog()
        .file()
        .add_filter("HAR", &["har"])
        .blocking_pick_file()
        .ok_or("已取消")?
        .into_path()
        .map_err(err)?;
    if fs::metadata(&p).map_err(err)?.len() > 32 * 1024 * 1024 {
        return Err("HAR 超过 32 MB，请拆分文件".into());
    }
    fs::read_to_string(p).map_err(err)
}
#[tauri::command]
async fn import_rows(app: State<'_, App>, records: Vec<Record>) -> Res<()> {
    for mut r in records {
        if !r.row.source.starts_with("HAR · ") || r.row.source.len() > 100 {
            r.row.source = "HAR".into();
        }
        app.db.push(r)?;
    }
    Ok(())
}
#[tauri::command]
fn hide(window: tauri::WebviewWindow) -> Res<()> {
    window.hide().map_err(err)
}
#[tauri::command]
fn set_close_behavior(app: State<'_, App>, close_to_tray: bool) {
    app.close_to_tray.store(close_to_tray, Ordering::Relaxed);
}

const GITHUB_REPO: &str = "qianyu296/FlowLens";
const BUILD_COMMIT: &str = env!("FLOWLENS_COMMIT");

fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let clean = s.trim().trim_start_matches('v').split('-').next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn update_client(direct: bool) -> Res<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("FlowLens/{}", env!("CARGO_PKG_VERSION")));
    if direct {
        b = b.no_proxy();
    }
    b.build().map_err(err)
}

async fn fetch_update_url(url: &str) -> Res<reqwest::Response> {
    match update_client(true)?.get(url).send().await {
        Ok(r) => Ok(r),
        Err(_) => update_client(false)?.get(url).send().await.map_err(err),
    }
}

fn eval_manifest_update(manifest: &Value, cur_ver: &str, cur_sem: (u64, u64, u64)) -> Option<Value> {
    let version = manifest.get("version").and_then(|v| v.as_str()).unwrap_or("");
    let tag = manifest.get("tag").and_then(|v| v.as_str()).unwrap_or("");
    let commit = manifest.get("commit").and_then(|v| v.as_str()).unwrap_or("");
    let download_url = manifest
        .get("download_url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if version.is_empty() && tag.is_empty() {
        return None;
    }

    let (has_update, label) = if tag == "latest" {
        let short = if commit.len() >= 7 { &commit[..7] } else { commit };
        let ver_newer = parse_semver(version).is_some_and(|sem| sem > cur_sem);
        let ver_not_older = parse_semver(version).is_none_or(|sem| sem >= cur_sem);
        let commit_newer = ver_not_older
            && BUILD_COMMIT != "unknown"
            && short.len() >= 7
            && !short.eq_ignore_ascii_case(BUILD_COMMIT);
        let newer = (ver_newer || commit_newer) && !download_url.is_empty();
        (newer, format!("latest ({short})"))
    } else if let Some(sem) = parse_semver(tag).or_else(|| parse_semver(version)) {
        let newer = sem > cur_sem && !download_url.is_empty();
        let lbl = if tag.starts_with('v') {
            tag.to_string()
        } else {
            format!("v{version}")
        };
        (newer, lbl)
    } else {
        (false, tag.to_string())
    };

    Some(json!({
        "current_version": cur_ver,
        "current_commit": BUILD_COMMIT,
        "has_update": has_update,
        "latest_version": label,
        "release_name": manifest.get("release_name").and_then(|v| v.as_str()).unwrap_or(""),
        "notes": manifest.get("notes").and_then(|v| v.as_str()).unwrap_or(""),
        "published_at": manifest.get("published_at").and_then(|v| v.as_str()).unwrap_or(""),
        "release_url": manifest.get("release_url").and_then(|v| v.as_str()).unwrap_or(""),
        "download_url": download_url
    }))
}

fn xml_tag_value<'a>(block: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let Some(start) = block.find(&open) else {
        return "";
    };
    let rest = &block[start + open.len()..];
    let Some(gt) = rest.find('>') else {
        return "";
    };
    let inner = &rest[gt + 1..];
    let Some(end) = inner.find(&close) else {
        return "";
    };
    inner[..end].trim()
}

fn parse_releases_atom(xml: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let tag_prefix = format!("/{GITHUB_REPO}/releases/tag/");
    let mut rest = xml;
    while let Some(s) = rest.find("<entry>") {
        rest = &rest[s + 7..];
        let Some(e) = rest.find("</entry>") else {
            break;
        };
        let entry = &rest[..e];
        rest = &rest[e + 8..];

        let Some(tp) = entry.find(&tag_prefix) else {
            continue;
        };
        let after = &entry[tp + tag_prefix.len()..];
        let Some(q) = after.find('"') else {
            continue;
        };
        let tag = after[..q].trim().to_string();
        if tag.is_empty() {
            continue;
        }
        let release_url = format!("https://github.com/{GITHUB_REPO}/releases/tag/{tag}");
        let title = xml_tag_value(entry, "title").to_string();
        let updated = xml_tag_value(entry, "updated").to_string();
        out.push((tag, title, updated, release_url));
    }
    out
}

fn extract_setup_download_url(html: &str, tag: &str) -> Option<String> {
    let prefix = format!("/{GITHUB_REPO}/releases/download/{tag}/");
    let mut rest = html;
    while let Some(idx) = rest.find(&prefix) {
        let after = &rest[idx..];
        let end = after.find('"').unwrap_or(after.len());
        let path = &after[..end];
        if path.ends_with("-setup.exe") {
            return Some(format!("https://github.com{path}"));
        }
        rest = &after[end..];
    }
    None
}

async fn check_update_from_manifest(cur_ver: &str, cur_sem: (u64, u64, u64)) -> Option<Value> {
    let url = format!("https://github.com/{GITHUB_REPO}/releases/download/latest/latest.json");
    let resp = fetch_update_url(&url).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let clean = text.trim_start_matches('\u{feff}');
    let manifest: Value = serde_json::from_str(clean).ok()?;
    eval_manifest_update(&manifest, cur_ver, cur_sem)
}

async fn check_update_from_web(cur_ver: &str, cur_sem: (u64, u64, u64)) -> Res<Value> {
    let atom_url = format!("https://github.com/{GITHUB_REPO}/releases.atom");
    let resp = fetch_update_url(&atom_url).await?;
    if !resp.status().is_success() {
        return Err(format!("检查更新失败（HTTP {}）", resp.status().as_u16()));
    }
    let xml = resp.text().await.map_err(err)?;
    let entries = parse_releases_atom(&xml);

    let chosen = entries
        .iter()
        .find(|(tag, _, _, _)| parse_semver(tag).is_some_and(|sem| sem > cur_sem))
        .map(|e| (e, true))
        .or_else(|| {
            entries
                .iter()
                .find(|(tag, _, _, _)| tag == "latest")
                .map(|e| (e, false))
        });

    if let Some(((tag, title, updated, release_url), has_update)) = chosen {
        let assets_url = format!("https://github.com/{GITHUB_REPO}/releases/expanded_assets/{tag}");
        let download_url = match fetch_update_url(&assets_url).await {
            Ok(r) if r.status().is_success() => r
                .text()
                .await
                .ok()
                .and_then(|html| extract_setup_download_url(&html, tag))
                .unwrap_or_default(),
            _ => String::new(),
        };
        Ok(json!({
            "current_version": cur_ver,
            "current_commit": BUILD_COMMIT,
            "has_update": has_update && !download_url.is_empty(),
            "latest_version": tag,
            "release_name": title,
            "notes": "",
            "published_at": updated,
            "release_url": release_url,
            "download_url": download_url
        }))
    } else {
        Ok(json!({
            "current_version": cur_ver,
            "current_commit": BUILD_COMMIT,
            "has_update": false,
            "latest_version": format!("v{cur_ver}"),
            "release_name": "",
            "notes": "",
            "published_at": "",
            "release_url": format!("https://github.com/{GITHUB_REPO}/releases"),
            "download_url": ""
        }))
    }
}

#[tauri::command]
async fn check_update() -> Res<Value> {
    let cur_ver = env!("CARGO_PKG_VERSION");
    let cur_sem = parse_semver(cur_ver).unwrap_or((0, 0, 0));

    if let Some(val) = check_update_from_manifest(cur_ver, cur_sem).await {
        return Ok(val);
    }

    let url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=5");
    let resp = match fetch_update_url(&url).await {
        Ok(r) => r,
        Err(e) => return check_update_from_web(cur_ver, cur_sem).await.or(Err(e)),
    };
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        if code == 403 || code == 429 {
            return check_update_from_web(cur_ver, cur_sem).await;
        }
        return check_update_from_web(cur_ver, cur_sem)
            .await
            .or_else(|_| Err(format!("检查更新失败（HTTP {code}）")));
    }
    let bytes = resp.bytes().await.map_err(err)?;
    let releases: Vec<Value> = serde_json::from_slice(&bytes).map_err(err)?;

    let find_setup = |rel: &Value| -> Option<String> {
        rel.get("assets")?
            .as_array()?
            .iter()
            .find(|a| {
                a.get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| n.ends_with("-setup.exe"))
            })
            .and_then(|a| a.get("browser_download_url"))
            .and_then(|u| u.as_str())
            .map(String::from)
    };

    let mut chosen: Option<(&Value, bool, String)> = None;
    for rel in &releases {
        if rel.get("draft").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let tag = rel.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(sem) = parse_semver(tag) {
            if sem > cur_sem {
                chosen = Some((rel, true, tag.to_string()));
                break;
            }
        }
    }
    if chosen.is_none() {
        if let Some(rel) = releases.iter().find(|r| {
            r.get("draft").and_then(|v| v.as_bool()) != Some(true)
                && r.get("tag_name").and_then(|v| v.as_str()) == Some("latest")
        }) {
            let target = rel
                .get("target_commitish")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let short = if target.len() >= 7 { &target[..7] } else { target };
            let newer = BUILD_COMMIT != "unknown"
                && short.len() >= 7
                && !short.eq_ignore_ascii_case(BUILD_COMMIT)
                && find_setup(rel).is_some();
            chosen = Some((rel, newer, format!("latest ({short})")));
        }
    }

    if let Some((rel, has_update, label)) = chosen {
        Ok(json!({
            "current_version": cur_ver,
            "current_commit": BUILD_COMMIT,
            "has_update": has_update,
            "latest_version": label,
            "release_name": rel.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "notes": rel.get("body").and_then(|v| v.as_str()).unwrap_or(""),
            "published_at": rel.get("published_at").and_then(|v| v.as_str()).unwrap_or(""),
            "release_url": rel.get("html_url").and_then(|v| v.as_str()).unwrap_or(""),
            "download_url": find_setup(rel).unwrap_or_default()
        }))
    } else {
        Ok(json!({
            "current_version": cur_ver,
            "current_commit": BUILD_COMMIT,
            "has_update": false,
            "latest_version": format!("v{cur_ver}"),
            "release_name": "",
            "notes": "",
            "published_at": "",
            "release_url": format!("https://github.com/{GITHUB_REPO}/releases"),
            "download_url": ""
        }))
    }
}

#[tauri::command]
async fn open_release(url: String) -> Res<()> {
    if !url.starts_with(&format!("https://github.com/{GITHUB_REPO}/")) {
        return Err("仅允许打开 FlowLens 官方 GitHub 页面".into());
    }
    std::process::Command::new("cmd")
        .args(["/C", "start", "", &url])
        .creation_flags(0x08000000)
        .spawn()
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
async fn install_update(handle: AppHandle, url: String) -> Res<()> {
    use futures_util::StreamExt;
    use std::io::Write;
    use tauri::Emitter;

    let prefix = format!("https://github.com/{GITHUB_REPO}/releases/download/");
    if !url.starts_with(&prefix) || !url.ends_with(".exe") {
        return Err("无效的安装包下载地址".into());
    }
    let _ = handle.emit(
        "update-progress",
        json!({ "stage": "connecting", "downloaded": 0u64, "total": 0u64, "percent": 0u8 }),
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent(format!("FlowLens/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(err)?;
    let resp = client.get(&url).send().await.map_err(err)?;
    if !resp.status().is_success() {
        return Err(format!("下载安装包失败（HTTP {}）", resp.status().as_u16()));
    }
    let total = resp.content_length().unwrap_or(0);
    let installer = std::env::temp_dir().join("FlowLens-Update-setup.exe");
    let mut file = fs::File::create(&installer).map_err(err)?;
    let mut stream = resp.bytes_stream();
    let mut downloaded: u64 = 0;
    let mut last_emit = std::time::Instant::now();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(err)?;
        file.write_all(&bytes).map_err(err)?;
        downloaded += bytes.len() as u64;
        if last_emit.elapsed().as_millis() >= 100 || (total > 0 && downloaded >= total) {
            let percent = if total > 0 {
                ((downloaded.saturating_mul(100)) / total).min(100) as u8
            } else {
                0
            };
            let _ = handle.emit(
                "update-progress",
                json!({
                    "stage": "downloading",
                    "downloaded": downloaded,
                    "total": total,
                    "percent": percent
                }),
            );
            last_emit = std::time::Instant::now();
        }
    }
    file.flush().map_err(err)?;
    drop(file);

    let _ = handle.emit(
        "update-progress",
        json!({
            "stage": "installing",
            "downloaded": downloaded,
            "total": if total > 0 { total } else { downloaded },
            "percent": 100u8
        }),
    );

    // Restore proxy and release sockets before launching in-place silent upgrade & exiting.
    cleanup(&handle);

    let current_exe_path = std::env::current_exe().ok();
    let current_exe = current_exe_path
        .as_ref()
        .and_then(|p| p.to_str())
        .unwrap_or_default()
        .to_string();
    let install_dir = current_exe_path
        .as_ref()
        .and_then(|p| p.parent())
        .and_then(|p| p.to_str())
        .unwrap_or_default()
        .to_string();
    let installer_str = installer.to_string_lossy().to_string();
    let pid = std::process::id();
    let ps_path = std::env::temp_dir().join("flowlens-update.ps1");
    let ps_script = format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
Wait-Process -Id {pid} -Timeout 15
if (Get-Process -Id {pid}) {{
    Stop-Process -Id {pid} -Force
    Start-Sleep -Milliseconds 500
}}
Start-Sleep -Milliseconds 500
$installer = '{installer}'
$exe = '{exe}'
$dir = '{dir}'
$argStr = if ($dir) {{ "/S /D=$dir" }} else {{ "/S" }}
$p = Start-Process -FilePath $installer -ArgumentList $argStr -Wait -PassThru
if ($p -and $p.ExitCode -eq 0) {{
    if ($exe -and (Test-Path $exe)) {{
        Start-Process -FilePath $exe
    }} elseif (Test-Path "$env:LOCALAPPDATA\FlowLens\flowlens.exe") {{
        Start-Process -FilePath "$env:LOCALAPPDATA\FlowLens\flowlens.exe"
    }}
}} else {{
    Start-Process -FilePath $installer
}}
"#,
        pid = pid,
        installer = installer_str.replace('\'', "''"),
        exe = current_exe.replace('\'', "''"),
        dir = install_dir.replace('\'', "''"),
    );
    fs::write(&ps_path, ps_script).map_err(err)?;
    std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            &ps_path.to_string_lossy(),
        ])
        .creation_flags(0x08000000)
        .spawn()
        .map_err(err)?;
    handle.exit(0);
    Ok(())
}

fn locate_cli() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for cand in [dir.join("bin").join("flowlens-cli.exe"), dir.join("flowlens-cli.exe")] {
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn norm_dir(s: &str) -> String {
    s.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase()
}

fn path_contains(path_env: &str, dir: &str) -> bool {
    let target = norm_dir(dir);
    !target.is_empty() && path_env.split(';').any(|p| norm_dir(p) == target)
}

fn read_user_path() -> String {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey("Environment")
        .and_then(|k| k.get_value::<String, _>("Path"))
        .unwrap_or_default()
}

fn broadcast_env_change() {
    #[link(name = "user32")]
    extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: *const u16,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }
    let env: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut res: usize = 0;
    unsafe {
        // HWND_BROADCAST = 0xFFFF, WM_SETTINGCHANGE = 0x001A, SMTO_ABORTIFHUNG = 0x0002
        SendMessageTimeoutW(0xFFFF, 0x001A, 0, env.as_ptr(), 0x0002, 2000, &mut res);
    }
}

fn update_user_path(dir: &str, enable: bool) -> Res<bool> {
    let target = norm_dir(dir);
    if target.is_empty() {
        return Err("CLI 目录无效".into());
    }
    let env_key = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            "Environment",
            winreg::enums::KEY_READ | winreg::enums::KEY_WRITE,
        )
        .map_err(err)?;
    let cur = env_key.get_value::<String, _>("Path").unwrap_or_default();
    let mut parts: Vec<String> = cur
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let existed = parts.iter().any(|p| norm_dir(p) == target);
    if enable {
        if !existed {
            parts.push(dir.to_string());
        }
    } else {
        parts.retain(|p| norm_dir(p) != target);
    }
    let joined = parts.join(";");
    let mut wide: Vec<u8> = joined
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    if wide.is_empty() {
        wide = vec![0, 0];
    }
    let rv = winreg::RegValue {
        bytes: wide,
        vtype: winreg::enums::RegType::REG_EXPAND_SZ,
    };
    env_key.set_raw_value("Path", &rv).map_err(err)?;
    broadcast_env_change();
    Ok(enable)
}

fn build_cli_info() -> Value {
    let Some(exe) = locate_cli() else {
        return json!({
            "available": false,
            "exe_path": "",
            "dir": "",
            "in_path": false,
            "mcp_config": ""
        });
    };
    let exe_str = exe.to_string_lossy().to_string();
    let dir_str = exe
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let in_path = path_contains(&read_user_path(), &dir_str);
    let mcp_config = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "flowlens": {
                "command": if in_path { "flowlens-cli" } else { exe_str.as_str() },
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default();
    json!({
        "available": true,
        "exe_path": exe_str,
        "dir": dir_str,
        "in_path": in_path,
        "mcp_config": mcp_config
    })
}

#[tauri::command]
fn cli_info() -> Value {
    build_cli_info()
}

#[tauri::command]
fn cli_set_path(app: State<'_, App>, enable: bool) -> Res<Value> {
    let exe = locate_cli().ok_or("未找到内置的 flowlens-cli.exe")?;
    let dir = exe
        .parent()
        .ok_or("无法定位 CLI 目录")?
        .to_string_lossy()
        .to_string();
    let optout = app.devices.lock().unwrap().dir.join("cli-path-optout");
    if enable {
        let _ = fs::remove_file(&optout);
    } else {
        let _ = fs::write(&optout, b"1");
    }
    update_user_path(&dir, enable)?;
    Ok(build_cli_info())
}

fn cleanup(handle: &AppHandle) {
    let state = handle.state::<App>();
    state.db.release_all_breaks();
    state.control.lock().unwrap().take();
    state.devices.lock().unwrap().close();
}

fn show(handle: &AppHandle) {
    if let Some(w) = handle.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|h, _, _| show(h)))
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let handle = window.app_handle();
                if handle.state::<App>().close_to_tray.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    cleanup(handle);
                    handle.exit(0);
                }
            }
        })
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            fs::create_dir_all(&dir)?;
            let db = Store::new(dir.join("history.sqlite")).map_err(std::io::Error::other)?;
            let tls_cfg = TlsConfig::load(&dir);
            let need_ca = tls_cfg.active() || tls::Ca::exists(&dir);
            *db.tls.write().unwrap() = tls_cfg;
            *db.ruleset.write().unwrap() = Ruleset::load(&dir);
            *db.capacity.write().unwrap() = CapacityConfig::load(&dir);
            if need_ca {
                match tls::Ca::load(&dir) {
                    Ok(ca) => *db.ca.write().unwrap() = Some(ca),
                    Err(e) => *db.error.lock().unwrap() = format!("加载调试证书失败 · {e}"),
                }
            }
            let devices = Arc::new(Mutex::new(Devices {
                dir: dir.clone(),
                active: BTreeMap::new(),
            }));
            if let Err(e) = devices.lock().unwrap().recover() {
                *db.error.lock().unwrap() = e
            }
            let ctl = match tauri::async_runtime::block_on(control::start(
                dir.clone(),
                db.clone(),
                devices.clone(),
            )) {
                Ok(s) => Some(s),
                Err(e) => {
                    *db.error.lock().unwrap() = format!("本地控制服务启动失败 · {e}");
                    None
                }
            };
            if let Some(cli_exe) = locate_cli() {
                if cli_exe
                    .parent()
                    .and_then(|p| p.file_name())
                    .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
                    && !dir.join("cli-path-optout").exists()
                {
                    if let Some(cli_dir) = cli_exe.parent().and_then(|p| p.to_str()) {
                        if !path_contains(&read_user_path(), cli_dir) {
                            let _ = update_user_path(cli_dir, true);
                        }
                    }
                }
            }
            let mon_devices = devices.clone();
            let mon_dir = dir;
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(8)).await;
                    let targets = mon_devices.lock().unwrap().check_targets();
                    if targets.is_empty() {
                        continue;
                    }
                    let d = mon_dir.clone();
                    if let Ok(results) = tauri::async_runtime::spawn_blocking(move || {
                        targets
                            .into_iter()
                            .map(|(k, port, sys)| {
                                let (st, reason) = probe_source(&d, &k, port, sys);
                                (k, st, reason, now())
                            })
                            .collect::<Vec<_>>()
                    })
                    .await
                    {
                        let devices = mon_devices.clone();
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            devices.lock().unwrap().apply_health(results);
                        }).await;
                    }
                }
            });
            app.manage(App {
                db,
                devices,
                control: Mutex::new(ctl),
                close_to_tray: AtomicBool::new(false),
            });
            let open = tauri::menu::MenuItem::with_id(app, "open", "显示流镜", true, None::<&str>)?;
            let exit =
                tauri::menu::MenuItem::with_id(app, "quit", "停止抓包并退出", true, None::<&str>)?;
            let menu = tauri::menu::Menu::with_items(app, &[&open, &exit])?;
            tauri::tray::TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("FlowLens 流镜")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|a, e| {
                    if e.id.as_ref() == "quit" {
                        cleanup(a);
                        a.exit(0);
                    } else {
                        show(a)
                    }
                })
                .on_tray_icon_event(|tray, e| {
                    if matches!(
                        e,
                        tauri::tray::TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            ..
                        }
                    ) {
                        show(tray.app_handle())
                    }
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            rows,
            detail,
            search,
            sessions,
            pause,
            pause_source,
            replay,
            configure,
            cert_op,
            state,
            mumu,
            device,
            save_file,
            load_har,
            import_rows,
            hide,
            set_close_behavior,
            check_update,
            open_release,
            install_update,
            cli_info,
            cli_set_path,
            get_rules,
            save_rules,
            rollback_rules,
            resolve_break,
            active_streams,
            stream_events,
            storage_stats,
            get_capacity,
            save_capacity,
            cleanup_blobs,
            reveal_blob,
            traffic_stats
        ])
        .build(tauri::generate_context!())
        .expect("无法启动流镜")
        .run(|a, event| {
            if matches!(
                event,
                tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }
            ) {
                cleanup(a);
            }
        });
}
