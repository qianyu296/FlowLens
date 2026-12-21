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
    sync::{atomic::Ordering, Arc, Mutex},
};
use store::*;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
struct App {
    db: Arc<Store>,
    devices: Arc<Mutex<Devices>>,
    control: Mutex<Option<control::ControlServer>>,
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
    Ok(json!({
        "active": active,
        "pending": d.pending(),
        "ip": addr,
        "paused": app.db.paused.load(Ordering::Relaxed),
        "warning": *app.db.error.lock().unwrap(),
        "tls": tls,
        "cert": cert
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
    let (addr, label, allowed) = if key == "lan" {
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
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            fs::create_dir_all(&dir)?;
            let db = Store::new(dir.join("history.sqlite")).map_err(std::io::Error::other)?;
            let tls_cfg = TlsConfig::load(&dir);
            let need_ca = tls_cfg.active() || tls::Ca::exists(&dir);
            *db.tls.write().unwrap() = tls_cfg;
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
                dir,
                db.clone(),
                devices.clone(),
            )) {
                Ok(s) => Some(s),
                Err(e) => {
                    *db.error.lock().unwrap() = format!("本地控制服务启动失败 · {e}");
                    None
                }
            };
            app.manage(App {
                db,
                devices,
                control: Mutex::new(ctl),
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
                        a.exit(0)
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
            replay,
            configure,
            cert_op,
            state,
            mumu,
            device,
            save_file,
            load_har,
            import_rows,
            hide
        ])
        .build(tauri::generate_context!())
        .expect("无法启动流镜")
        .run(|a, event| {
            if let tauri::RunEvent::Exit = event {
                let state = a.state::<App>();
                state.control.lock().unwrap().take();
                state.devices.lock().unwrap().close();
            }
        });
}
