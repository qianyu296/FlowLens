use crate::{
    proxy::Server,
    store::{err, Res},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};
use windows_sys::Win32::Networking::WinInet::*;
use winreg::{enums::*, RegKey};

#[derive(Serialize, Clone)]
pub struct Instance {
    pub index: u32,
    pub name: String,
    pub port: u16,
    pub android: String,
}
pub fn parse(text: &str) -> Res<Vec<Instance>> {
    let data: serde_json::Value =
        serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(err)?;
    let mut out = vec![];
    let entries = if data["index"].is_null() {
        data.as_object()
            .ok_or("无法读取 MuMu 列表")?
            .values()
            .collect()
    } else {
        vec![&data]
    };
    for v in entries {
        let Ok(index) = v["index"].to_string().trim_matches('"').parse::<u32>() else {
            continue;
        };
        let port = if v["is_android_started"] == true {
            v["adb_port"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or_default()
        } else {
            0
        };
        out.push(Instance {
            index,
            port,
            name: v["name"].as_str().unwrap_or("MuMu").into(),
            android: v["android_version"].as_str().unwrap_or_default().into(),
        });
    }
    out.sort_by_key(|v| v.index);
    Ok(out)
}
fn run(app: &str, args: &[&str]) -> Res<String> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MuMuPlayer")
        .map_err(|_| "未找到 MuMu 安装信息")?;
    let root: String = key.get_value("InstallLocation").map_err(err)?;
    let exe = Path::new(root.trim_matches('"')).join("nx_main").join(app);
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(0x08000000)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(err)?;
    let start = std::time::Instant::now();
    while child.try_wait().map_err(err)?.is_none() {
        if start.elapsed().as_secs() > 10 {
            let _ = child.kill();
            let _ = child.wait();
            return Err("MuMu 命令超时".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(35))
    }
    let out = child.wait_with_output().map_err(err)?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().into())
}
pub fn scan() -> Res<Vec<Instance>> {
    parse(&run("MuMuManager.exe", &["info", "-v", "all"])?)
}
fn connect(index: u32) -> Res<String> {
    let d = scan()?
        .into_iter()
        .find(|d| d.index == index && d.port > 0)
        .ok_or("请先启动对应 MuMu 实例")?;
    let addr = format!("127.0.0.1:{}", d.port);
    run("adb.exe", &["connect", &addr])?;
    if adb(&addr, &["get-state"])? != "device" {
        return Err("ADB 未就绪".into());
    }
    Ok(addr)
}
fn adb(addr: &str, args: &[&str]) -> Res<String> {
    let mut a = vec!["-s", addr];
    a.extend_from_slice(args);
    match run("adb.exe", &a) {
        // A restarted ADB daemon forgets local TCP devices. Reconnect only
        // on transport selection failures, before the command reached Android.
        Err(e) if e.contains("device '") && e.contains("not found") => {
            run("adb.exe", &["connect", addr])?;
            run("adb.exe", &a)
        }
        result => result,
    }
}
fn get_proxy(addr: &str) -> Res<String> {
    adb(addr, &["shell", "settings", "get", "global", "http_proxy"])
}
pub fn owns(current: &str, port: u16) -> bool {
    let target = format!("127.0.0.1:{port}");
    let cur = current.trim();
    if cur.is_empty() {
        return false;
    }
    cur == target
        || cur == format!("http://{target}")
        || cur
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .all(|part| {
                let val = part.split_once('=').map(|(_, v)| v).unwrap_or(part).trim();
                val == target || val == format!("http://{target}")
            })
}
fn key() -> Res<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        )
        .map_err(err)
}
fn notify() {
    unsafe {
        for opt in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            InternetSetOptionW(std::ptr::null(), opt, std::ptr::null(), 0);
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Snapshot {
    Windows {
        server: Option<String>,
        enabled: Option<u32>,
        port: u16,
    },
    MuMu {
        index: u32,
        old: String,
        remote: u16,
        local: u16,
    },
}
fn read_value<T: winreg::types::FromRegValue>(k: &RegKey, n: &str) -> Res<Option<T>> {
    match k.get_value(n) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e)),
    }
}
fn update<T: winreg::types::ToRegValue>(k: &RegKey, n: &str, v: Option<T>) -> Res<()> {
    if let Some(val) = v {
        k.set_value(n, &val).map_err(err)
    } else {
        match k.delete_value(n) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err(e)),
            _ => Ok(()),
        }
    }
}
fn unmap(addr: &str, remote: u16, local: u16) -> Res<()> {
    let r = format!("tcp:{remote}");
    let l = format!("tcp:{local}");
    if adb(addr, &["reverse", "--list"])?.lines().any(|s| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .ends_with(&[r.as_str(), l.as_str()])
    }) {
        adb(addr, &["reverse", "--remove", &r])?;
    }
    Ok(())
}
fn probe_http(addr: &str, remote: u16) -> Res<()> {
    let probe = format!(
        "(printf 'GET /ping HTTP/1.0\\r\\n\\r\\n'; sleep 1) | nc -w 3 -W 4 127.0.0.1 {remote}"
    );
    if !adb(addr, &["shell", &probe])?.contains("FlowLens ready") {
        return Err("模拟器 HTTP 探测失败".into());
    }
    Ok(())
}
fn safe_proxy(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".:-_[]".contains(c))
}
fn restore(dir: &Path, name: &str) -> Res<()> {
    let file = dir.join(format!("restore-{name}.json"));
    if !file.exists() {
        return Ok(());
    }
    match serde_json::from_slice(&fs::read(&file).map_err(err)?).map_err(err)? {
        Snapshot::Windows {
            server,
            enabled,
            port,
        } => {
            let k = key()?;
            if owns(
                &read_value::<String>(&k, "ProxyServer")?.unwrap_or_default(),
                port,
            ) {
                let self_ref = server.as_deref().is_some_and(|s| owns(s, port));
                let (prev_enabled, prev_server) = if self_ref {
                    (0u32, None)
                } else {
                    (enabled.unwrap_or(0), server)
                };
                k.set_value("ProxyEnable", &prev_enabled).map_err(err)?;
                update(&k, "ProxyServer", prev_server)?;
                notify();
            }
        }
        Snapshot::MuMu {
            index,
            old,
            remote,
            local,
        } => {
            let addr = connect(index)?;
            if owns(&get_proxy(&addr)?, remote) {
                if !safe_proxy(&old) {
                    return Err("原代理值异常".into());
                }
                if old == "null" || old == ":0" {
                    adb(
                        &addr,
                        &["shell", "settings", "put", "global", "http_proxy", ":0"],
                    )?;
                    adb(
                        &addr,
                        &["shell", "settings", "delete", "global", "http_proxy"],
                    )?;
                } else {
                    adb(
                        &addr,
                        &["shell", "settings", "put", "global", "http_proxy", &old],
                    )?;
                }
                if owns(&get_proxy(&addr)?, remote) {
                    return Err("模拟器代理恢复失败".into());
                }
            }
            unmap(&addr, remote, local)?;
        }
    }
    fs::remove_file(file).map_err(err)
}
#[derive(Serialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub addr: String,
    pub system: bool,
    pub status: String,
    pub reason: String,
    pub checked_at: u64,
}
#[derive(Serialize, Clone, Debug)]
pub struct PendingRestore {
    pub key: String,
    pub label: String,
    pub reason: String,
}
pub struct Devices {
    pub dir: PathBuf,
    pub active: BTreeMap<String, (Server, Device)>,
}
pub fn valid(name: &str) -> bool {
    name == "local"
        || name == "lan"
        || name
            .strip_prefix("lan")
            .is_some_and(|v| v.parse::<u32>().is_ok())
        || name
            .strip_prefix("mu")
            .is_some_and(|v| v.parse::<u32>().is_ok())
}
pub fn probe_source(dir: &Path, key_name: &str, local_port: u16, system: bool) -> (String, String) {
    if key_name == "local" {
        if !system {
            return ("ready".into(), String::new());
        }
        let Ok(k) = key() else {
            return ("disconnected".into(), "无法读取 Windows 代理设置".into());
        };
        let enabled = read_value::<u32>(&k, "ProxyEnable").ok().flatten();
        let server = read_value::<String>(&k, "ProxyServer")
            .ok()
            .flatten()
            .unwrap_or_default();
        if enabled != Some(1) || !owns(&server, local_port) {
            return (
                "disconnected".into(),
                "Windows 系统代理已被关闭或修改，如需继续抓包请重新接入".into(),
            );
        }
        return ("ready".into(), String::new());
    }
    if key_name == "lan" || key_name.starts_with("lan") {
        return ("ready".into(), String::new());
    }
    if let Some(v) = key_name.strip_prefix("mu") {
        let Ok(index) = v.parse::<u32>() else {
            return ("disconnected".into(), "无效的 MuMu 实例编号".into());
        };
        let file = dir.join(format!("restore-{key_name}.json"));
        let snap = fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Snapshot>(&b).ok());
        let Some(Snapshot::MuMu { remote, local, .. }) = snap else {
            return (
                "disconnected".into(),
                "缺少模拟器代理快照，请重新接入".into(),
            );
        };
        let instances = match scan() {
            Ok(list) => list,
            Err(e) => {
                return (
                    "disconnected".into(),
                    format!("无法读取 MuMu 状态 · {e}"),
                )
            }
        };
        let Some(inst) = instances.into_iter().find(|d| d.index == index && d.port > 0) else {
            return (
                "disconnected".into(),
                "MuMu 实例已离线，重新启动后可重新接入或恢复代理".into(),
            );
        };
        let addr = format!("127.0.0.1:{}", inst.port);
        let r = format!("tcp:{remote}");
        let l = format!("tcp:{local}");
        let mapped = adb(&addr, &["reverse", "--list"])
            .ok()
            .is_some_and(|out| {
                out.lines().any(|s| {
                    s.split_whitespace()
                        .collect::<Vec<_>>()
                        .ends_with(&[r.as_str(), l.as_str()])
                })
            });
        if !mapped {
            return (
                "disconnected".into(),
                "ADB 反向通道已断开（模拟器可能已重启），请重新接入".into(),
            );
        }
        match get_proxy(&addr) {
            Ok(cur) if owns(&cur, remote) => return ("ready".into(), String::new()),
            Ok(_) => {
                return (
                    "disconnected".into(),
                    "模拟器代理已被外部修改，重新接入前需再次确认".into(),
                )
            }
            Err(e) => {
                return (
                    "disconnected".into(),
                    format!("无法检查模拟器代理 · {e}"),
                )
            }
        }
    }
    ("ready".into(), String::new())
}
impl Devices {
    pub fn pending(&self) -> Vec<String> {
        fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let s = e
                    .file_name()
                    .to_str()?
                    .strip_prefix("restore-")?
                    .strip_suffix(".json")?
                    .to_string();
                (valid(&s) && !self.active.contains_key(&s)).then_some(s)
            })
            .collect()
    }
    pub fn pending_details(&self) -> Vec<PendingRestore> {
        self.pending()
            .into_iter()
            .map(|k| {
                let label = if k == "local" {
                    "本机 Windows 系统代理".to_string()
                } else if let Some(idx) = k.strip_prefix("mu") {
                    format!("MuMu {idx} 模拟器代理")
                } else {
                    k.clone()
                };
                PendingRestore {
                    key: k,
                    label,
                    reason: "上次退出时未完成代理恢复，请确认设备在线后重试恢复".into(),
                }
            })
            .collect()
    }
    pub fn check_targets(&self) -> Vec<(String, u16, bool)> {
        self.active
            .iter()
            .map(|(k, (srv, dev))| (k.clone(), srv.addr.port(), dev.system))
            .collect()
    }
    pub fn apply_health(&mut self, updates: Vec<(String, String, String, u64)>) {
        for (k, status, reason, checked_at) in updates {
            if let Some((_, dev)) = self.active.get_mut(&k) {
                dev.status = status;
                dev.reason = reason;
                dev.checked_at = checked_at;
            }
        }
    }
    pub fn recover(&self) -> Res<()> {
        let mut warnings = vec![];
        for name in self.pending() {
            if let Err(e) = restore(&self.dir, &name) {
                warnings.push(format!("{name} 待恢复 · {e}"))
            }
        }
        if warnings.is_empty() {
            Ok(())
        } else {
            Err(warnings.join("，"))
        }
    }
    pub fn stop(&mut self, name: &str) -> Res<()> {
        if !valid(name) {
            return Err("未知来源".into());
        }
        let removed = self.active.remove(name);
        let res = restore(&self.dir, name);
        if name == "local" {
            if let Some((srv, dev)) = removed {
                if dev.system {
                    if let Ok(k) = key() {
                        if owns(
                            &read_value::<String>(&k, "ProxyServer")
                                .ok()
                                .flatten()
                                .unwrap_or_default(),
                            srv.addr.port(),
                        ) {
                            let _ = k.set_value("ProxyEnable", &0u32);
                            let _ = update::<String>(&k, "ProxyServer", None);
                            notify();
                        }
                    }
                }
            }
        }
        res
    }
    pub fn attach(&mut self, name: &str, server: Server, system: bool, label: String) -> Res<()> {
        let port = server.addr.port();
        if !valid(name) || self.active.contains_key(name) {
            return Err("来源已启动或名称无效".into());
        }
        restore(&self.dir, name)?;
        let file = self.dir.join(format!("restore-{name}.json"));
        let save =
            |s: Snapshot| fs::write(&file, serde_json::to_vec(&s).map_err(err)?).map_err(err);
        let setup = || -> Res<()> {
            if name == "local" && system {
                let k = key()?;
                if read_value::<String>(&k, "AutoConfigURL")?.is_some_and(|s| !s.is_empty()) {
                    return Err("检测到 PAC 配置，请使用手动代理模式".into());
                }
                let prev_server = read_value::<String>(&k, "ProxyServer")?;
                let prev_enabled = read_value::<u32>(&k, "ProxyEnable")?;
                let is_leftover = prev_server.as_deref().is_some_and(|s| owns(s, port));
                save(Snapshot::Windows {
                    server: if is_leftover { None } else { prev_server },
                    enabled: if is_leftover { Some(0) } else { prev_enabled },
                    port,
                })?;
                k.set_value("ProxyServer", &format!("127.0.0.1:{port}"))
                    .map_err(err)?;
                k.set_value("ProxyEnable", &1u32).map_err(err)?;
                notify();
            } else if let Some(v) = name.strip_prefix("mu") {
                let index = v.parse::<u32>().map_err(err)?;
                let addr = connect(index)?;
                let old = get_proxy(&addr)?;
                if !safe_proxy(&old) {
                    return Err("请先检查模拟器原代理设置".into());
                }
                let remote = adb(
                    &addr,
                    &["reverse", "--no-rebind", "tcp:0", &format!("tcp:{port}")],
                )?
                .parse::<u16>()
                .map_err(err)?;
                if let Err(e) = save(Snapshot::MuMu {
                    index,
                    old,
                    remote,
                    local: port,
                }) {
                    let _ = unmap(&addr, remote, port);
                    return Err(e);
                }
                probe_http(&addr, remote)?;
                adb(
                    &addr,
                    &[
                        "shell",
                        "settings",
                        "put",
                        "global",
                        "http_proxy",
                        &format!("127.0.0.1:{remote}"),
                    ],
                )?;
                if !owns(&get_proxy(&addr)?, remote) {
                    return Err("模拟器未应用代理".into());
                }
            }
            Ok(())
        };
        if let Err(e) = setup() {
            if let Err(extra) = restore(&self.dir, name) {
                return Err(format!("{e} · {extra}"));
            }
            return Err(e);
        }
        let d = Device {
            name: label,
            addr: server.addr.to_string(),
            system,
            status: "ready".into(),
            reason: String::new(),
            checked_at: crate::store::now(),
        };
        self.active.insert(name.into(), (server, d));
        Ok(())
    }
    pub fn close(&mut self) {
        for name in self.active.keys().cloned().collect::<Vec<_>>() {
            let _ = self.stop(&name);
        }
        let _ = self.recover();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a running local MuMu instance"]
async fn mumu_probe() {
    let db = crate::store::Store::new(":memory:").unwrap();
    let instance = scan().unwrap().into_iter().find(|v| v.port > 0).unwrap();
    let addr = connect(instance.index).unwrap();
    let before = get_proxy(&addr).unwrap();
    let server = crate::proxy::listen(
        "127.0.0.1:0".parse().unwrap(),
        "mu0".into(),
        "MuMu".into(),
        None,
        db.clone(),
    )
    .await
    .unwrap();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = origin.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = origin.accept().await.unwrap();
        let mut b = [0; 2048];
        let _ = s.read(&mut b).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nFlowLensTest",
        )
        .await
        .unwrap();
    });
    let port = server.addr.port();
    let remote = adb(
        &addr,
        &["reverse", "--no-rebind", "tcp:0", &format!("tcp:{port}")],
    )
    .unwrap()
    .parse::<u16>()
    .unwrap();
    let ping = probe_http(&addr, remote);
    let result=adb(&addr,&["shell",&format!("(printf 'GET http://{endpoint}/test HTTP/1.0\\r\\nHost: {endpoint}\\r\\n\\r\\n'; sleep 1) | nc -w 3 -W 4 127.0.0.1 {remote}")]);
    unmap(&addr, remote, port).unwrap();
    assert_eq!(get_proxy(&addr).unwrap(), before);
    ping.unwrap();
    assert!(result.unwrap().contains("FlowLensTest"));
    let rows = db.list(0).unwrap();
    assert_eq!(rows[0].source, "MuMu");
    assert_eq!(rows[0].status, 200);
}
