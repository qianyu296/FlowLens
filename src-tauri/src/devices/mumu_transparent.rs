use super::*;
use std::{
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Session {
    pub token: String,
}

pub(super) fn status_text(state: &str) -> String {
    let mut text = if state.split_whitespace().any(|s| s == "ipv6") {
        "MuMu 透明抓包".to_string()
    } else {
        "MuMu 透明抓包（IPv4）".to_string()
    };
    let old = state
        .split_whitespace()
        .find_map(|s| s.strip_prefix("old=")?.parse::<u32>().ok())
        .unwrap_or(0);
    if old > 0 {
        text.push_str(&format!(" · {old} 条既有直连连接将在重新建立后纳入抓包"));
    }
    text
}

impl Session {
    fn directory(&self) -> Res<String> {
        if self.token.len() != 64
            || !self
                .token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("无效的透明抓包会话".into());
        }
        Ok(format!("/data/local/tmp/flowlens-{}", &self.token[..16]))
    }

    fn command(&self, remote: u16, old: &str) -> Res<String> {
        let dir = self.directory()?;
        if !safe_proxy(old) {
            return Err("原代理值异常".into());
        }
        Ok(format!(
            "{dir}/relay --token {} --proxy-port {remote} --old-proxy \"{old}\" --directory {dir}",
            self.token
        ))
    }

    pub(super) fn ready(&self, addr: &str) -> Res<String> {
        let dir = self.directory()?;
        let chain = format!("FL_{}", &self.token[..16]);
        root(addr, &format!("[ -s {dir}/pid ] && [ -s {dir}/ready ] && kill -0 $(cat {dir}/pid) && iptables -w 3 -t nat -C OUTPUT -p tcp -m owner --uid-owner 10000-2147483647 -j {chain} && cat {dir}/ready"))
    }

    pub(super) fn deploy(&self, addr: &str) -> Res<()> {
        let dir = self.directory()?;
        let abi = adb(addr, &["shell", "getprop", "ro.product.cpu.abi"])?;
        let arch = match abi.trim() {
            "x86_64" => "amd64",
            "arm64-v8a" => "arm64",
            _ => return Err(format!("暂不支持该模拟器架构：{abi}")),
        };
        let binary = locate_helper(arch).ok_or("未找到内置的 MuMu 透明转发助手")?;
        let stage = format!("{dir}-stage");
        root(addr, &format!("mkdir -m 700 {dir}"))?;
        let result = (|| {
            adb(
                addr,
                &["push", binary.to_str().ok_or("助手路径无效")?, &stage],
            )?;
            root(
                addr,
                &format!(
                    "mv {stage} {dir}/relay && chown 0:0 {dir}/relay && chmod 700 {dir}/relay"
                ),
            )?;
            if root(addr, &format!("{dir}/relay --version"))? != "flowlens-android-helper 1" {
                return Err("MuMu 透明转发助手版本不匹配".into());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = adb(addr, &["shell", &format!("rm -f {stage}")]);
            let _ = root(addr, &format!("rm -f {dir}/relay; rmdir {dir}"));
        }
        result
    }

    pub(super) fn start(&self, addr: &str, remote: u16, old: &str) -> Res<String> {
        let dir = self.directory()?;
        let cmd = self.command(remote, old)?;
        root(
            addr,
            &format!("rm -f {dir}/stop {dir}/ready; nohup {cmd} >{dir}/log 2>&1 </dev/null &"),
        )?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if let Ok(state) = self.ready(addr) {
                if state.starts_with("ipv4") {
                    return Ok(state);
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        let log = root(addr, &format!("tail -n 8 {dir}/log")).unwrap_or_default();
        Err(format!("MuMu 透明转发启动失败 · {log}"))
    }

    pub(super) fn restart(&self, addr: &str, remote: u16, old: &str) -> Res<String> {
        self.stop(addr, remote, old)?;
        let dir = self.directory()?;
        let exists = root(addr, &format!("if [ -f {dir}/relay ]; then echo yes; fi"))?;
        if exists != "yes" {
            self.deploy(addr)?;
        }
        self.start(addr, remote, old)
    }

    pub(super) fn stop(&self, addr: &str, remote: u16, old: &str) -> Res<()> {
        let dir = self.directory()?;
        let cmd = self.command(remote, old)?;
        let exists = root(addr, &format!("if [ -f {dir}/relay ]; then echo yes; fi"))?;
        if exists == "yes" {
            root(addr, &format!("{cmd} --cleanup"))?;
        }
        Ok(())
    }

    pub(super) fn remove(&self, addr: &str, remote: u16, old: &str) -> Res<()> {
        self.stop(addr, remote, old)?;
        let dir = self.directory()?;
        root(addr, &format!("if [ -d {dir} ]; then rm -f {dir}/relay {dir}/log {dir}/pid {dir}/ready {dir}/ready.tmp {dir}/stop && rmdir {dir}; fi"))?;
        Ok(())
    }
}

fn root(addr: &str, command: &str) -> Res<String> {
    adb(addr, &["shell", &format!("su -c '{command}'")])
}

pub(super) fn available(addr: &str) -> bool {
    root(addr, "id").is_ok_and(|id| id.starts_with("uid=0("))
}

fn locate_helper(arch: &str) -> Option<PathBuf> {
    let name = format!("flowlens-android-{arch}");
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for path in [
        dir.join("bin").join(&name),
        dir.join(&name),
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("bin")
            .join(&name),
    ] {
        if path.is_file() {
            return Some(path);
        }
    }
    None
}
