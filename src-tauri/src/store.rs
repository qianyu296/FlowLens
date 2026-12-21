use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
pub type Res<T> = Result<T, String>;
pub fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Part {
    pub headers: Vec<(String, String)>,
    pub text: String,
    pub truncated: bool,
    pub bytes: u64,
}
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Row {
    pub id: i64,
    pub ts: u64,
    pub method: String,
    pub url: String,
    pub source: String,
    pub status: u16,
    pub ms: u64,
    pub size: u64,
    pub protocol: String,
    pub note: String,
    pub star: bool,
    pub business: String,
}
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Record {
    pub row: Row,
    pub request: Part,
    pub response: Part,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Rule {
    pub domain: String,
    pub path: String,
    pub field: String,
    pub equals: String,
    pub message: String,
}
impl Rule {
    fn check(&self, rec: &Record) -> Option<String> {
        let u = reqwest::Url::parse(&rec.row.url).ok()?;
        if self.domain.is_empty()
            || !u.host_str()?.eq_ignore_ascii_case(&self.domain)
            || !u.path().starts_with(&self.path)
        {
            return None;
        }
        let obj: serde_json::Value = serde_json::from_str(&rec.response.text).ok()?;
        let get = |k: &str| {
            k.trim_start_matches("$.")
                .split('.')
                .try_fold(&obj, |v, s| v.get(s))
        };
        let val = get(&self.field)?;
        if val
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| val.to_string())
            != self.equals
        {
            return None;
        }
        Some(
            get(&self.message)
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .unwrap_or("业务失败")
                .chars()
                .take(160)
                .collect(),
        )
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct TlsConfig {
    pub mode: String,
    pub include: Vec<String>,
    pub bypass: Vec<String>,
}
impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            include: vec![],
            bypass: vec![],
        }
    }
}
impl TlsConfig {
    pub fn valid_pattern(s: &str) -> bool {
        if s.is_empty() || s.len() > 253 {
            return false;
        }
        let body = s.strip_prefix("*.").unwrap_or(s);
        if body.is_empty()
            || body.starts_with('.')
            || body.ends_with('.')
            || body.contains("..")
            || body.contains('*')
        {
            return false;
        }
        body.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    }

    pub fn host_matches(pattern: &str, host: &str) -> bool {
        let p = pattern.trim().to_ascii_lowercase();
        let h = host.trim().to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || (h.len() > suffix.len() && h.ends_with(suffix) && h.as_bytes()[h.len() - suffix.len() - 1] == b'.')
        } else {
            p == h
        }
    }

    pub fn normalized(mut self) -> Res<Self> {
        if !matches!(self.mode.as_str(), "off" | "list" | "all") {
            return Err("HTTPS 解析模式无效".into());
        }
        let clean_list = |items: Vec<String>| -> Res<Vec<String>> {
            let mut out = Vec::new();
            for raw in items {
                let s = raw.trim().to_ascii_lowercase();
                if s.is_empty() {
                    continue;
                }
                if !Self::valid_pattern(&s) {
                    return Err(format!(
                        "域名格式无效：{raw}（请填写精确域名如 api.example.com 或通配符 *.example.com）"
                    ));
                }
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            Ok(out)
        };
        self.include = clean_list(self.include)?;
        self.bypass = clean_list(self.bypass)?;
        Ok(self)
    }

    pub fn should_inspect(&self, host: &str) -> bool {
        match self.mode.as_str() {
            "all" => !self.bypass.iter().any(|p| Self::host_matches(p, host)),
            "list" => {
                self.include.iter().any(|p| Self::host_matches(p, host))
                    && !self.bypass.iter().any(|p| Self::host_matches(p, host))
            }
            _ => false,
        }
    }

    pub fn active(&self) -> bool {
        self.mode == "all" || (self.mode == "list" && !self.include.is_empty())
    }

    pub fn load(dir: &Path) -> Self {
        std::fs::read_to_string(dir.join("tls-config.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .and_then(|c| c.normalized().ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Res<()> {
        let data = serde_json::to_string_pretty(self).map_err(err)?;
        std::fs::write(dir.join("tls-config.json"), data).map_err(err)
    }
}
pub struct Store {
    db: Mutex<Connection>,
    pub paused: AtomicBool,
    pub paused_sources: RwLock<std::collections::HashSet<String>>,
    pub rule: RwLock<Rule>,
    pub tls: RwLock<TlsConfig>,
    pub error: Mutex<String>,
    pub ca: RwLock<Option<crate::tls::Ca>>,
}
impl Store {
    pub fn new(path: impl AsRef<Path>) -> Res<Arc<Self>> {
        let db = Connection::open(path).map_err(err)?;
        db.execute_batch(
            "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-4096;
 CREATE TEMP TABLE live(id INTEGER PRIMARY KEY AUTOINCREMENT,summary TEXT, body TEXT);
 CREATE TABLE IF NOT EXISTS saved(sid INTEGER, name TEXT, summary TEXT, body TEXT);
 CREATE INDEX IF NOT EXISTS session_id ON saved(sid);",
        )
        .map_err(err)?;
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            paused: AtomicBool::new(false),
            paused_sources: Default::default(),
            rule: Default::default(),
            tls: Default::default(),
            ca: Default::default(),
            error: Default::default(),
        }))
    }
    pub fn pause(&self, v: bool) {
        self.paused.store(v, Ordering::Release)
    }
    pub fn pause_source(&self, key: &str, v: bool) {
        let mut set = self.paused_sources.write().unwrap();
        if v {
            set.insert(key.to_string());
        } else {
            set.remove(key);
        }
    }
    pub fn is_paused(&self, key: &str) -> bool {
        self.paused.load(Ordering::Relaxed) || self.paused_sources.read().unwrap().contains(key)
    }
    pub fn paused_source_list(&self) -> Vec<String> {
        let mut v: Vec<String> = self.paused_sources.read().unwrap().iter().cloned().collect();
        v.sort();
        v
    }
    pub fn push(&self, mut r: Record) -> Res<i64> {
        r.row.business = self.rule.read().unwrap().check(&r).unwrap_or_default();
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO live(summary,body) VALUES(?1,?2)",
            params![
                serde_json::to_string(&r.row).map_err(err)?,
                serde_json::to_string(&r).map_err(err)?
            ],
        )
        .map_err(err)?;
        let id = db.last_insert_rowid();
        if id % 100 == 0 {
            db.execute("DELETE FROM live WHERE id<=?1", [id - 100000])
                .map_err(err)?;
        }
        Ok(id)
    }
    pub fn record(&self, r: Record) {
        if let Err(e) = self.push(r) {
            *self.error.lock().unwrap() = e
        }
    }
    pub fn list(&self, after: i64) -> Res<Vec<Row>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT id,summary FROM live WHERE id>? ORDER BY id LIMIT 1000")
            .map_err(err)?;
        let mut it = stmt.query([after]).map_err(err)?;
        let mut v = vec![];
        while let Some(row) = it.next().map_err(err)? {
            let mut r: Row =
                serde_json::from_str(&row.get::<_, String>(1).map_err(err)?).map_err(err)?;
            r.id = row.get(0).map_err(err)?;
            v.push(r);
        }
        Ok(v)
    }
    pub fn detail(&self, id: i64) -> Res<Record> {
        let mut r: Record = serde_json::from_str(
            &self
                .db
                .lock()
                .unwrap()
                .query_row("SELECT body FROM live WHERE id=?", [id], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(err)?,
        )
        .map_err(err)?;
        r.row.id = id;
        Ok(r)
    }
    pub fn search(&self, q: String, after: i64, through: i64) -> Res<Vec<i64>> {
        let db = self.db.lock().unwrap();
        let mut s=db.prepare("SELECT id FROM live WHERE id>?2 AND id<=?3 AND (instr(lower(json_extract(body,'$.request.text')),lower(?1)) OR instr(lower(json_extract(body,'$.response.text')),lower(?1)))").map_err(err)?;
        let v = s
            .query_map(params![q, after, through], |r| r.get(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        Ok(v)
    }
    pub fn sessions(&self, op: &str, id: i64, name: &str) -> Res<Vec<(i64, String, u64)>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(err)?;
        match op {
            "clear" => {
                tx.execute("DELETE FROM live", []).map_err(err)?;
            }
            "save" => {
                let n = tx
                    .execute(
                        "INSERT INTO saved SELECT ?,?,summary,body FROM live",
                        params![now(), name],
                    )
                    .map_err(err)?;
                if n == 0 {
                    return Err("没有记录可保存".into());
                }
            }
            "load" => {
                tx.execute("DELETE FROM live", []).map_err(err)?;
                let n=tx.execute("INSERT INTO live(summary,body) SELECT summary,body FROM saved WHERE sid=? ORDER BY rowid",[id]).map_err(err)?;
                if n == 0 {
                    return Err("找不到会话".into());
                }
            }
            "remove" => {
                tx.execute("DELETE FROM saved WHERE sid=?", [id])
                    .map_err(err)?;
            }
            "star" => {
                tx.execute("UPDATE live SET summary=json_set(summary,'$.star',json(?1)), body=json_set(body,'$.row.star',json(?1)) WHERE id=?2",params![name,id]).map_err(err)?;
            }
            "list" => {}
            _ => return Err("未知操作".into()),
        }
        tx.commit().map_err(err)?;
        let mut stmt = db
            .prepare("SELECT sid,name,count(*) FROM saved GROUP BY sid ORDER BY sid DESC")
            .map_err(err)?;
        let v = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        Ok(v)
    }
    pub fn count(&self) -> Res<i64> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM live", [], |r| r.get(0))
            .map_err(err)
    }
    pub fn query(&self, f: &QueryFilter) -> Res<Vec<Row>> {
        let limit = f.limit.clamp(1, 500);
        let db = self.db.lock().unwrap();
        let sql = if f.after.is_some() {
            "SELECT id,summary,body FROM live WHERE id>?1 ORDER BY id ASC"
        } else {
            "SELECT id,summary,body FROM live ORDER BY id DESC"
        };
        let mut stmt = db.prepare(sql).map_err(err)?;
        let mut rows_it = if let Some(after) = f.after {
            stmt.query([after]).map_err(err)?
        } else {
            stmt.query([]).map_err(err)?
        };
        let q_lower = f
            .q
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let host_lower = f
            .host
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let source_lower = f
            .source
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let method_upper = f
            .method
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let status_spec = f
            .status
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut out = Vec::with_capacity(limit.min(128));
        while let Some(item) = rows_it.next().map_err(err)? {
            let mut r: Row =
                serde_json::from_str(&item.get::<_, String>(1).map_err(err)?).map_err(err)?;
            r.id = item.get(0).map_err(err)?;
            if let Some(ref src) = source_lower {
                if !r.source.to_ascii_lowercase().contains(src) {
                    continue;
                }
            }
            if let Some(ref m) = method_upper {
                if !r.method.eq_ignore_ascii_case(m) {
                    continue;
                }
            }
            if let Some(ref h) = host_lower {
                let parsed_host = reqwest::Url::parse(&r.url)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                    .unwrap_or_default();
                if !parsed_host.contains(h) {
                    continue;
                }
            }
            if let Some(ref st) = status_spec {
                let matched = match st.as_str() {
                    "error" | "err" | "fail" => r.status == 0 || r.status >= 400 || !r.business.is_empty(),
                    "2xx" => (200..300).contains(&r.status),
                    "3xx" => (300..400).contains(&r.status),
                    "4xx" => (400..500).contains(&r.status),
                    "5xx" => (500..600).contains(&r.status),
                    other => other.parse::<u16>().is_ok_and(|code| r.status == code),
                };
                if !matched {
                    continue;
                }
            }
            if let Some(ms) = f.slow_ms {
                if r.ms < ms {
                    continue;
                }
            }
            if f.starred == Some(true) && !r.star {
                continue;
            }
            if f.only_api {
                if r.method == "CONNECT" {
                    continue;
                }
                let path = reqwest::Url::parse(&r.url)
                    .ok()
                    .map(|u| u.path().to_ascii_lowercase())
                    .unwrap_or_default();
                if [
                    ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".webp", ".css",
                    ".js", ".gif", ".map",
                ]
                .iter()
                .any(|ext| path.ends_with(ext))
                {
                    continue;
                }
            }
            if let Some(ref q) = q_lower {
                let meta_hit = r.url.to_ascii_lowercase().contains(q)
                    || r.method.to_ascii_lowercase().contains(q)
                    || r.source.to_ascii_lowercase().contains(q)
                    || r.business.to_ascii_lowercase().contains(q)
                    || r.note.to_ascii_lowercase().contains(q);
                if !meta_hit {
                    let body_json = item.get::<_, String>(2).map_err(err)?;
                    if !body_json.to_ascii_lowercase().contains(q) {
                        continue;
                    }
                }
            }
            out.push(r);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }
}

#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct QueryFilter {
    pub after: Option<i64>,
    pub limit: usize,
    pub host: Option<String>,
    pub source: Option<String>,
    pub method: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
    pub slow_ms: Option<u64>,
    pub starred: Option<bool>,
    pub only_api: bool,
}

fn is_sensitive_key(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    l.contains("authorization")
        || l.contains("authorisation")
        || l.contains("cookie")
        || l.contains("token")
        || l.contains("api-key")
        || l.contains("api_key")
        || l.contains("apikey")
        || l.contains("password")
        || l.contains("passwd")
        || l.contains("secret")
        || l.contains("session")
        || l.contains("credential")
        || l.contains("signature")
        || l == "pwd"
        || l == "key"
        || l == "auth"
        || l.ends_with("-auth")
        || l.ends_with("_auth")
        || l.starts_with("auth-")
        || l.starts_with("auth_")
}

pub fn redact_url(raw: &str) -> String {
    let Ok(mut u) = reqwest::Url::parse(raw) else {
        return raw.to_string();
    };
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.set_fragment(None);
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| {
            if is_sensitive_key(&k) {
                (k.into_owned(), "***".into())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    if !pairs.is_empty() {
        let mut ser = u.query_pairs_mut();
        ser.clear();
        for (k, v) in pairs {
            ser.append_pair(&k, &v);
        }
    }
    u.to_string()
}

pub fn redact_record(rec: &Record) -> Record {
    let mut out = rec.clone();
    out.row.url = redact_url(&out.row.url);
    for part in [&mut out.request, &mut out.response] {
        for (k, v) in &mut part.headers {
            if is_sensitive_key(k) {
                *v = "***".into();
            } else if k.eq_ignore_ascii_case("referer") || k.eq_ignore_ascii_case("location") {
                *v = redact_url(v);
            }
        }
    }
    out
}

