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
            rule: Default::default(),
            tls: Default::default(),
            ca: Default::default(),
            error: Default::default(),
        }))
    }
    pub fn pause(&self, v: bool) {
        self.paused.store(v, Ordering::Release)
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
}
