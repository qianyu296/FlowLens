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
pub struct StreamEvent {
    pub seq: u64,
    pub ts: u64,
    /// "in" | "out" | "meta"
    pub dir: String,
    /// "sse" | "ws-text" | "ws-bin" | "ws-close" | "ws-ping" | "ws-pong"
    pub kind: String,
    pub event: String,
    pub text: String,
    pub bytes: u64,
}
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Part {
    pub headers: Vec<(String, String)>,
    pub text: String,
    pub truncated: bool,
    pub bytes: u64,
    pub blob_path: String,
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
    pub modified: String,
    pub stream_state: String,
    pub event_count: u64,
}
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Record {
    pub row: Row,
    pub request: Part,
    pub response: Part,
    pub original: Option<Box<Part>>,
    pub events: Vec<StreamEvent>,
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
#[derive(Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct BusinessRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub domain: String,
    pub path: String,
    pub field: String,
    pub equals: String,
    pub message: String,
}
impl BusinessRule {
    pub fn check(&self, rec: &Record) -> Option<String> {
        if !self.enabled || self.domain.is_empty() || self.field.is_empty() {
            return None;
        }
        let u = reqwest::Url::parse(&rec.row.url).ok()?;
        let host = u.host_str()?;
        if !TlsConfig::host_matches(&self.domain, host)
            || (!self.path.is_empty() && !u.path().starts_with(&self.path))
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
        let msg = get(&self.message)
            .and_then(|v| v.as_str())
            .filter(|m| !m.is_empty())
            .unwrap_or(if self.name.is_empty() {
                "业务失败"
            } else {
                self.name.as_str()
            });
        Some(msg.chars().take(160).collect())
    }
}

#[derive(Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct MockRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// "mock" | "rewrite"
    pub kind: String,
    pub domain: String,
    pub path: String,
    pub method: String,
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub delay_ms: u64,
}
impl MockRule {
    pub fn matches(&self, host: &str, path: &str, method: &str) -> bool {
        if !self.enabled || self.domain.is_empty() {
            return false;
        }
        if !self.method.is_empty() && !self.method.eq_ignore_ascii_case(method) {
            return false;
        }
        TlsConfig::host_matches(&self.domain, host)
            && (self.path.is_empty() || path.starts_with(&self.path))
    }
}

#[derive(Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct BreakpointRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub domain: String,
    pub path: String,
    pub method: String,
    /// "request" | "response" | "both"
    pub phase: String,
    pub timeout_secs: u64,
}
impl BreakpointRule {
    pub fn matches(&self, host: &str, path: &str, method: &str, phase: &str) -> bool {
        if !self.enabled || self.domain.is_empty() {
            return false;
        }
        let phase_ok = self.phase == "both" || self.phase.eq_ignore_ascii_case(phase);
        if !phase_ok {
            return false;
        }
        if !self.method.is_empty() && !self.method.eq_ignore_ascii_case(method) {
            return false;
        }
        TlsConfig::host_matches(&self.domain, host)
            && (self.path.is_empty() || path.starts_with(&self.path))
    }
    pub fn effective_timeout(&self) -> u64 {
        let t = if self.timeout_secs == 0 {
            30
        } else {
            self.timeout_secs
        };
        t.clamp(5, 120)
    }
}

#[derive(Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Ruleset {
    pub business: Vec<BusinessRule>,
    pub mocks: Vec<MockRule>,
    pub breakpoints: Vec<BreakpointRule>,
}
impl Ruleset {
    pub fn normalized(mut self) -> Res<Self> {
        for r in &mut self.business {
            r.domain = r.domain.trim().to_ascii_lowercase();
            if !r.domain.is_empty() && !TlsConfig::valid_pattern(&r.domain) {
                return Err(format!("业务规则域名格式无效：{}", r.domain));
            }
        }
        for m in &mut self.mocks {
            m.domain = m.domain.trim().to_ascii_lowercase();
            m.method = m.method.trim().to_ascii_uppercase();
            if !matches!(m.kind.as_str(), "mock" | "rewrite") {
                m.kind = "mock".into();
            }
            if m.kind == "mock" && m.status == 0 {
                m.status = 200;
            }
            m.delay_ms = m.delay_ms.min(30_000);
            if !m.domain.is_empty() && !TlsConfig::valid_pattern(&m.domain) {
                return Err(format!("模拟/改写规则域名格式无效：{}", m.domain));
            }
        }
        for b in &mut self.breakpoints {
            b.domain = b.domain.trim().to_ascii_lowercase();
            b.method = b.method.trim().to_ascii_uppercase();
            if !matches!(b.phase.as_str(), "request" | "response" | "both") {
                b.phase = "response".into();
            }
            b.timeout_secs = b.effective_timeout();
            if !b.domain.is_empty() && !TlsConfig::valid_pattern(&b.domain) {
                return Err(format!("断点规则域名格式无效：{}", b.domain));
            }
        }
        Ok(self)
    }

    pub fn check_business(&self, rec: &Record) -> Option<String> {
        for r in &self.business {
            if let Some(msg) = r.check(rec) {
                return Some(msg);
            }
        }
        None
    }

    pub fn find_mock(&self, host: &str, path: &str, method: &str, kind: &str) -> Option<MockRule> {
        self.mocks
            .iter()
            .find(|m| m.kind == kind && m.matches(host, path, method))
            .cloned()
    }

    pub fn find_breakpoint(
        &self,
        host: &str,
        path: &str,
        method: &str,
        phase: &str,
    ) -> Option<BreakpointRule> {
        self.breakpoints
            .iter()
            .find(|b| b.matches(host, path, method, phase))
            .cloned()
    }

    pub fn load(dir: &Path) -> Self {
        std::fs::read_to_string(dir.join("rules.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .and_then(|r| r.normalized().ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Res<()> {
        let data = serde_json::to_string_pretty(self).map_err(err)?;
        std::fs::write(dir.join("rules.json"), data).map_err(err)
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PendingBreak {
    pub id: String,
    pub rule_name: String,
    pub phase: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub created_at: u64,
    pub deadline_at: u64,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct BreakDecision {
    pub action: String,
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<String>,
}
impl Default for BreakDecision {
    fn default() -> Self {
        Self {
            action: "continue".into(),
            status: None,
            headers: None,
            body: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct CapacityConfig {
    pub max_records: usize,
    pub max_disk_mb: u64,
    pub retention_days: u64,
    pub spill_large: bool,
}
impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            max_records: 100_000,
            max_disk_mb: 512,
            retention_days: 7,
            spill_large: true,
        }
    }
}
impl CapacityConfig {
    pub fn normalized(mut self) -> Self {
        self.max_records = self.max_records.clamp(500, 200_000);
        self.max_disk_mb = self.max_disk_mb.clamp(32, 10_240);
        self.retention_days = self.retention_days.clamp(1, 365);
        self
    }
    pub fn load(dir: &Path) -> Self {
        std::fs::read_to_string(dir.join("capacity-config.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .map(Self::normalized)
            .unwrap_or_default()
    }
    pub fn save(&self, dir: &Path) -> Res<()> {
        let data = serde_json::to_string_pretty(self).map_err(err)?;
        std::fs::write(dir.join("capacity-config.json"), data).map_err(err)
    }
}

#[derive(Default, Serialize, Clone, Debug)]
pub struct StorageStats {
    pub live_count: usize,
    pub saved_sessions: usize,
    pub saved_rows: usize,
    pub db_bytes: u64,
    pub blobs_bytes: u64,
    pub blobs_count: usize,
    pub total_bytes: u64,
    pub max_disk_bytes: u64,
    pub over_capacity: bool,
    pub expired_sessions: usize,
    pub warning: String,
}

#[derive(Default, Serialize, Clone, Debug)]
pub struct BucketStat {
    pub name: String,
    pub count: usize,
    pub errors: usize,
    pub bytes: u64,
    pub avg_ms: u64,
}

#[derive(Default, Serialize, Clone, Debug)]
pub struct TrafficStats {
    pub total: usize,
    pub errors: usize,
    pub business_errors: usize,
    pub total_bytes: u64,
    pub avg_ms: u64,
    pub sse_total: usize,
    pub ws_total: usize,
    pub active_streams: usize,
    pub large_spilled: usize,
    pub by_source: Vec<BucketStat>,
    pub top_domains: Vec<BucketStat>,
}

pub struct Store {
    db: Mutex<Connection>,
    pub db_path: Option<std::path::PathBuf>,
    pub spill_dir: Option<std::path::PathBuf>,
    pub capacity: RwLock<CapacityConfig>,
    pub paused: AtomicBool,
    pub paused_sources: RwLock<std::collections::HashSet<String>>,
    pub rule: RwLock<Rule>,
    pub ruleset: RwLock<Ruleset>,
    pub prev_ruleset: RwLock<Option<Ruleset>>,
    pub breaks: Mutex<
        std::collections::HashMap<
            String,
            (PendingBreak, tokio::sync::oneshot::Sender<BreakDecision>),
        >,
    >,
    pub tls: RwLock<TlsConfig>,
    pub error: Mutex<String>,
    pub ca: RwLock<Option<crate::tls::Ca>>,
}
impl Store {
    pub fn new(path: impl AsRef<Path>) -> Res<Arc<Self>> {
        let p = path.as_ref();
        let db_path = (p != Path::new(":memory:")).then(|| p.to_path_buf());
        let spill_dir = db_path
            .as_ref()
            .and_then(|d| d.parent())
            .map(|dir| dir.join("blobs"));
        if let Some(ref sd) = spill_dir {
            let _ = std::fs::create_dir_all(sd);
        }
        let db = Connection::open(p).map_err(err)?;
        db.execute_batch(
            "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-4096;
 CREATE TEMP TABLE live(id INTEGER PRIMARY KEY AUTOINCREMENT,summary TEXT, body TEXT);
 CREATE TEMP TABLE stream_events(rid INTEGER, seq INTEGER, data TEXT);
 CREATE INDEX IF NOT EXISTS stream_events_rid ON stream_events(rid, seq);
 CREATE TABLE IF NOT EXISTS saved(sid INTEGER, name TEXT, summary TEXT, body TEXT);
 CREATE INDEX IF NOT EXISTS session_id ON saved(sid);",
        )
        .map_err(err)?;
        Ok(Arc::new(Self {
            db: Mutex::new(db),
            db_path,
            spill_dir,
            capacity: Default::default(),
            paused: AtomicBool::new(false),
            paused_sources: Default::default(),
            rule: Default::default(),
            ruleset: Default::default(),
            prev_ruleset: Default::default(),
            breaks: Default::default(),
            tls: Default::default(),
            ca: Default::default(),
            error: Default::default(),
        }))
    }
    pub fn set_spill_dir(&self, _unused: &Path) {}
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
    pub fn register_break(
        &self,
        item: PendingBreak,
    ) -> tokio::sync::oneshot::Receiver<BreakDecision> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.breaks.lock().unwrap().insert(item.id.clone(), (item, tx));
        rx
    }
    pub fn resolve_break(&self, id: &str, decision: BreakDecision) -> bool {
        if let Some((_, tx)) = self.breaks.lock().unwrap().remove(id) {
            let _ = tx.send(decision);
            true
        } else {
            false
        }
    }
    pub fn remove_break(&self, id: &str) {
        self.breaks.lock().unwrap().remove(id);
    }
    pub fn pending_breaks(&self) -> Vec<PendingBreak> {
        let mut list: Vec<PendingBreak> = self
            .breaks
            .lock()
            .unwrap()
            .values()
            .map(|(p, _)| p.clone())
            .collect();
        list.sort_by_key(|b| b.created_at);
        list
    }
    pub fn release_all_breaks(&self) {
        let mut map = self.breaks.lock().unwrap();
        for (_, (_, tx)) in map.drain() {
            let _ = tx.send(BreakDecision::default());
        }
    }
    pub fn push(&self, mut r: Record) -> Res<i64> {
        let biz = self
            .ruleset
            .read()
            .unwrap()
            .check_business(&r)
            .or_else(|| self.rule.read().unwrap().check(&r));
        r.row.business = biz.unwrap_or_default();
        let max_records = self.capacity.read().unwrap().max_records as i64;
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
        if !r.events.is_empty() {
            let mut stmt = db
                .prepare("INSERT INTO stream_events(rid,seq,data) VALUES(?1,?2,?3)")
                .map_err(err)?;
            for ev in &r.events {
                stmt.execute(params![id, ev.seq as i64, serde_json::to_string(ev).map_err(err)?])
                    .map_err(err)?;
            }
        }
        if id % 100 == 0 && id > max_records {
            let cutoff = id - max_records;
            db.execute("DELETE FROM stream_events WHERE rid<=?1", [cutoff])
                .map_err(err)?;
            db.execute("DELETE FROM live WHERE id<=?1", [cutoff])
                .map_err(err)?;
            drop(db);
            self.prune_orphan_blobs();
        }
        Ok(id)
    }
    pub fn record(&self, r: Record) {
        if let Err(e) = self.push(r) {
            *self.error.lock().unwrap() = e
        }
    }
    pub fn append_stream_event(&self, id: i64, ev: &StreamEvent) -> Res<()> {
        let db = self.db.lock().unwrap();
        if ev.seq <= 5000 {
            db.execute(
                "INSERT INTO stream_events(rid,seq,data) VALUES(?1,?2,?3)",
                params![id, ev.seq as i64, serde_json::to_string(ev).map_err(err)?],
            )
            .map_err(err)?;
        }
        Ok(())
    }
    pub fn update_stream_row(
        &self,
        id: i64,
        status: u16,
        ms: u64,
        size: u64,
        note: &str,
        stream_state: &str,
        event_count: u64,
        response_text: Option<&str>,
    ) -> Res<()> {
        let db = self.db.lock().unwrap();
        let body_str: String = db
            .query_row("SELECT body FROM live WHERE id=?", [id], |r| r.get(0))
            .map_err(err)?;
        let mut rec: Record = serde_json::from_str(&body_str).map_err(err)?;
        if status > 0 {
            rec.row.status = status;
        }
        rec.row.ms = ms;
        rec.row.size = size;
        rec.row.note = note.to_string();
        rec.row.stream_state = stream_state.to_string();
        rec.row.event_count = event_count;
        if let Some(txt) = response_text {
            rec.response.text = txt.to_string();
            rec.response.bytes = size;
        }
        db.execute(
            "UPDATE live SET summary=?1, body=?2 WHERE id=?3",
            params![
                serde_json::to_string(&rec.row).map_err(err)?,
                serde_json::to_string(&rec).map_err(err)?,
                id
            ],
        )
        .map_err(err)?;
        Ok(())
    }
    pub fn active_streams(&self) -> Res<Vec<Row>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT id,summary FROM live WHERE json_extract(summary,'$.stream_state')='open' ORDER BY id DESC LIMIT 100")
            .map_err(err)?;
        let mut it = stmt.query([]).map_err(err)?;
        let mut v = vec![];
        while let Some(row) = it.next().map_err(err)? {
            let mut r: Row =
                serde_json::from_str(&row.get::<_, String>(1).map_err(err)?).map_err(err)?;
            r.id = row.get(0).map_err(err)?;
            v.push(r);
        }
        Ok(v)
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
        let db = self.db.lock().unwrap();
        let mut r: Record = serde_json::from_str(
            &db.query_row("SELECT body FROM live WHERE id=?", [id], |r| {
                r.get::<_, String>(0)
            })
            .map_err(err)?,
        )
        .map_err(err)?;
        r.row.id = id;
        let mut stmt = db
            .prepare("SELECT data FROM stream_events WHERE rid=?1 ORDER BY seq ASC LIMIT 5000")
            .map_err(err)?;
        let mut it = stmt.query([id]).map_err(err)?;
        let mut events = Vec::new();
        while let Some(row) = it.next().map_err(err)? {
            if let Ok(ev) = serde_json::from_str::<StreamEvent>(&row.get::<_, String>(0).map_err(err)?) {
                events.push(ev);
            }
        }
        if !events.is_empty() {
            r.events = events;
        }
        Ok(r)
    }
    pub fn stream_events(&self, id: i64, after_seq: u64) -> Res<Vec<StreamEvent>> {
        let db = self.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT data FROM stream_events WHERE rid=?1 AND seq>?2 ORDER BY seq ASC LIMIT 1000")
            .map_err(err)?;
        let mut it = stmt.query(params![id, after_seq as i64]).map_err(err)?;
        let mut out = Vec::new();
        while let Some(row) = it.next().map_err(err)? {
            if let Ok(ev) = serde_json::from_str::<StreamEvent>(&row.get::<_, String>(0).map_err(err)?) {
                out.push(ev);
            }
        }
        Ok(out)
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
        let mut need_prune = false;
        match op {
            "clear" => {
                tx.execute("DELETE FROM stream_events", []).map_err(err)?;
                tx.execute("DELETE FROM live", []).map_err(err)?;
                need_prune = true;
            }
            "save" => {
                let sid = now();
                let mut stmt = tx
                    .prepare("SELECT id, summary, body FROM live ORDER BY id ASC")
                    .map_err(err)?;
                let rows: Vec<(i64, String, String)> = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .map_err(err)?
                    .collect::<Result<_, _>>()
                    .map_err(err)?;
                drop(stmt);
                if rows.is_empty() {
                    return Err("没有记录可保存".into());
                }
                let mut ev_stmt = tx
                    .prepare("SELECT data FROM stream_events WHERE rid=?1 ORDER BY seq ASC LIMIT 5000")
                    .map_err(err)?;
                let mut ins = tx
                    .prepare("INSERT INTO saved(sid, name, summary, body) VALUES(?1,?2,?3,?4)")
                    .map_err(err)?;
                for (rid, sum, body_str) in rows {
                    let mut evs = Vec::new();
                    let mut it = ev_stmt.query([rid]).map_err(err)?;
                    while let Some(er) = it.next().map_err(err)? {
                        if let Ok(ev) = serde_json::from_str::<StreamEvent>(&er.get::<_, String>(0).map_err(err)?) {
                            evs.push(ev);
                        }
                    }
                    let final_body = if evs.is_empty() {
                        body_str
                    } else if let Ok(mut rec) = serde_json::from_str::<Record>(&body_str) {
                        rec.events = evs;
                        serde_json::to_string(&rec).unwrap_or(body_str)
                    } else {
                        body_str
                    };
                    ins.execute(params![sid, name, sum, final_body]).map_err(err)?;
                }
            }
            "load" => {
                tx.execute("DELETE FROM stream_events", []).map_err(err)?;
                tx.execute("DELETE FROM live", []).map_err(err)?;
                let mut stmt = tx
                    .prepare("SELECT summary, body FROM saved WHERE sid=? ORDER BY rowid")
                    .map_err(err)?;
                let items: Vec<(String, String)> = stmt
                    .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(err)?
                    .collect::<Result<_, _>>()
                    .map_err(err)?;
                drop(stmt);
                if items.is_empty() {
                    return Err("找不到会话".into());
                }
                for (sum, body_str) in items {
                    tx.execute("INSERT INTO live(summary,body) VALUES(?1,?2)", params![sum, body_str])
                        .map_err(err)?;
                    let rid = tx.last_insert_rowid();
                    if let Ok(rec) = serde_json::from_str::<Record>(&body_str) {
                        if !rec.events.is_empty() {
                            let mut ev_ins = tx
                                .prepare("INSERT INTO stream_events(rid,seq,data) VALUES(?1,?2,?3)")
                                .map_err(err)?;
                            for ev in &rec.events {
                                ev_ins
                                    .execute(params![rid, ev.seq as i64, serde_json::to_string(ev).map_err(err)?])
                                    .map_err(err)?;
                            }
                        }
                    }
                }
            }
            "remove" => {
                tx.execute("DELETE FROM saved WHERE sid=?", [id])
                    .map_err(err)?;
                need_prune = true;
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
        drop(stmt);
        drop(db);
        if need_prune {
            self.prune_orphan_blobs();
        }
        Ok(v)
    }
    pub fn prune_orphan_blobs(&self) {
        let Some(ref sd) = self.spill_dir else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(sd) else {
            return;
        };
        let referenced: std::collections::HashSet<String> = {
            let db = self.db.lock().unwrap();
            let mut set = std::collections::HashSet::new();
            for sql in [
                "SELECT json_extract(body,'$.response.blob_path') FROM live WHERE json_extract(body,'$.response.blob_path') IS NOT NULL",
                "SELECT json_extract(body,'$.response.blob_path') FROM saved WHERE json_extract(body,'$.response.blob_path') IS NOT NULL",
            ] {
                if let Ok(mut stmt) = db.prepare(sql) {
                    if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                        for p in rows.flatten() {
                            if !p.is_empty() {
                                set.insert(p);
                            }
                        }
                    }
                }
            }
            set
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let path_str = path.to_string_lossy().to_string();
            if !referenced.contains(&path_str) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    pub fn trim_live_to_capacity(&self) -> Res<usize> {
        let max_records = self.capacity.read().unwrap().max_records as i64;
        let removed = {
            let db = self.db.lock().unwrap();
            let max_id: Option<i64> = db
                .query_row("SELECT max(id) FROM live", [], |r| r.get(0))
                .ok()
                .flatten();
            if let Some(mid) = max_id {
                if mid > max_records {
                    let cutoff = mid - max_records;
                    db.execute("DELETE FROM stream_events WHERE rid<=?1", [cutoff])
                        .map_err(err)?;
                    db.execute("DELETE FROM live WHERE id<=?1", [cutoff])
                        .map_err(err)?
                } else {
                    0
                }
            } else {
                0
            }
        };
        if removed > 0 {
            self.prune_orphan_blobs();
        }
        Ok(removed)
    }
    pub fn storage_stats(&self) -> StorageStats {
        let cap = self.capacity.read().unwrap().clone();
        let db_bytes = self
            .db_path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut blobs_bytes = 0u64;
        let mut blobs_count = 0usize;
        if let Some(ref sd) = self.spill_dir {
            if let Ok(rd) = std::fs::read_dir(sd) {
                for e in rd.flatten() {
                    if let Ok(m) = e.metadata() {
                        if m.is_file() {
                            blobs_bytes += m.len();
                            blobs_count += 1;
                        }
                    }
                }
            }
        }
        let db = self.db.lock().unwrap();
        let live_count: usize = db
            .query_row("SELECT count(*) FROM live", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as usize;
        let saved_rows: usize = db
            .query_row("SELECT count(*) FROM saved", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as usize;
        let cutoff_ts = now().saturating_sub(cap.retention_days * 86_400_000);
        let mut saved_sessions = 0usize;
        let mut expired_sessions = 0usize;
        if let Ok(mut stmt) = db.prepare("SELECT DISTINCT sid FROM saved") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0)) {
                for sid in rows.flatten() {
                    saved_sessions += 1;
                    if (sid as u64) < cutoff_ts {
                        expired_sessions += 1;
                    }
                }
            }
        }
        drop(db);
        let total_bytes = db_bytes + blobs_bytes;
        let max_disk_bytes = cap.max_disk_mb * 1024 * 1024;
        let over_capacity = total_bytes > max_disk_bytes || live_count >= cap.max_records;
        let mut parts = Vec::new();
        if total_bytes > max_disk_bytes {
            parts.push(format!(
                "已用存储 {:.1} MB 超过上限 {} MB（已保留手动快照，不会静默删除）",
                total_bytes as f64 / (1024.0 * 1024.0),
                cap.max_disk_mb
            ));
        }
        if expired_sessions > 0 {
            parts.push(format!(
                "有 {expired_sessions} 个手动快照已超过 {} 天保留期限（需手动确认清理）",
                cap.retention_days
            ));
        }
        StorageStats {
            live_count,
            saved_sessions,
            saved_rows,
            db_bytes,
            blobs_bytes,
            blobs_count,
            total_bytes,
            max_disk_bytes,
            over_capacity,
            expired_sessions,
            warning: parts.join("；"),
        }
    }
    pub fn traffic_stats(&self) -> TrafficStats {
        let db = self.db.lock().unwrap();
        let mut out = TrafficStats::default();
        let mut sources: std::collections::HashMap<String, (usize, usize, u64, u64)> =
            std::collections::HashMap::new();
        let mut domains: std::collections::HashMap<String, (usize, usize, u64, u64)> =
            std::collections::HashMap::new();
        let mut ms_sum = 0u64;
        if let Ok(mut stmt) = db.prepare("SELECT summary, json_extract(body,'$.response.blob_path') FROM live") {
            if let Ok(mut it) = stmt.query([]) {
                while let Ok(Some(row)) = it.next() {
                    let Ok(s) = row.get::<_, String>(0) else {
                        continue;
                    };
                    let Ok(r) = serde_json::from_str::<Row>(&s) else {
                        continue;
                    };
                    let blob: String = row.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default();
                    out.total += 1;
                    out.total_bytes += r.size;
                    ms_sum += r.ms;
                    let is_err = r.status == 0 || r.status >= 400;
                    if is_err {
                        out.errors += 1;
                    }
                    if !r.business.is_empty() {
                        out.business_errors += 1;
                    }
                    if r.protocol == "SSE" {
                        out.sse_total += 1;
                    } else if r.protocol == "WebSocket" {
                        out.ws_total += 1;
                    }
                    if r.stream_state == "open" {
                        out.active_streams += 1;
                    }
                    if !blob.is_empty() {
                        out.large_spilled += 1;
                    }
                    let err_flag = usize::from(is_err || !r.business.is_empty());
                    let se = sources.entry(r.source.clone()).or_default();
                    se.0 += 1;
                    se.1 += err_flag;
                    se.2 += r.size;
                    se.3 += r.ms;

                    let host = reqwest::Url::parse(&r.url)
                        .ok()
                        .and_then(|u| u.host_str().map(String::from))
                        .unwrap_or_else(|| "未知域名".into());
                    let de = domains.entry(host).or_default();
                    de.0 += 1;
                    de.1 += err_flag;
                    de.2 += r.size;
                    de.3 += r.ms;
                }
            }
        }
        out.avg_ms = if out.total > 0 { ms_sum / out.total as u64 } else { 0 };
        let to_vec = |m: std::collections::HashMap<String, (usize, usize, u64, u64)>| {
            let mut v: Vec<BucketStat> = m
                .into_iter()
                .map(|(name, (count, errors, bytes, ms))| BucketStat {
                    name,
                    count,
                    errors,
                    bytes,
                    avg_ms: if count > 0 { ms / count as u64 } else { 0 },
                })
                .collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then(b.bytes.cmp(&a.bytes)));
            v
        };
        out.by_source = to_vec(sources);
        out.top_domains = to_vec(domains).into_iter().take(25).collect();
        out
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

