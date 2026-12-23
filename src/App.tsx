import { confirm as askNative } from "@tauri-apps/plugin-dialog";
const confirmAction = (text: string) =>
  askNative(text, {
    title: "流镜 · 请确认",
    kind: "warning",
    okLabel: "继续",
    cancelLabel: "取消",
  });
import React, {
  useEffect as effect,
  useMemo as memo,
  useState as state,
  useRef as ref,
  lazy,
  Suspense,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  Activity,
  Send,
  Workflow,
  History,
  Rows2,
  Columns2,
  Sun,
  Moon,
  Settings,
  Layers,
  Monitor,
  Smartphone,
  Globe,
  Plus,
  Pause,
  Play,
  Trash2,
  Download,
  Search,
  SlidersHorizontal,
  Braces,
  CircleAlert,
  Clock3,
  Star,
  ArrowUpDown,
  ArrowDown,
  ArrowUpRight,
  ArrowDownLeft,
  Copy,
  Maximize2,
  X,
  Wifi,
  ShieldCheck,
  ChevronRight,
  Radio,
  HardDriveDownload,
  PanelBottomClose,
  FileJson,
  Save,
  FolderOpen,
  Square,
  Network,
  Eye,
  EyeOff,
  GitCompareArrows,
  Pencil,
  Bookmark,
  ArrowLeftRight,
  BarChart3,
  FolderSearch,
} from "lucide-react";
import {
  type Entry,
  type Pair,
  type View,
  type Row,
  type StreamEvent,
  view,
  blank,
  masked,
  curl,
  pretty,
  matches,
  failed,
  modes,
  fromHar,
  harEntry,
} from "./traffic";
import { diffHeaders, diffJsonText, formatDiffValue } from "./diff";
import {
  BreakpointPanel,
  RulesEditor,
  emptyRuleset,
  type PendingBreak,
  type Ruleset,
} from "./RulesModal";
import skin from "./App.module.css";
import logo from "../logo.svg";

const Editor = lazy(() => import("./Editor"));
type TlsMode = "off" | "list" | "all";
type TlsConfig = {
  mode: TlsMode;
  include: string[];
  bypass: string[];
};
type CertState = {
  ready: boolean;
  installed: boolean;
  fingerprint: string;
};
type UpdateInfo = {
  current_version: string;
  current_commit: string;
  has_update: boolean;
  latest_version: string;
  release_name: string;
  notes: string;
  published_at: string;
  release_url: string;
  download_url: string;
};
type CliInfo = {
  available: boolean;
  exe_path: string;
  dir: string;
  in_path: boolean;
  mcp_config: string;
};
type CapacityConfig = {
  max_records: number;
  max_disk_mb: number;
  retention_days: number;
  spill_large: boolean;
};
type StorageStats = {
  live_count: number;
  saved_sessions: number;
  saved_rows: number;
  db_bytes: number;
  blobs_bytes: number;
  blobs_count: number;
  total_bytes: number;
  max_disk_bytes: number;
  over_capacity: boolean;
  expired_sessions: number;
  warning: string;
};
type BucketStat = {
  name: string;
  count: number;
  errors: number;
  bytes: number;
  avg_ms: number;
};
type TrafficStats = {
  total: number;
  errors: number;
  business_errors: number;
  total_bytes: number;
  avg_ms: number;
  sse_total: number;
  ws_total: number;
  active_streams: number;
  large_spilled: number;
  by_source: BucketStat[];
  top_domains: BucketStat[];
};
type PendingItem = { key: string; label: string; reason: string };
type ActiveDevice = {
  name: string;
  addr: string;
  system: boolean;
  status?: string;
  reason?: string;
  checked_at?: number;
};
type SavedFilter = {
  id: number;
  name: string;
  source: string;
  host: string;
  mode: string;
  method: string;
  q: string;
  sort: boolean;
};
type Runtime = {
  active: Record<string, ActiveDevice>;
  pending: string[];
  pending_items?: PendingItem[];
  paused: boolean;
  paused_sources?: string[];
  ip: string;
  warning: string;
  tls: TlsConfig;
  cert: CertState;
  pending_breaks?: PendingBreak[];
  rules_active?: number;
  storage?: StorageStats;
};
type Instance = { index: number; name: string; port: number; android: string };
type Rule = {
  domain: string;
  path: string;
  field: string;
  equals: string;
  message: string;
};
type Saved = [number, string, number];
const fallbackRule: Rule = {
  domain: "",
  path: "/",
  field: "success",
  equals: "false",
  message: "message",
};
const session = (op = "list", id = 0, name = "") =>
  invoke<Saved[]>("sessions", { op, id, name });
const getDetail = (id: number) => invoke<Entry>("detail", { id });
const icon = (name: string) =>
  name === "本机" ? (
    <Monitor />
  ) : name.startsWith("MuMu") ? (
    <Layers />
  ) : name === "重放" ? (
    <Send />
  ) : name === "HAR" ? (
    <FileJson />
  ) : (
    <Smartphone />
  );
const ms = (n: number) =>
  n >= 1000 ? (n / 1000).toFixed(2) + " s" : n + " ms";
const bytes = (n: number) =>
  n >= 1048576
    ? (n / 1048576).toFixed(1) + " MB"
    : n >= 1024
      ? (n / 1024).toFixed(1) + " KB"
      : n + " B";
function Btn({
  label,
  act,
  children,
  cls = "icon",
  disabled = false,
}: {
  label: string;
  act: () => void;
  children: React.ReactNode;
  cls?: string;
  disabled?: boolean;
}) {
  return (
    <button
      title={label}
      aria-label={label}
      className={cls}
      disabled={disabled}
      onClick={act}
    >
      {children}
    </button>
  );
}
function Code({ s }: { s: string }) {
  if (!s) return <div className="empty">无正文</div>;
  if (s.length > 25000)
    return (
      <div className="code">
        <pre className={skin.pre}>{s}</pre>
      </div>
    );
  return (
    <div className="code">
      {s.split("\n").map((line, i) => (
        <div className="line" key={i}>
          <span className="ln">{i + 1}</span>
          <span>
            {line
              .split(
                /("(?:[^"\\]|\\.)*"\s*:?|\b(?:true|false|null|-?\d+(?:\.\d+)?)\b)/g,
              )
              .map((k, j) => (
                <span
                  key={j}
                  className={
                    j % 2
                      ? k.endsWith(":")
                        ? "key"
                        : k.startsWith('"')
                          ? "str"
                          : isNaN(+k)
                            ? "bool"
                            : "val"
                      : ""
                  }
                >
                  {k}
                </span>
              ))}
          </span>
        </div>
      ))}
    </div>
  );
}
function Block({
  r,
  res = false,
  copy,
  expand,
  revealBlob,
}: {
  r: Entry;
  res?: boolean;
  copy: (s: string) => void;
  expand: (s: string) => void;
  revealBlob?: (path: string) => void;
}) {
  const [idx, tab] = state(0),
    p = res ? r.response : r.request,
    title = res ? "响应" : "请求",
    row = r.row;
  const fields =
    idx === 1
      ? p.headers
      : idx === 2
        ? res
          ? [
              ["总耗时", ms(row.ms)],
              ["正文大小", bytes(p.bytes)],
              ["协议", row.protocol],
            ]
          : [...new URL(row.url).searchParams]
        : null;
  const text = fields
    ? fields.map(([k, v]) => k + ": " + v).join("\n")
    : idx === 0
      ? pretty(p.text)
      : [
          res ? row.protocol + " " + row.status : row.method + " " + row.url,
          ...p.headers.map(([k, v]) => k + ": " + v),
          "",
          p.text,
        ].join("\n");
  return (
    <div className="block">
      <div className={"title " + (res ? "" : "req")}>
        {res ? <ArrowDownLeft /> : <ArrowUpRight />}
        <h3>{title}</h3>
        {res && (
          <span
            className={
              "http " + (row.status >= 400 || !row.status ? "DELETE" : "GET")
            }
          >
            {row.status || "错误"}
          </span>
        )}
        <span className="grow" />
        <small>{bytes(p.bytes)}</small>
        <Btn label={"复制" + title} act={() => copy(text)}>
          <Copy />
        </Btn>
        <Btn label={"放大" + title} act={() => expand(text)}>
          <Maximize2 />
        </Btn>
      </div>
      {res && row.business && (
        <div className="alert warning">
          <CircleAlert />
          业务失败 · {row.business}
        </div>
      )}
      {p.blob_path ? (
        <div className="alert">
          <span className="grow ellipsis" title={p.blob_path}>
            大响应已落盘（{bytes(p.bytes)}）· {p.blob_path}
          </span>
          <div className="flex">
            {revealBlob && (
              <button
                className="border"
                onClick={() => revealBlob(p.blob_path!)}
              >
                <FolderSearch />
                定位文件
              </button>
            )}
            <button className="border" onClick={() => copy(p.blob_path!)}>
              复制路径
            </button>
          </div>
        </div>
      ) : (
        p.truncated && <div className="alert">正文已截断或非文本，仅供预览</div>
      )}
      <div className="tabs">
        {[title + "体", title + "头", res ? "耗时" : "查询参数", "文本"].map(
          (label, i) => (
            <button
              key={i}
              className={idx === i ? "active" : ""}
              onClick={() => tab(i)}
            >
              {label}
            </button>
          ),
        )}
      </div>
      {fields ? (
        fields.length ? (
          fields.map(([k, v], i) => (
            <div key={i} className="kv">
              <small>{k}</small>
              <code>{v}</code>
            </div>
          ))
        ) : (
          <div className="empty">暂无数据</div>
        )
      ) : (
        <Code s={text} />
      )}
    </div>
  );
}
function Modal({
  title,
  close,
  children,
  wide,
  error,
}: {
  title: string;
  close: () => void;
  children: React.ReactNode;
  wide?: boolean;
  error: string;
}) {
  const el = ref<HTMLDialogElement>(null);
  effect(() => {
    const d = el.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={el}
      className={"dialog " + (wide ? "wide" : "")}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <div className="between">
        <h1>{title}</h1>
        <Btn label="关闭" act={close}>
          <X />
        </Btn>
      </div>
      {children}
      {error && <div className="modalError">{error}</div>}
    </dialog>
  );
}
export default function App() {
  const [dark, setDark] = state(localStorage.theme === "dark"),
    [bottom, setBottom] = state(localStorage.layout === "bottom");
  const [rt, setRt] = state<Runtime>({
    active: {},
    pending: [],
    paused: false,
    ip: "",
    warning: "",
    tls: { mode: "off", include: [], bypass: [] },
    cert: { ready: false, installed: false, fingerprint: "" },
  });
  const [list, setList] = state<View[]>([]),
    [chosen, select] = state(0),
    [detail, setDetail] = state<Entry>(),
    [reveal, showAll] = state(false);
  const [source, deviceFilter] = state(""),
    [host, domain] = state(""),
    [mode, filter] = state("全部"),
    [method, setMethod] = state(""),
    [q, query] = state(""),
    [hit, setHit] = state(new Set<number>()),
    [sort, sortBy] = state(false);
  const [dialog, modal] = state(""),
    [note, notify] = state(""),
    [error, setError] = state(""),
    [busy, wait] = state(false),
    [big, expand] = state("");
  const [tab, deviceTab] = state(0),
    [mus, setMu] = state<Instance[]>([]),
    [muError, muErr] = state(""),
    [port, setPort] = state("8866"),
    [lan, lanIp] = state("");
  const [draft, draftSet] = state<Entry>(blank),
    [rawHeaders, headerEdit] = state(""),
    [saved, setSaved] = state<Saved[]>([]),
    [name, setName] = state(""),
    [rule, editRule] = state<Rule>(
      () => JSON.parse(localStorage.rule || "null") || fallbackRule,
    ),
    [tlsMode, setTlsMode] = state<TlsMode>("off"),
    [includeText, setIncludeText] = state(""),
    [bypassText, setBypassText] = state(""),
    [limit, setLimit] = state(Number(localStorage.limit) || 1000),
    [update, setUpdate] = state<UpdateInfo | null>(null),
    [cli, setCli] = state<CliInfo | null>(null),
    [checkingUpdate, setCheckingUpdate] = state(false),
    [updateProgress, setUpdateProgress] = state<{
      stage: string;
      downloaded: number;
      total: number;
      percent: number;
    } | null>(null),
    [closeToTray, setCloseToTray] = state(localStorage.closeToTray === "true"),
    [aliases, setAliases] = state<Record<string, string>>(() => {
      try {
        return JSON.parse(localStorage.aliases || "{}");
      } catch {
        return {};
      }
    }),
    [renaming, setRenaming] = state(""),
    [renameVal, setRenameVal] = state(""),
    [lanAlias, setLanAlias] = state(""),
    [savedFilters, setSavedFilters] = state<SavedFilter[]>(() => {
      try {
        return JSON.parse(localStorage.savedFilters || "[]");
      } catch {
        return [];
      }
    }),
    [filterName, setFilterName] = state(""),
    [compareBase, setCompareBase] = state<Entry | null>(null),
    [comparePair, setComparePair] = state<[Entry, Entry] | null>(null),
    [diffTab, setDiffTab] = state(0),
    [ruleset, setRuleset] = state<Ruleset>(emptyRuleset),
    [canRollback, setCanRollback] = state(false),
    [capConfig, setCapConfig] = state<CapacityConfig>({
      max_records: 100000,
      max_disk_mb: 512,
      retention_days: 7,
      spill_large: true,
    }),
    [tStats, setTStats] = state<TrafficStats | null>(null),
    [streamTab, setStreamTab] = state(0),
    [streamDir, setStreamDir] = state<"all" | "in" | "out">("all");
  const [rate, setRate] = state<number[]>([]),
    box = ref<HTMLDivElement>(null),
    input = ref<HTMLInputElement>(null),
    cursor = ref(0),
    epoch = ref(0),
    tm = ref(0),
    live = ref(true);
  const [height, setHeight] = state(innerHeight);
  const count = Object.keys(rt.active).length;
  const alertUser = (msg: string) => {
    notify(msg);
    clearTimeout(tm.current);
    tm.current = window.setTimeout(() => notify(""), 3600);
  };
  const open = (s: string) => {
    setError("");
    modal(s);
  };
  const close = () => {
    if (!busy) open("");
  };
  async function task(f: () => Promise<unknown>) {
    if (busy) return;
    wait(true);
    setError("");
    try {
      await f();
    } catch (e) {
      if (dialog) setError(String(e));
      else alertUser(String(e));
    } finally {
      wait(false);
    }
  }
  function copy(s: string) {
    navigator.clipboard
      .writeText(s)
      .then(() => alertUser("已复制"))
      .catch(() => alertUser("未能访问剪贴板"));
  }
  function reset() {
    deviceFilter("");
    domain("");
    filter("全部");
    setMethod("");
    query("");
    sortBy(false);
  }
  function reload() {
    epoch.current++;
    cursor.current = 0;
    setList([]);
    select(0);
    reset();
  }
  async function status() {
    const s = await invoke<Runtime>("state");
    setRt(s);
    return s;
  }
  effect(() => {
    const onSize = () => setHeight(innerHeight);
    window.addEventListener("resize", onSize);
    const visibility = () => {
      live.current = !document.hidden;
    };
    document.addEventListener("visibilitychange", visibility);
    let quit = false,
      timer = 0,
      last = Date.now(),
      volume = 0,
      had = false;
    async function sync() {
      let delay = live.current ? 500 : 2500;
      try {
        const stamp = epoch.current;
        const [data, openStreams] = await Promise.all([
          invoke<Row[]>("rows", { after: cursor.current }),
          invoke<Row[]>("active_streams").catch(() => [] as Row[]),
        ]);
        if (quit) return;
        if (
          stamp === epoch.current &&
          (data.length ||
            openStreams.length ||
            latest.current.some((r) => r.stream_state === "open"))
        ) {
          if (data.length) {
            cursor.current = data.at(-1)!.id;
            volume += data.reduce((s, r) => s + r.size, 0);
            if (data.length === 1000) delay = 20;
          }
          const incoming = data.map(view).reverse();
          const openMap = new Map(openStreams.map((r) => [r.id, view(r)]));
          const closedIds = latest.current
            .filter((r) => r.stream_state === "open" && !openMap.has(r.id))
            .map((r) => r.id);
          const closedUpdates = new Map<number, View>();
          for (const cid of closedIds.slice(0, 10)) {
            const d = await getDetail(cid).catch(() => null);
            if (d) closedUpdates.set(cid, view(d.row));
          }
          setList((old) => {
            const merged = incoming.concat(old).slice(0, 100000);
            if (!openMap.size && !closedUpdates.size) return merged;
            return merged.map(
              (item) =>
                openMap.get(item.id) || closedUpdates.get(item.id) || item,
            );
          });
        }
        if (Date.now() - last >= 1000 && (volume || had)) {
          const val = (volume * 1000) / (Date.now() - last);
          setRate((old) => [...old.slice(-39), val]);
          had = !!volume;
          last = Date.now();
          volume = 0;
        } else if (!volume && Date.now() - last > 1000) last = Date.now();
      } catch (e) {
        alertUser(String(e));
        delay = 3000;
      }
      if (!quit) timer = window.setTimeout(sync, delay);
    }
    invoke("set_close_behavior", { closeToTray }).catch(() => {});
    const updateTimer = window.setTimeout(() => {
      invoke<UpdateInfo>("check_update")
        .then((u) => {
          if (!quit) setUpdate(u);
        })
        .catch(() => {});
    }, 2500);
    status()
      .then((s) => {
        setTlsMode(s.tls.mode);
        setIncludeText(s.tls.include.join("\n"));
        setBypassText(s.tls.bypass.join("\n"));
        return invoke("configure", { rule, tls: s.tls });
      })
      .catch((e) => alertUser(String(e)));
    const healthTimer = window.setInterval(() => {
      if (live.current) {
        status().catch(() => {});
      }
    }, 2000);
    sync();
    return () => {
      quit = true;
      clearTimeout(timer);
      clearTimeout(updateTimer);
      clearInterval(healthTimer);
      window.removeEventListener("resize", onSize);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, []);
  effect(() => {
    document.body.classList.toggle("dark", dark);
    localStorage.theme = dark ? "dark" : "light";
  }, [dark]);
  effect(() => {
    document.body.classList.toggle("bottom", bottom);
    localStorage.layout = bottom ? "bottom" : "side";
  }, [bottom]);
  const text = q.trim().toLowerCase();
  const latest = ref(list);
  latest.current = list;
  effect(() => {
    let cancelled = false,
      timer = 0,
      after = 0;
    setHit(new Set());
    if (!text) return;
    async function scanBody() {
      try {
        const data = latest.current;
        const first = data.at(-1)?.id || 1;
        after = Math.max(after, first - 1);
        const end = data[0]?.id || 0;
        const found: number[] = [];
        while (!cancelled && after < end) {
          const through = Math.min(end, after + 400);
          const ids = await invoke<number[]>("search", {
            q: text,
            after,
            through,
          });
          found.push(...ids);
          after = through;
        }
        if (!cancelled && found.length)
          setHit(
            (old) => new Set([...old, ...found].filter((n) => n >= first)),
          );
      } catch (e) {
        alertUser(String(e));
      }
      if (!cancelled) timer = window.setTimeout(scanBody, 650);
    }
    timer = window.setTimeout(scanBody, 240);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [text]);
  const { sources, hosts } = memo(() => {
    const sources = new Map<string, number>(),
      hosts = new Map<string, number>();
    Object.values(rt.active).forEach((a) => sources.set(a.name, 0));
    for (const r of list) {
      sources.set(r.source, (sources.get(r.source) || 0) + 1);
      if (!source || r.source === source)
        hosts.set(r.host, (hosts.get(r.host) || 0) + 1);
    }
    return { sources, hosts };
  }, [list, source, rt.active]);
  const visible = memo(() => {
    const result = list.filter((r) =>
      matches(r, source, host, mode, limit, method, text, hit),
    );
    return sort ? result.sort((a, b) => b.ms - a.ms) : result;
  }, [list, source, host, mode, limit, method, text, sort, hit]);
  const current = memo(
    () => visible.find((r) => r.id === chosen) || visible[0],
    [visible, chosen],
  );
  const rowH = bottom ? 40 : height <= 820 ? 49 : 54;
  const virtual = useVirtualizer({
    count: visible.length,
    getScrollElement: () => box.current,
    estimateSize: () => rowH,
    overscan: 8,
  });
  effect(() => {
    virtual.measure();
  }, [rowH]);
  effect(() => {
    if (box.current) box.current.scrollTop = 0;
  }, [host, source, q, mode, method, sort]);
  effect(() => {
    let done = false;
    showAll(false);
    setDetail(undefined);
    setStreamTab(0);
    setStreamDir("all");
    let seq = 0;
    let pollTimer = 0;
    const id = current?.id;
    const isStream =
      current?.protocol === "SSE" || current?.protocol === "WebSocket";
    if (id) {
      getDetail(id)
        .then((d) => {
          if (done) return;
          setDetail(d);
          seq = d.events?.at(-1)?.seq || 0;
          if (isStream && d.row.stream_state === "open") {
            const pollEvents = async () => {
              if (done) return;
              try {
                const more = await invoke<StreamEvent[]>("stream_events", {
                  id,
                  afterSeq: seq,
                });
                if (!done && more.length) {
                  seq = more.at(-1)!.seq;
                  setDetail((old) =>
                    old && old.row.id === id
                      ? { ...old, events: [...(old.events || []), ...more] }
                      : old,
                  );
                }
              } catch {}
              if (!done) pollTimer = window.setTimeout(pollEvents, 900);
            };
            pollTimer = window.setTimeout(pollEvents, 900);
          }
        })
        .catch((e) => {
          if (!done) alertUser(String(e));
        });
    }
    return () => {
      done = true;
      clearTimeout(pollTimer);
    };
  }, [current?.id]);
  effect(() => {
    function keys(e: KeyboardEvent) {
      if (dialog) return;
      if (e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        input.current?.focus();
      }
      if (
        !["ArrowDown", "ArrowUp"].includes(e.key) ||
        e.target instanceof HTMLInputElement ||
        e.target instanceof HTMLSelectElement
      )
        return;
      const i =
        visible.findIndex((r) => r.id === current?.id) +
        (e.key === "ArrowUp" ? -1 : 1);
      if (visible[i]) {
        e.preventDefault();
        select(visible[i].id);
        virtual.scrollToIndex(i);
      }
    }
    window.addEventListener("keydown", keys);
    return () => window.removeEventListener("keydown", keys);
  }, [visible, current, dialog]);
  const show = memo(() => {
    if (!detail || detail.row.id !== current?.id) return;
    return reveal ? detail : masked(detail);
  }, [detail, reveal, current?.id]);
  function star(r: Row) {
    task(async () => {
      await session("star", r.id, String(!r.star));
      setList((a) =>
        a.map((v) => (v.id === r.id ? { ...v, star: !r.star } : v)),
      );
    });
  }
  function scan() {
    muErr("正在读取 MuMu 实例…");
    invoke<Instance[]>("mumu")
      .then((v) => {
        setMu(v);
        muErr(v.length ? "" : "未找到模拟器实例");
      })
      .catch((e) => muErr(String(e)));
  }
  function connect(i = 0) {
    deviceTab(i);
    open("接入设备");
    if (i === 1) scan();
  }
  function manage(
    key: string,
    system = false,
    op = "start",
    customPort?: number,
  ) {
    task(async () => {
      const targetPort = customPort ?? +port;
      if (
        (op === "start" || op === "reattach") &&
        !key.startsWith("mu") &&
        (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535)
      )
        throw Error("端口应为 1 至 65535");
      if (
        op === "reattach" &&
        !(await confirmAction(
          "将重新接入该来源并应用 FlowLens 代理设置。如果你之前手动更改过代理，请确认后继续。",
        ))
      )
        return;
      if (
        op === "start" &&
        system &&
        !(await confirmAction(
          "将暂时替换 Windows 当前用户的系统代理。已有网络代理可能中断，请确认后继续。停止或退出时将尝试恢复。",
        ))
      )
        return;
      if (
        op === "start" &&
        key.startsWith("mu") &&
        !(await confirmAction(
          "将为选中的测试模拟器配置代理。停止后将尝试恢复原设置，是否继续？",
        ))
      )
        return;
      await invoke("device", {
        key,
        system,
        op,
        port:
          (op === "start" || op === "reattach") && !key.startsWith("mu")
            ? targetPort
            : 0,
        ip: lan,
      });
      const s = await status();
      if (op === "start" || op === "reattach") {
        reset();
        deviceFilter(s.active[key].name);
        open("");
        alertUser(
          s.active[key].name +
            (op === "reattach" ? " 已重新接入 · " : " 已启动 · ") +
            s.active[key].addr,
        );
      } else {
        deviceFilter("");
        domain("");
        if (op === "restore") open("");
      }
    });
  }
  function replay(r?: Entry) {
    const next = r ? structuredClone(r) : blank();
    next.response = blank().response;
    draftSet(next);
    headerEdit(next.request.headers.map(([k, v]) => k + ": " + v).join("\n"));
    open("请求重放");
  }
  function send() {
    task(async () => {
      let u = new URL(draft.row.url);
      if (!["http:", "https:"].includes(u.protocol))
        throw Error("请输入有效的 HTTP 地址");
      const headers: Pair[] = rawHeaders
        .split("\n")
        .filter((s) => s.trim())
        .map((s) => {
          const n = s.indexOf(":");
          if (n < 1) throw Error("每行填写一个请求头，用冒号分隔");
          return [s.slice(0, n).trim(), s.slice(n + 1).trim()];
        });
      if (
        !(await confirmAction(
          "即将发送真实的 " +
            draft.row.method +
            " 请求到 " +
            u.host +
            "。请确认目标、请求头和正文，避免重复下单或扣款。",
        ))
      )
        return;
      const id = await invoke<number>("replay", {
        record: { ...draft, request: { ...draft.request, headers } },
      });
      reset();
      select(id);
      open("");
      alertUser("已发送，结果见重放记录");
    });
  }
  function history() {
    task(async () => {
      setSaved(await session());
      setName("调试记录 " + new Date().toLocaleString());
      open("历史记录");
    });
  }
  function edit(k: string, v: string) {
    editRule({ ...rule, [k]: v });
  }
  function syncTlsDraft(tls: TlsConfig) {
    setTlsMode(tls.mode);
    setIncludeText(tls.include.join("\n"));
    setBypassText(tls.bypass.join("\n"));
  }
  function openSettings() {
    syncTlsDraft(rt.tls);
    open("设置");
    status()
      .then((s) => syncTlsDraft(s.tls))
      .catch(() => {});
    invoke<CliInfo>("cli_info")
      .then(setCli)
      .catch(() => {});
    invoke<CapacityConfig>("get_capacity")
      .then(setCapConfig)
      .catch(() => {});
  }
  const parsePatterns = (s: string) =>
    s
      .trim()
      .toLowerCase()
      .split(/[\s,，]+/)
      .filter(Boolean);
  function hostnameOf(url: string) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return "";
    }
  }
  function wildcardOf(h: string) {
    if (!h || /^\d+(\.\d+){3}$/.test(h) || h.includes(":")) return "";
    const parts = h.split(".");
    return parts.length >= 3 ? "*." + parts.slice(-2).join(".") : "";
  }
  function configure() {
    task(async () => {
      if (!Number.isInteger(limit) || limit < 1)
        throw Error("慢请求阈值需要为正整数");
      const picked =
        dialog === "规则"
          ? rule
          : JSON.parse(localStorage.rule || "null") || fallbackRule;
      const tls: TlsConfig =
        dialog === "设置"
          ? {
              mode: tlsMode,
              include: parsePatterns(includeText),
              bypass: parsePatterns(bypassText),
            }
          : rt.tls;
      await invoke("configure", { rule: picked, tls });
      if (dialog === "设置") {
        await invoke("save_capacity", { config: capConfig });
      }
      localStorage.rule = JSON.stringify(picked);
      localStorage.limit = String(limit);
      const s = await status();
      syncTlsDraft(s.tls);
      open("");
      alertUser("设置已应用并保存");
    });
  }
  function quickTls(action: "include" | "bypass", pattern: string) {
    if (!pattern) return;
    task(async () => {
      const picked = JSON.parse(localStorage.rule || "null") || fallbackRule;
      let next: TlsConfig;
      if (action === "include") {
        const mode: TlsMode = rt.tls.mode === "all" ? "all" : "list";
        const bypass = rt.tls.bypass.filter((x) => x !== pattern);
        const include =
          mode === "list" && !rt.tls.include.includes(pattern)
            ? [...rt.tls.include, pattern]
            : rt.tls.include;
        next = { mode, include, bypass };
      } else {
        const include = rt.tls.include.filter((x) => x !== pattern);
        const bypass = rt.tls.bypass.includes(pattern)
          ? rt.tls.bypass
          : [...rt.tls.bypass, pattern];
        next = { mode: rt.tls.mode, include, bypass };
      }
      await invoke("configure", { rule: picked, tls: next });
      const s = await status();
      syncTlsDraft(s.tls);
      alertUser(
        action === "include"
          ? `已开启 ${pattern} 的 HTTPS 解析（重新发起请求生效）`
          : `已将 ${pattern} 设为直通隧道（重新发起请求生效）`,
      );
    });
  }
  function certAction(op: "install" | "uninstall") {
    task(async () => {
      await invoke("cert_op", { op });
      const s = await status();
      setError("");
      alertUser(
        op === "install"
          ? s.cert.installed
            ? "已安装并信任 Windows 本机调试证书"
            : "证书尚未确认信任，请检查系统弹窗"
          : "已从 Windows 当前用户信任区移除证书",
      );
    });
  }
  async function checkUpdateNow() {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    setError("");
    try {
      const info = await invoke<UpdateInfo>("check_update");
      setUpdate(info);
      alertUser(
        info.has_update
          ? `发现新版本：${info.latest_version}`
          : "当前已是最新版本",
      );
    } catch (e) {
      if (dialog) setError(String(e));
      else alertUser(String(e));
    } finally {
      setCheckingUpdate(false);
    }
  }
  function installUpdateNow() {
    if (!update?.download_url) return;
    task(async () => {
      if (
        !(await confirmAction(
          "将下载新版安装包，自动恢复本机代理后直接原地覆盖更新并自动重启。原有的历史记录、调试证书与所有配置都会保留，无需卸载。是否继续？",
        ))
      )
        return;
      setUpdateProgress({
        stage: "connecting",
        downloaded: 0,
        total: 0,
        percent: 0,
      });
      const unlisten = await listen<{
        stage: string;
        downloaded: number;
        total: number;
        percent: number;
      }>("update-progress", (ev) => {
        setUpdateProgress(ev.payload);
      });
      try {
        await invoke("install_update", { url: update.download_url });
      } catch (e) {
        setUpdateProgress(null);
        throw e;
      } finally {
        unlisten();
      }
    });
  }
  function toggleCloseToTray(next: boolean) {
    setCloseToTray(next);
    localStorage.closeToTray = String(next);
    invoke("set_close_behavior", { closeToTray: next }).catch((e) =>
      alertUser(String(e)),
    );
  }
  const aliasOf = (name: string) => aliases[name] || name;
  function saveAlias(orig: string, nextVal: string) {
    const clean = nextVal.trim();
    const updated = { ...aliases };
    if (clean && clean !== orig) updated[orig] = clean;
    else delete updated[orig];
    setAliases(updated);
    localStorage.aliases = JSON.stringify(updated);
    setRenaming("");
  }
  function nextLanKey() {
    let i = 1;
    while (rt.active["lan" + i]) i++;
    return "lan" + i;
  }
  function toggleSourcePause(key: string) {
    const isPaused = (rt.paused_sources || []).includes(key);
    task(async () => {
      await invoke("pause_source", { key, value: !isPaused });
      await status();
      alertUser(
        isPaused ? "已恢复该来源记录" : "已暂停该来源记录（其他来源不受影响）",
      );
    });
  }
  function saveCurrentFilter() {
    const title = filterName.trim();
    if (!title) {
      setError("请填写筛选名称");
      return;
    }
    const item: SavedFilter = {
      id: Date.now(),
      name: title,
      source,
      host,
      mode,
      method,
      q,
      sort,
    };
    const next = [item, ...savedFilters.filter((f) => f.name !== title)].slice(
      0,
      20,
    );
    setSavedFilters(next);
    localStorage.savedFilters = JSON.stringify(next);
    setFilterName("");
    setError("");
    alertUser(`已保存筛选「${title}」`);
  }
  function applyFilter(f: SavedFilter) {
    deviceFilter(f.source);
    domain(f.host);
    filter(f.mode);
    setMethod(f.method);
    query(f.q);
    sortBy(f.sort);
    if (dialog === "筛选") open("");
    alertUser(`已应用筛选「${f.name}」`);
  }
  function removeFilter(id: number) {
    const next = savedFilters.filter((f) => f.id !== id);
    setSavedFilters(next);
    localStorage.savedFilters = JSON.stringify(next);
  }
  function openCompare(left: Entry, right: Entry) {
    setComparePair([left, right]);
    setDiffTab(0);
    open("请求对比");
  }
  function openRules() {
    task(async () => {
      const res = await invoke<{ ruleset: Ruleset; can_rollback: boolean }>(
        "get_rules",
      );
      setRuleset(res.ruleset);
      setCanRollback(res.can_rollback);
      open("规则");
    });
  }
  function saveRuleset() {
    task(async () => {
      const res = await invoke<{ ruleset: Ruleset; can_rollback: boolean }>(
        "save_rules",
        { ruleset },
      );
      setRuleset(res.ruleset);
      setCanRollback(res.can_rollback);
      await status();
      open("");
      alertUser("规则集已保存并应用到新请求");
    });
  }
  function rollbackRuleset() {
    task(async () => {
      const res = await invoke<{ ruleset: Ruleset; can_rollback: boolean }>(
        "rollback_rules",
      );
      setRuleset(res.ruleset);
      setCanRollback(res.can_rollback);
      await status();
      alertUser("已回滚到上一版规则集");
    });
  }
  function resolveBreak(
    id: string,
    decision: {
      action: "continue" | "modify" | "abort";
      status?: number;
      headers?: Pair[];
      body?: string;
    },
  ) {
    task(async () => {
      await invoke("resolve_break", { id, decision });
      const s = await status();
      if (!s.pending_breaks?.length) open("");
      alertUser(
        decision.action === "modify"
          ? "已应用修改并放行"
          : decision.action === "abort"
            ? "已中断请求"
            : "已原样放行",
      );
    });
  }
  function openTrafficStats() {
    task(async () => {
      const stats = await invoke<TrafficStats>("traffic_stats");
      setTStats(stats);
      await status();
      open("流量统计");
    });
  }
  function cleanupBlobsNow() {
    task(async () => {
      await invoke("cleanup_blobs");
      await status();
      alertUser("已清理不再被引用的临时大文件");
    });
  }
  function revealBlob(path: string) {
    task(async () => {
      await invoke("reveal_blob", { path });
    });
  }
  const fmtBytes = (n: number) =>
    n >= 1048576
      ? (n / 1048576).toFixed(2) + " MB"
      : n >= 1024
        ? (n / 1024).toFixed(1) + " KB"
        : n + " B";
  const [prepared, prepare] = state<ReturnType<typeof harEntry>[]>([]);
  const [preview, page] = state(0);
  effect(() => {
    if (dialog !== "预览脱敏 HAR") {
      prepare([]);
      page(0);
    }
  }, [dialog]);
  function exportHar() {
    task(async () => {
      if (!visible.length) throw Error("没有可导出的记录");
      const entries = [];
      let total = 0;
      for (let i = 0; i < visible.length; i += 12) {
        for (const r of await Promise.all(
          visible.slice(i, i + 12).map((v) => getDetail(v.id)),
        )) {
          const item = harEntry(r);
          total += new TextEncoder().encode(JSON.stringify(item)).length;
          if (total > 30 * 1024 * 1024) throw Error("数据超过 30 MB，请先筛选");
          entries.push(item);
        }
      }
      prepare(entries);
      open("预览脱敏 HAR");
    });
  }
  function saveHar() {
    task(async () => {
      if (
        await invoke("save_file", {
          cert: false,
          text: JSON.stringify({
            log: {
              version: "1.2",
              creator: { name: "FlowLens", version: "0.5.0" },
              entries: prepared,
            },
          }),
        })
      ) {
        open("");
        alertUser("HAR 已保存");
      }
    });
  }
  function importHar() {
    task(async () => {
      const entries = fromHar(JSON.parse(await invoke<string>("load_har")));
      for (let n = 0; n < entries.length; n += 30)
        await invoke("import_rows", { records: entries.slice(n, n + 30) });
      reset();
      if (
        entries.length &&
        entries.every((r) => r.row.source === entries[0].row.source)
      )
        deviceFilter(entries[0].row.source);
      open("");
      alertUser("已导入 " + entries.length + " 条");
    });
  }
  const sideButton = (key: string, num: number, isDomain = false) => {
    const activeEntry = !isDomain
      ? Object.entries(rt.active).find(([, a]) => a.name === key)
      : undefined;
    const isPausedSrc =
      activeEntry && (rt.paused_sources || []).includes(activeEntry[0]);
    const label = key
      ? isDomain
        ? key
        : aliasOf(key)
      : isDomain
        ? "全部域名"
        : "全部设备";
    return (
      <button
        key={key}
        className={
          "side " +
          (isDomain ? "host " : "") +
          ((isDomain ? host : source) === key ? "active" : "")
        }
        title={key ? (isDomain ? key : `${label} (${key})`) : label}
        onClick={() => {
          if (isDomain) domain(key);
          else {
            deviceFilter(key);
            domain("");
          }
        }}
      >
        {!key ? <Layers /> : isDomain ? <Globe /> : icon(key)}
        <span className="grow">{label}</span>
        {activeEntry && !isPausedSrc && <i className="online" />}
        {isPausedSrc && <small>暂停</small>}
        <small>{num}</small>
      </button>
    );
  };
  const link = (
    n: number,
    ico: React.ReactNode,
    title: string,
    hint: string,
  ) => (
    <button key={n} className={skin.sourceCard} onClick={() => connect(n)}>
      <span>{ico}</span>
      <span>
        <b>{title}</b>
        <small>{hint}</small>
      </span>
      <ChevronRight />
    </button>
  );
  const activeKey = tab === 0 ? "local" : tab === 2 ? nextLanKey() : "";
  const stop = (key: string) => (
    <button
      className="border bad"
      disabled={busy}
      onClick={() => manage(key, false, "stop")}
    >
      <Square />
      停止并恢复
    </button>
  );
  const statusLabel = count
    ? rt.paused
      ? "暂停记录"
      : "正在监听"
    : "尚未接入";
  const saveCert = () =>
    task(async () => {
      if (await invoke("save_file", { cert: true, text: "" }))
        setError("已导出公钥证书，请仅在授权的测试环境中信任。");
    });

  return (
    <>
      <header>
        <div className="brand">
          <img src={logo} alt="" />
          FlowLens <small>流镜</small>
        </div>
        <nav>
          <button className="active" onClick={reset}>
            <Activity />
            实时抓包
          </button>
          <button onClick={() => replay()}>
            <Send />
            请求重放
          </button>
          <button onClick={openRules}>
            <Workflow />
            规则{(rt.rules_active || 0) > 0 ? ` (${rt.rules_active})` : ""}
          </button>
          {(rt.pending_breaks?.length || 0) > 0 && (
            <button className="primary" onClick={() => open("断点拦截")}>
              <CircleAlert />
              断点命中 ({rt.pending_breaks!.length})
            </button>
          )}
          <button onClick={openTrafficStats}>
            <BarChart3 />
            流量统计
          </button>
          <button onClick={history}>
            <History />
            历史记录
          </button>
        </nav>
        <div className="grow" />
        <Btn cls="border" label="切换布局" act={() => setBottom(!bottom)}>
          {bottom ? <Columns2 /> : <Rows2 />}
          {bottom ? "左右布局" : "上下布局"}
        </Btn>
        <Btn label={dark ? "浅色模式" : "深色模式"} act={() => setDark(!dark)}>
          {dark ? <Sun /> : <Moon />}
        </Btn>
        <Btn
          cls={"icon " + skin.badgeWrap}
          label={update?.has_update ? "设置（有新版本可用）" : "设置"}
          act={openSettings}
        >
          <Settings />
          {update?.has_update && <span className={skin.redDot} />}
        </Btn>
        <div className="sep" />
        <Btn label="隐藏到系统托盘" act={() => task(() => invoke("hide"))}>
          <PanelBottomClose />
        </Btn>
      </header>
      <main>
        <aside>
          <div className="cap between">
            抓包设备
            <button className="border adddev" onClick={() => connect()}>
              <Plus />
              接入
            </button>
          </div>
          {sideButton("", list.length)}
          {[...sources.entries()].map(([s, n]) => sideButton(s, n))}
          {!sources.size && (
            <>
              <button className="side" onClick={() => connect()}>
                <Monitor />
                本机 Windows
              </button>
              <button className="side" onClick={() => connect(1)}>
                <Layers />
                MuMu 模拟器
              </button>
              <button className="side" onClick={() => connect(2)}>
                <Smartphone />
                手机与 POS
              </button>
            </>
          )}
          <hr />
          <div className="cap between">域名</div>
          {sideButton(
            "",
            source ? sources.get(source) || 0 : list.length,
            true,
          )}
          {[...hosts.entries()]
            .sort((a, b) => b[1] - a[1])
            .slice(0, 150)
            .map(([s, n]) => sideButton(s, n, true))}
          {hosts.size > 150 && (
            <div className={skin.metric}>
              仅显示前 150 项，可用搜索框定位更多域名
            </div>
          )}
          <div className="grow" />
          <div id="stats">
            <div className="between small">
              响应速率
              <Activity />
            </div>
            <div className="rate">
              {bytes(rate.at(-1) || 0)}
              <small> / 秒</small>
            </div>
            <svg
              className="chart"
              viewBox="0 0 200 50"
              preserveAspectRatio="none"
            >
              <polyline
                points={Array.from(
                  { length: 40 },
                  (_, i) =>
                    i * 5.1 +
                    "," +
                    (48 -
                      (44 * (rate[i + rate.length - 40] || 0)) /
                        Math.max(1, ...rate)),
                ).join(" ")}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="1.8"
              />
            </svg>
          </div>
        </aside>
        <section>
          <div className="tool">
            <h1>实时请求</h1>
            <span className="count">{visible.length}</span>
            <div className="grow" />
            <div className="flex">
              <button
                disabled={busy}
                className="primary"
                onClick={() =>
                  count
                    ? task(async () => {
                        await invoke("pause", { value: !rt.paused });
                        await status();
                      })
                    : connect()
                }
              >
                {count && !rt.paused ? <Pause /> : <Play />}
                {count ? (rt.paused ? "继续记录" : "暂停记录") : "开始抓包"}
              </button>
              {count > 0 && (
                <Btn
                  cls="icon border"
                  label="停止或管理设备"
                  act={() =>
                    connect(
                      source.startsWith("MuMu")
                        ? 1
                        : source.startsWith("设备")
                          ? 2
                          : 0,
                    )
                  }
                >
                  <Square />
                </Btn>
              )}
              <Btn
                label="清空所有设备记录"
                cls="icon border"
                disabled={!list.length || busy}
                act={() =>
                  task(async () => {
                    if (
                      await confirmAction(
                        "清空所有设备的当前记录？已保存的会话不受影响。",
                      )
                    ) {
                      await session("clear");
                      reload();
                    }
                  })
                }
              >
                <Trash2 />
              </Btn>
              <Btn
                label="导入或导出 HAR"
                cls="icon border"
                act={() => open("导入与导出")}
              >
                <Download />
              </Btn>
            </div>
          </div>
          <div className="find">
            <div className="box grow">
              <Search />
              <input
                ref={input}
                aria-label="搜索"
                value={q}
                onChange={(e) => query(e.target.value)}
                placeholder="搜索域名、路径、状态码或正文"
              />
              {q ? (
                <Btn label="清空搜索" act={() => query("")}>
                  <X />
                </Btn>
              ) : (
                <kbd>Ctrl K</kbd>
              )}
            </div>
            <button className="border" onClick={() => open("筛选")}>
              <SlidersHorizontal />
              {method || "筛选"}
            </button>
          </div>
          <div className="bar">
            {modes.map((n, i) => (
              <button
                key={n}
                className={"mode " + (n === mode ? "active" : "")}
                onClick={() => filter(n)}
              >
                {[null, <Braces />, <CircleAlert />, <Clock3 />, <Star />][i]}
                {n}
              </button>
            ))}
            <span className="grow" />
            {(source || host || method || q || mode !== "全部") && (
              <button className="mode" onClick={reset}>
                重置
              </button>
            )}
          </div>
          {savedFilters.length > 0 && (
            <div className={skin.chipBar}>
              {savedFilters.map((f) => (
                <button
                  key={f.id}
                  className={skin.chip}
                  title="点击应用已保存筛选"
                  onClick={() => applyFilter(f)}
                >
                  <Bookmark />
                  {f.name}
                </button>
              ))}
            </div>
          )}
          <div className="grid labels">
            <span />
            <span>方法</span>
            <span>路径 / 域名</span>
            <span>设备</span>
            <span>状态</span>
            <button onClick={() => sortBy(!sort)}>
              耗时{sort ? <ArrowDown /> : <ArrowUpDown />}
            </button>
          </div>
          <div id="rows" ref={box}>
            {!visible.length ? (
              <div className={skin.welcome}>
                <div className={skin.mark}>
                  {list.length ? <Search /> : <Radio />}
                </div>
                <h2>
                  {list.length
                    ? "没有匹配的请求"
                    : count
                      ? rt.paused
                        ? "记录已暂停"
                        : "等待设备发出请求"
                      : "开始一次网络调试"}
                </h2>
                <p>
                  {list.length
                    ? "换个关键词，或重置设备和域名筛选。"
                    : count
                      ? Object.values(rt.active)
                          .map((a) => a.name + " · " + a.addr)
                          .join(" / ")
                      : "接入本机、MuMu 模拟器或局域网测试设备。也可以导入已有的 HAR 文件。"}
                </p>
                {list.length ? (
                  <button className="border" onClick={reset}>
                    重置筛选
                  </button>
                ) : (
                  <div className="flex">
                    <button className="primary" onClick={() => connect()}>
                      <Plus />
                      {count ? "管理设备" : "接入设备"}
                    </button>
                    <button className="border" onClick={importHar}>
                      <FolderOpen />
                      导入 HAR
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div
                style={{ height: virtual.getTotalSize(), position: "relative" }}
              >
                {virtual.getVirtualItems().map((i) => {
                  const r = visible[i.index];
                  return (
                    <div
                      key={r.id}
                      className={
                        "grid item " + (r.id === current?.id ? "selected" : "")
                      }
                      style={{
                        position: "absolute",
                        top: i.start,
                        width: "100%",
                        height: i.size,
                      }}
                      onClick={() => select(r.id)}
                      title={r.method + " " + r.path}
                    >
                      <button
                        className={"icon " + (r.star ? "star" : "")}
                        title={r.star ? "取消收藏" : "收藏"}
                        onClick={(e) => {
                          e.stopPropagation();
                          star(r);
                        }}
                      >
                        <Star />
                      </button>
                      <span
                        className={"method " + r.method}
                        style={
                          r.method.length > 5
                            ? { fontSize: 10, paddingInline: 2 }
                            : undefined
                        }
                      >
                        {r.method}
                      </span>
                      <div className="ellipsis">
                        <span className="path ellipsis">{r.path}</span>
                        <span className="sub">
                          {r.method === "CONNECT" ? r.note : r.host}
                          {r.stream_state === "open"
                            ? ` · 长连接(${r.event_count || 0})`
                            : r.event_count
                              ? ` · ${r.event_count}条事件`
                              : ""}
                        </span>
                      </div>
                      <span
                        className="source flex"
                        title={`${aliasOf(r.source)} (${r.source})`}
                      >
                        {icon(r.source)}
                        <span className="ellipsis">{aliasOf(r.source)}</span>
                      </span>
                      <b
                        className={
                          "num " + (!r.status || r.status >= 400 ? "bad" : "ok")
                        }
                      >
                        {r.status || "失败"}
                        {r.business && (
                          <span className="warn" title={r.business}>
                            <CircleAlert />
                          </span>
                        )}
                      </b>
                      <div className={"time " + (r.ms >= limit ? "warn" : "")}>
                        {ms(r.ms)}
                        <div className="track">
                          <div
                            className={r.ms >= limit ? "slow" : ""}
                            style={{
                              width:
                                Math.min(
                                  100,
                                  Math.max(5, (100 * r.ms) / limit),
                                ) + "%",
                            }}
                          />
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
        <article key={current?.id || 0}>
          {current && show ? (
            <>
              <div className="dh">
                <h2>请求详情</h2>
                <small>#{current.id}</small>
                <div className="grow" />
                <Btn
                  label={reveal ? "隐藏敏感字段" : "显示原始字段"}
                  act={() => showAll(!reveal)}
                >
                  {reveal ? <EyeOff /> : <Eye />}
                </Btn>
                <Btn
                  cls={"icon " + (current.star ? "star" : "")}
                  label="收藏请求"
                  act={() => star(current)}
                >
                  <Star />
                </Btn>
                {current.method !== "CONNECT" && (
                  <>
                    {compareBase && compareBase.row.id !== current.id ? (
                      <button
                        className="primary"
                        onClick={() => openCompare(compareBase, detail!)}
                      >
                        <GitCompareArrows />与 #{compareBase.row.id} 对比
                      </button>
                    ) : (
                      <button
                        className="border"
                        onClick={() => {
                          setCompareBase(detail!);
                          alertUser(
                            `已将 #${current.id} 设为对比基准，请再点击另一条请求进行对比`,
                          );
                        }}
                      >
                        <GitCompareArrows />
                        {compareBase?.row.id === current.id
                          ? "已设为基准"
                          : "对比"}
                      </button>
                    )}
                    {compareBase && (
                      <Btn
                        label="取消对比基准"
                        act={() => setCompareBase(null)}
                      >
                        <X />
                      </Btn>
                    )}
                    <Btn
                      label="复制脱敏 cURL（Bash）"
                      act={() => copy(curl(detail!))}
                    >
                      <Copy />
                    </Btn>
                    <button
                      className="border"
                      disabled={
                        show.request.truncated ||
                        current.protocol === "WebSocket"
                      }
                      onClick={() => replay(detail)}
                    >
                      <Send />
                      编辑重放
                    </button>
                  </>
                )}
              </div>
              <div className="url">
                <span className={"method " + current.method}>
                  {current.method}
                </span>
                <code className="grow">{show.row.url}</code>
                <Btn label="复制地址" act={() => copy(show.row.url)}>
                  <Copy />
                </Btn>
              </div>
              <div className="meta">
                <span
                  className="flex"
                  title={`${aliasOf(current.source)} (${current.source})`}
                >
                  {icon(current.source)}
                  {aliasOf(current.source)}
                </span>
                <span>{current.protocol}</span>
                {current.stream_state && (
                  <span>
                    {current.stream_state === "open"
                      ? "长连接进行中"
                      : "长连接已关闭"}{" "}
                    · {current.event_count || show.events?.length || 0} 条消息
                  </span>
                )}
                <span className="flex">
                  <Clock3 />
                  {ms(current.ms)}
                </span>
                <span>{new Date(current.ts).toLocaleTimeString()}</span>
              </div>
              {current.modified && (
                <div className="alert warning">
                  <span>
                    <b>已修改响应</b> · {current.modified}
                  </span>
                  {show.original && (
                    <button
                      className="border"
                      onClick={() => {
                        const origEntry: Entry = {
                          ...detail!,
                          row: {
                            ...detail!.row,
                            source: detail!.row.source + " · 原始",
                          },
                          response: detail!.original!,
                        };
                        openCompare(origEntry, detail!);
                      }}
                    >
                      <GitCompareArrows />
                      对比原始内容
                    </button>
                  )}
                </div>
              )}
              {current.note && !current.modified && (
                <div className={skin.end}>{current.note}</div>
              )}
              {current.method !== "CONNECT" ? (
                current.protocol === "SSE" ||
                current.protocol === "WebSocket" ? (
                  <>
                    <div
                      className="between"
                      style={{ marginBottom: 8, gap: 8, flexWrap: "wrap" }}
                    >
                      <div className="flex">
                        <button
                          className={streamTab === 0 ? "primary" : "border"}
                          onClick={() => setStreamTab(0)}
                        >
                          消息流 ({show.events?.length || 0})
                        </button>
                        <button
                          className={streamTab === 1 ? "primary" : "border"}
                          onClick={() => setStreamTab(1)}
                        >
                          请求 / 响应头
                        </button>
                      </div>
                      {streamTab === 0 && (
                        <div className="flex">
                          {(["all", "in", "out"] as const).map((dir) => (
                            <button
                              key={dir}
                              className={
                                streamDir === dir ? "primary" : "border"
                              }
                              onClick={() => setStreamDir(dir)}
                            >
                              {dir === "all"
                                ? "全部"
                                : dir === "in"
                                  ? "↓ 接收"
                                  : "↑ 发送"}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                    {streamTab === 0 ? (
                      <div className={skin.streamList}>
                        {(show.events || [])
                          .filter(
                            (ev) => streamDir === "all" || ev.dir === streamDir,
                          )
                          .map((ev) => (
                            <div key={ev.seq} className={skin.streamRow}>
                              <span>#{ev.seq}</span>
                              <span>
                                {ev.dir === "out" ? "↑ 发送" : "↓ 接收"}
                                <br />
                                <small>{ev.kind}</small>
                              </span>
                              <span>
                                {new Date(ev.ts).toLocaleTimeString()}
                                {ev.event && (
                                  <>
                                    <br />
                                    <small>{ev.event}</small>
                                  </>
                                )}
                              </span>
                              <div className={skin.streamMsg}>
                                {ev.text.length > 2000
                                  ? ev.text.slice(0, 2000) + "…"
                                  : ev.text || "(空帧)"}
                              </div>
                              <div className="flex">
                                <Btn label="复制" act={() => copy(ev.text)}>
                                  <Copy />
                                </Btn>
                                <Btn
                                  label="展开"
                                  act={() => {
                                    expand(ev.text);
                                    open("查看内容");
                                  }}
                                >
                                  <Maximize2 />
                                </Btn>
                              </div>
                            </div>
                          ))}
                        {!(show.events || []).filter(
                          (ev) => streamDir === "all" || ev.dir === streamDir,
                        ).length && (
                          <div className="empty">
                            {current.stream_state === "open"
                              ? "连接进行中，等待实时消息…"
                              : "暂无消息帧记录"}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="duo">
                        {[false, true].map((res) => (
                          <Block
                            key={String(res)}
                            {...{
                              r: show,
                              res,
                              copy,
                              revealBlob,
                              expand: (s) => {
                                expand(s);
                                open("查看内容");
                              },
                            }}
                          />
                        ))}
                      </div>
                    )}
                  </>
                ) : (
                  <div className="duo">
                    {[false, true].map((res) => (
                      <Block
                        key={String(res)}
                        {...{
                          r: show,
                          res,
                          copy,
                          revealBlob,
                          expand: (s) => {
                            expand(s);
                            open("查看内容");
                          },
                        }}
                      />
                    ))}
                  </div>
                )
              ) : (
                (() => {
                  const connectHost = hostnameOf(current.url);
                  const wild = wildcardOf(connectHost);
                  const handshakeFailed = current.note.includes("TLS 握手");
                  return (
                    <div className={skin.hint}>
                      <h2>
                        <ShieldCheck />
                        {handshakeFailed ? "HTTPS 握手失败" : "HTTPS 加密隧道"}
                      </h2>
                      <p>
                        {handshakeFailed
                          ? "客户端拒绝了调试证书，可能是尚未信任本机证书，或目标应用启用了证书固定（SSL Pinning）。"
                          : "当前域名未开启 HTTPS 解析，仅以加密隧道转发。开启解析后，重新发起请求即可查看明文请求头与正文。"}
                      </p>
                      {!rt.cert.installed && (
                        <div className="alert warning">
                          Windows 本机尚未信任调试证书，请先在 HTTPS
                          设置中一键安装。
                        </div>
                      )}
                      <div
                        className="flex"
                        style={{ flexWrap: "wrap", marginTop: 12 }}
                      >
                        {handshakeFailed ? (
                          connectHost && (
                            <button
                              className="primary"
                              disabled={busy}
                              onClick={() => quickTls("bypass", connectHost)}
                            >
                              跳过 {connectHost}（改为直通）
                            </button>
                          )
                        ) : (
                          <>
                            {connectHost && (
                              <button
                                className="primary"
                                disabled={busy}
                                onClick={() => quickTls("include", connectHost)}
                              >
                                解析 {connectHost}
                              </button>
                            )}
                            {wild && (
                              <button
                                className="border"
                                disabled={busy}
                                onClick={() => quickTls("include", wild)}
                              >
                                解析 {wild}
                              </button>
                            )}
                          </>
                        )}
                        <button className="border" onClick={openSettings}>
                          HTTPS 设置
                        </button>
                      </div>
                    </div>
                  );
                })()
              )}
            </>
          ) : current ? (
            <div className="empty">正在读取正文…</div>
          ) : (
            <>
              <div className={skin.hint}>
                <h2>
                  <Network />
                  设备接入
                </h2>
                <p>选择流量来源。每个来源可单独开始和停止。</p>
              </div>
              {link(0, <Monitor />, "本机 Windows", "手动代理或临时系统代理")}
              {link(
                1,
                <Layers />,
                "MuMu 模拟器",
                "读取运行实例，独立接入每个实例",
              )}
              {link(
                2,
                <Smartphone />,
                "手机与 POS",
                "仅允许指定的局域网设备连接",
              )}
              <div className={skin.end}>
                <b>
                  {rt.tls.mode === "all"
                    ? "HTTPS 全局解析已开启"
                    : rt.tls.mode === "list" && rt.tls.include.length
                      ? `HTTPS 按规则解析（${rt.tls.include.length} 条）`
                      : "HTTPS 默认使用加密隧道"}
                </b>
                {rt.cert.installed
                  ? "Windows 本机已信任调试证书，可随时切换全局解析或按域名解析。"
                  : "需要查看 HTTPS 正文时，可在设置中一键安装 Windows 本机调试证书，并开启全局或按域名解析。"}
                <button className="ok" onClick={openSettings}>
                  管理 HTTPS <ChevronRight />
                </button>
              </div>
            </>
          )}
        </article>
      </main>
      <footer>
        <button className="live" onClick={() => connect()}>
          <i className="online" />
          {statusLabel}
        </button>
        <span className="sep" />
        <button onClick={() => connect()}>
          <Wifi />
          {count} 个来源
        </button>
        <button
          className={
            (rt.tls.mode === "all" ||
              (rt.tls.mode === "list" && rt.tls.include.length > 0)) &&
            !rt.cert.installed
              ? "bad"
              : ""
          }
          onClick={openSettings}
        >
          <ShieldCheck />
          {rt.tls.mode === "all"
            ? "HTTPS 全局解析" +
              (rt.tls.bypass.length ? ` · 排除 ${rt.tls.bypass.length}` : "")
            : rt.tls.mode === "list" && rt.tls.include.length
              ? `HTTPS · ${rt.tls.include.length} 条规则`
              : "HTTPS 隧道"}
          {(rt.tls.mode === "all" ||
            (rt.tls.mode === "list" && rt.tls.include.length > 0)) &&
            !rt.cert.installed &&
            " · 未信任证书"}
        </button>
        {Object.values(rt.active).some((d) => d.status === "disconnected") && (
          <button className="bad" onClick={() => connect()}>
            <CircleAlert />
            来源已断开
          </button>
        )}
        {(rt.warning || rt.pending.length > 0) && (
          <button
            className="bad"
            onClick={() => connect()}
            title={rt.warning || "有待恢复的代理设置"}
          >
            {rt.pending.length > 0
              ? `待恢复 (${rt.pending.length})`
              : "查看提醒"}
          </button>
        )}
        {rt.storage?.warning && (
          <button
            className="bad"
            onClick={openSettings}
            title={rt.storage.warning}
          >
            存储超限
          </button>
        )}
        <span className="grow" />
        <span>
          已显示 {visible.length} / {list.length} 条
        </span>
        <span className="sep" />
        <button onClick={openSettings}>
          {update?.has_update && <span className={skin.inlineDot} />}
          FlowLens 0.5.0{update?.has_update ? " · 有更新" : ""}
        </button>
      </footer>
      {note && !dialog && <div id="toast">{note}</div>}

      {dialog && (
        <Modal
          title={dialog}
          close={close}
          error={busy ? "处理中，请稍候…" : error}
          wide={[
            "查看内容",
            "请求重放",
            "请求对比",
            "规则",
            "断点拦截",
            "流量统计",
          ].includes(dialog)}
        >
          {dialog === "接入设备" && (
            <>
              {rt.warning && <div className="alert warning">{rt.warning}</div>}
              {rt.pending.length > 0 && (
                <div className="alert warning">
                  <div>
                    <b>待恢复代理（{rt.pending.length}）</b>
                    {(rt.pending_items || []).map((p) => (
                      <div key={p.key} style={{ marginTop: 4 }}>
                        {p.label}：{p.reason}
                      </div>
                    ))}
                  </div>
                  <button
                    className="border"
                    disabled={busy}
                    onClick={() => manage("local", false, "restore")}
                  >
                    重试恢复
                  </button>
                </div>
              )}
              {Object.entries(rt.active).map(([key, d]) => {
                const disconnected = d.status === "disconnected";
                const isPausedSrc = (rt.paused_sources || []).includes(key);
                const activePort = Number(d.addr.split(":").pop()) || 8866;
                return (
                  <div key={key} className="between emucard">
                    <span>
                      {renaming === d.name ? (
                        <span className="flex">
                          <input
                            value={renameVal}
                            placeholder={d.name}
                            onChange={(e) => setRenameVal(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter")
                                saveAlias(d.name, renameVal);
                              if (e.key === "Escape") setRenaming("");
                            }}
                          />
                          <button
                            className="primary"
                            onClick={() => saveAlias(d.name, renameVal)}
                          >
                            保存
                          </button>
                        </span>
                      ) : (
                        <>
                          <b>{aliasOf(d.name)}</b>
                          {aliases[d.name] && <small> ({d.name})</small>} ·{" "}
                          {d.addr}{" "}
                          <b className={disconnected ? "bad" : "ok"}>
                            {disconnected
                              ? "已断开"
                              : isPausedSrc
                                ? "已暂停"
                                : "已就绪"}
                          </b>
                        </>
                      )}
                      <br />
                      <small>
                        {disconnected
                          ? d.reason || "连接已断开，请重新接入"
                          : d.system
                            ? "系统代理已接管"
                            : key === "local"
                              ? "手动代理监听中"
                              : key.startsWith("lan")
                                ? "仅允许指定设备"
                                : d.reason || "ADB 反向通道已接入"}
                        {d.checked_at
                          ? ` · 检查于 ${new Date(d.checked_at).toLocaleTimeString()}`
                          : ""}
                      </small>
                    </span>
                    <div className="flex">
                      <Btn
                        label="修改设备别名"
                        cls="icon border"
                        act={() => {
                          setRenaming(d.name);
                          setRenameVal(aliases[d.name] || "");
                        }}
                      >
                        <Pencil />
                      </Btn>
                      <button
                        className="border"
                        disabled={busy}
                        onClick={() => toggleSourcePause(key)}
                      >
                        {isPausedSrc ? <Play /> : <Pause />}
                        {isPausedSrc ? "恢复" : "暂停"}
                      </button>
                      {disconnected && (
                        <button
                          className="primary"
                          disabled={busy}
                          onClick={() =>
                            manage(key, d.system, "reattach", activePort)
                          }
                        >
                          重新接入
                        </button>
                      )}
                      {stop(key)}
                    </div>
                  </div>
                );
              })}
              <div className="tabs">
                {["本机 Windows", "MuMu 模拟器", "手机与 POS"].map((n, i) => (
                  <button
                    key={n}
                    onClick={() => {
                      deviceTab(i);
                      setError("");
                      if (i === 1) scan();
                      if (i === 2) {
                        const used = new Set(
                          Object.values(rt.active).map((a) =>
                            Number(a.addr.split(":").pop()),
                          ),
                        );
                        let p = 8867;
                        while (used.has(p)) p++;
                        setPort(String(p));
                      }
                    }}
                    className={i === tab ? "active" : ""}
                  >
                    {n}
                  </button>
                ))}
              </div>
              {tab === 1 ? (
                <>
                  <p>
                    请先启动要调试的 MuMu 实例。接入时会建立独立的 ADB
                    反向通道，并临时设置该实例的代理。
                  </p>
                  {muError && <div className="alert">{muError}</div>}
                  {mus.map((m) => (
                    <div className="kv" key={m.index}>
                      <span>
                        <b>{m.name}</b>
                        <br />
                        <small>
                          实例 {m.index} · Android {m.android} ·{" "}
                          {m.port ? "ADB " + m.port : "未启动"}
                        </small>
                      </span>
                      {rt.active["mu" + m.index] ? (
                        <b className="ok">已接入</b>
                      ) : (
                        <button
                          disabled={!m.port || busy}
                          className="primary"
                          onClick={() => manage("mu" + m.index)}
                        >
                          接入实例
                        </button>
                      )}
                    </div>
                  ))}
                  <div className="action">
                    <button className="border" onClick={scan}>
                      刷新实例
                    </button>
                  </div>
                </>
              ) : tab === 0 && rt.active.local ? (
                <p>需要更换端口时，请先停止本机来源。</p>
              ) : (
                <>
                  {tab === 0 ? (
                    <p>
                      手动模式仅监听
                      127.0.0.1，请在测试客户端填写此地址和端口。系统模式会暂时替换当前用户的
                      Windows 代理。
                    </p>
                  ) : (
                    <>
                      <p>
                        支持同时接入多台手机或
                        POS（每台使用不同监听端口）。在设备的 Wi-Fi
                        手动代理填写电脑局域网地址{" "}
                        <b>{rt.ip || "请检查本机网卡"}</b>{" "}
                        和下方端口，结束时请在设备上关闭手动代理。
                      </p>
                      <label>测试设备 IPv4</label>
                      <input
                        value={lan}
                        placeholder="例如 192.168.1.12"
                        onChange={(e) => lanIp(e.target.value)}
                      />
                      <label>设备别名（可选）</label>
                      <input
                        value={lanAlias}
                        placeholder="例如 测试机 iPhone / 收银 POS 1"
                        onChange={(e) => setLanAlias(e.target.value)}
                      />
                    </>
                  )}
                  <label>监听端口</label>
                  <input
                    type="number"
                    value={port}
                    min={1}
                    max={65535}
                    onChange={(e) => setPort(e.target.value)}
                  />
                  <div className="action">
                    {!tab && (
                      <button
                        className="border"
                        disabled={busy}
                        onClick={() => manage("local", true)}
                      >
                        启用系统代理
                      </button>
                    )}
                    <button
                      className="primary"
                      disabled={busy}
                      onClick={() => {
                        if (tab === 2 && lanAlias.trim() && lan.trim()) {
                          saveAlias(`设备 ${lan.trim()}`, lanAlias.trim());
                          setLanAlias("");
                        }
                        manage(activeKey);
                      }}
                    >
                      {tab ? "允许此设备" : "启动手动代理"}
                    </button>
                  </div>
                </>
              )}
            </>
          )}
          {dialog === "设置" && (
            <>
              <h3>本机调试证书</h3>
              <div className="between emucard">
                <span>
                  <b>
                    {rt.cert.installed
                      ? "Windows 当前用户已信任"
                      : "Windows 尚未安装信任"}
                  </b>
                  <br />
                  <small>
                    {rt.cert.ready
                      ? `SHA-256 · ${rt.cert.fingerprint.slice(0, 23)}…`
                      : "首次安装或导出时自动生成本机 CA（私钥受 DPAPI 保护）"}
                  </small>
                </span>
                <div className="flex">
                  {rt.cert.installed ? (
                    <button
                      className="border bad"
                      disabled={busy}
                      onClick={() => certAction("uninstall")}
                    >
                      移除信任
                    </button>
                  ) : (
                    <button
                      className="primary"
                      disabled={busy}
                      onClick={() => certAction("install")}
                    >
                      <ShieldCheck />
                      一键安装信任
                    </button>
                  )}
                  <button className="border" disabled={busy} onClick={saveCert}>
                    <HardDriveDownload />
                    导出 .cer
                  </button>
                </div>
              </div>
              <small>
                手机或模拟器配置代理后，也可直接在浏览器访问{" "}
                <code>http://flowlens.local/cert</code> 下载证书。
              </small>
              <h3 style={{ marginTop: 14 }}>HTTPS 解析模式</h3>
              <div className="tabs">
                {(
                  [
                    ["off", "仅隧道转发"],
                    ["list", "按域名解析"],
                    ["all", "全局解析"],
                  ] as const
                ).map(([m, label]) => (
                  <button
                    key={m}
                    className={tlsMode === m ? "active" : ""}
                    onClick={() => setTlsMode(m)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {tlsMode !== "off" && !rt.cert.installed && (
                <div className="alert warning">
                  本机尚未信任调试证书，开启 HTTPS
                  解析后浏览器或客户端会拦截连接。请先点击上方「一键安装信任」。
                </div>
              )}
              {tlsMode === "off" && (
                <p>
                  所有 HTTPS 请求均以透明加密隧道转发，仅记录 CONNECT
                  摘要，不解密正文。
                </p>
              )}
              {tlsMode === "list" && (
                <>
                  <label>
                    允许解析的域名 · 每行一个，支持精确域名或通配符（如
                    *.example.com）
                  </label>
                  <textarea
                    rows={4}
                    value={includeText}
                    onChange={(e) => setIncludeText(e.target.value)}
                    placeholder={"api.example.com\n*.demo.test"}
                  />
                </>
              )}
              {tlsMode === "all" && (
                <>
                  <p>
                    解密全部 HTTPS 流量。若遇到证书固定（SSL
                    Pinning）导致无法联网，可将对应域名加入下方直通列表。
                  </p>
                  <label>
                    跳过解析的直通域名（可选）· 每行一个，支持 *.example.com
                  </label>
                  <textarea
                    rows={3}
                    value={bypassText}
                    onChange={(e) => setBypassText(e.target.value)}
                    placeholder={"*.apple.com\npinned.example.com"}
                  />
                </>
              )}
              <small>
                配置会自动持久化，重启后保留。已建立的长连接需要重新发起请求生效。
              </small>
              <label>慢请求阈值（毫秒）</label>
              <input
                type="number"
                min={1}
                value={limit}
                onChange={(e) => setLimit(+e.target.value)}
              />
              <h3 style={{ marginTop: 14 }}>窗口与退出</h3>
              <label className={skin.checkRow}>
                <input
                  type="checkbox"
                  checked={!closeToTray}
                  onChange={(e) => toggleCloseToTray(!e.target.checked)}
                />
                关闭窗口时自动停止抓包、恢复本机代理并彻底退出
              </label>
              <h3 style={{ marginTop: 14 }}>CLI 与 MCP</h3>
              <div className="between emucard">
                <span>
                  <b>
                    {cli?.available
                      ? cli.in_path
                        ? "内置 flowlens-cli · 已加入 PATH"
                        : "内置 flowlens-cli · 未加入 PATH"
                      : "未检测到内置 flowlens-cli"}
                  </b>
                  <br />
                  <small>
                    {cli?.available
                      ? cli.in_path
                        ? "可在任意新终端直接运行 flowlens-cli status / flowlens-cli mcp"
                        : cli.exe_path
                      : "安装正式安装包后自动内置，无需单独下载"}
                  </small>
                </span>
                {cli?.available && (
                  <div className="flex">
                    <button
                      className={cli.in_path ? "border" : "primary"}
                      disabled={busy}
                      onClick={() =>
                        task(async () => {
                          const next = await invoke<CliInfo>("cli_set_path", {
                            enable: !cli.in_path,
                          });
                          setCli(next);
                          alertUser(
                            next.in_path
                              ? "已将 flowlens-cli 加入当前用户 PATH（新开终端生效）"
                              : "已从当前用户 PATH 移除 flowlens-cli",
                          );
                        })
                      }
                    >
                      {cli.in_path ? "移出 PATH" : "加入 PATH"}
                    </button>
                    <button
                      className="border"
                      disabled={busy}
                      onClick={() => copy(cli.mcp_config)}
                    >
                      <Copy />
                      复制 MCP 配置
                    </button>
                  </div>
                )}
              </div>
              <h3 style={{ marginTop: 14 }}>版本与更新</h3>
              <div className="between emucard">
                <span>
                  <b>
                    {update?.has_update && <span className={skin.inlineDot} />}
                    FlowLens v{update?.current_version || "0.5.0"}
                    {update?.current_commit &&
                    update.current_commit !== "unknown"
                      ? ` · ${update.current_commit}`
                      : ""}
                  </b>
                  <br />
                  <small>
                    {update?.has_update
                      ? `发现新版本：${update.latest_version}`
                      : update
                        ? "当前已是 GitHub 最新版本"
                        : "点击右侧检查 GitHub 是否有新版本"}
                  </small>
                </span>
                <div className="flex">
                  <button
                    className="border"
                    disabled={checkingUpdate || busy}
                    onClick={checkUpdateNow}
                  >
                    {checkingUpdate ? "检查中…" : "检查更新"}
                  </button>
                  {update?.has_update && update.download_url && (
                    <button
                      className="primary"
                      disabled={busy}
                      onClick={installUpdateNow}
                    >
                      下载并安装
                    </button>
                  )}
                  {update?.release_url && (
                    <button
                      className="border"
                      disabled={busy}
                      onClick={() =>
                        task(() =>
                          invoke("open_release", { url: update.release_url }),
                        )
                      }
                    >
                      GitHub
                    </button>
                  )}
                </div>
              </div>
              {updateProgress && (
                <div className={skin.progressWrap}>
                  <div className="between">
                    <small>
                      {updateProgress.stage === "connecting"
                        ? "正在连接 GitHub 下载服务器…"
                        : updateProgress.stage === "installing"
                          ? "下载完成，正在原地覆盖更新并自动重启（保留全部数据）…"
                          : `正在下载更新… ${bytes(updateProgress.downloaded)}${
                              updateProgress.total > 0
                                ? ` / ${bytes(updateProgress.total)}`
                                : ""
                            }`}
                    </small>
                    <b>
                      {updateProgress.total > 0 ||
                      updateProgress.stage === "installing"
                        ? `${updateProgress.percent}%`
                        : "…"}
                    </b>
                  </div>
                  <div className={skin.progressTrack}>
                    <div
                      className={skin.progressFill}
                      style={{
                        width: `${
                          updateProgress.stage === "connecting"
                            ? 5
                            : updateProgress.percent
                        }%`,
                      }}
                    />
                  </div>
                </div>
              )}
              <h3 style={{ marginTop: 14 }}>存储与容量</h3>
              {rt.storage && (
                <div
                  className={
                    rt.storage.warning ? "alert warning" : "emucard between"
                  }
                  style={{ marginBottom: 8 }}
                >
                  <span>
                    实时记录 {rt.storage.live_count} 条 · 已存会话{" "}
                    {rt.storage.saved_sessions} 个（{rt.storage.saved_rows}{" "}
                    条）· 磁盘占用 {fmtBytes(rt.storage.total_bytes)} /{" "}
                    {fmtBytes(rt.storage.max_disk_bytes)}
                    {rt.storage.warning ? ` · ${rt.storage.warning}` : ""}
                  </span>
                  <button
                    className="border"
                    disabled={busy}
                    onClick={cleanupBlobsNow}
                  >
                    清理孤立临时文件
                  </button>
                </div>
              )}
              <div className="field">
                <label>实时列表上限（条数）</label>
                <input
                  type="number"
                  min={200}
                  max={50000}
                  value={capConfig.max_records}
                  onChange={(e) =>
                    setCapConfig((c) => ({
                      ...c,
                      max_records: Math.max(
                        200,
                        Number(e.target.value) || 3000,
                      ),
                    }))
                  }
                />
              </div>
              <div className="field">
                <label>磁盘容量告警阈值（MB）</label>
                <input
                  type="number"
                  min={32}
                  max={10240}
                  value={capConfig.max_disk_mb}
                  onChange={(e) =>
                    setCapConfig((c) => ({
                      ...c,
                      max_disk_mb: Math.max(32, Number(e.target.value) || 512),
                    }))
                  }
                />
              </div>
              <div className="field">
                <label>历史保留天数（超期提醒，0 为不提醒）</label>
                <input
                  type="number"
                  min={0}
                  max={3650}
                  value={capConfig.retention_days}
                  onChange={(e) =>
                    setCapConfig((c) => ({
                      ...c,
                      retention_days: Math.max(0, Number(e.target.value) || 0),
                    }))
                  }
                />
              </div>
              <label className={skin.checkRow}>
                <input
                  type="checkbox"
                  checked={capConfig.spill_large}
                  onChange={(e) =>
                    setCapConfig((c) => ({
                      ...c,
                      spill_large: e.target.checked,
                    }))
                  }
                />
                大响应体（&gt; 512
                KiB）落盘保存，支持一键定位文件（手动保存的历史快照永远不会被自动删除）
              </label>
              <div className="action">
                <button className="primary" disabled={busy} onClick={configure}>
                  应用并保存
                </button>
              </div>
            </>
          )}
          {dialog === "规则" && (
            <RulesEditor
              ruleset={ruleset}
              onChange={setRuleset}
              list={list}
              canRollback={canRollback}
              busy={busy}
              onSave={saveRuleset}
              onRollback={rollbackRuleset}
            />
          )}
          {dialog === "断点拦截" &&
            (rt.pending_breaks?.length ? (
              <BreakpointPanel
                item={rt.pending_breaks[0]}
                busy={busy}
                onResolve={resolveBreak}
              />
            ) : (
              <div className="empty">当前没有等待处理的断点</div>
            ))}
          {dialog === "筛选" && (
            <>
              <label>请求方法</label>
              <select
                value={method}
                onChange={(e) => setMethod(e.target.value)}
              >
                {[
                  "",
                  ...new Set([
                    "GET",
                    "POST",
                    "PUT",
                    "DELETE",
                    "PATCH",
                    "CONNECT",
                    ...list.map((r) => r.method),
                  ]),
                ].map((m) => (
                  <option key={m} value={m}>
                    {m || "所有方法"}
                  </option>
                ))}
              </select>
              <h3 style={{ marginTop: 14 }}>保存当前筛选</h3>
              <div className="flex">
                <input
                  value={filterName}
                  placeholder="例如：订单报错 / 支付慢接口"
                  onChange={(e) => setFilterName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") saveCurrentFilter();
                  }}
                />
                <button className="primary" onClick={saveCurrentFilter}>
                  <Bookmark />
                  保存
                </button>
              </div>
              {savedFilters.length > 0 && (
                <>
                  <label>已保存的筛选</label>
                  {savedFilters.map((f) => (
                    <div key={f.id} className="kv">
                      <span>
                        <b>{f.name}</b>
                        <br />
                        <small>
                          {[
                            f.source && `设备:${aliasOf(f.source)}`,
                            f.host && `域名:${f.host}`,
                            f.mode !== "全部" && f.mode,
                            f.method && f.method,
                            f.q && `关键词:${f.q}`,
                          ]
                            .filter(Boolean)
                            .join(" · ") || "全部请求"}
                        </small>
                      </span>
                      <div className="flex">
                        <button
                          className="border"
                          onClick={() => applyFilter(f)}
                        >
                          应用
                        </button>
                        <Btn label="删除筛选" act={() => removeFilter(f.id)}>
                          <Trash2 />
                        </Btn>
                      </div>
                    </div>
                  ))}
                </>
              )}
              <div className="action">
                <button onClick={reset}>重置全部筛选</button>
                <button className="primary" onClick={close}>
                  完成
                </button>
              </div>
            </>
          )}
          {dialog === "请求对比" &&
            comparePair &&
            (() => {
              const [leftRaw, rightRaw] = comparePair;
              const left = reveal ? leftRaw : masked(leftRaw);
              const right = reveal ? rightRaw : masked(rightRaw);
              const resJson = diffJsonText(
                left.response.text,
                right.response.text,
              );
              const reqJson = diffJsonText(
                left.request.text,
                right.request.text,
              );
              const resHdr = diffHeaders(
                left.response.headers,
                right.response.headers,
              );
              const reqHdr = diffHeaders(
                left.request.headers,
                right.request.headers,
              );
              const kindBadge = (k: string) => {
                if (k === "added")
                  return (
                    <span className={`${skin.tag} ${skin.tagAdded}`}>新增</span>
                  );
                if (k === "removed")
                  return (
                    <span className={`${skin.tag} ${skin.tagRemoved}`}>
                      删除
                    </span>
                  );
                if (k === "type_changed")
                  return (
                    <span className={`${skin.tag} ${skin.tagType}`}>
                      类型变化
                    </span>
                  );
                return (
                  <span className={`${skin.tag} ${skin.tagChanged}`}>
                    值变化
                  </span>
                );
              };
              const renderJsonDiff = (
                parsed: ReturnType<typeof diffJsonText>,
                aText: string,
                bText: string,
              ) =>
                !parsed.isJson ? (
                  <div className={skin.pair}>
                    <Code s={aText} />
                    <Code s={bText} />
                  </div>
                ) : parsed.diffs.length === 0 ? (
                  <div className="empty">JSON 字段与值完全一致</div>
                ) : (
                  <div className={skin.diffTable}>
                    <div className={`${skin.diffRow} ${skin.diffHead}`}>
                      <span>变化</span>
                      <span>字段路径</span>
                      <span>基准 A (#{left.row.id})</span>
                      <span>对比 B (#{right.row.id})</span>
                    </div>
                    {parsed.diffs.map((d, i) => (
                      <div key={i} className={skin.diffRow}>
                        <span>{kindBadge(d.kind)}</span>
                        <span>{d.path}</span>
                        <span>
                          {d.kind === "type_changed" && (
                            <small>[{d.leftType}] </small>
                          )}
                          {formatDiffValue(d.left)}
                        </span>
                        <span>
                          {d.kind === "type_changed" && (
                            <small>[{d.rightType}] </small>
                          )}
                          {formatDiffValue(d.right)}
                        </span>
                      </div>
                    ))}
                  </div>
                );
              const renderHeaderDiff = (
                items: ReturnType<typeof diffHeaders>,
              ) =>
                items.length === 0 ? (
                  <div className="empty">请求/响应头完全一致</div>
                ) : (
                  <div className={skin.diffTable}>
                    <div className={`${skin.diffRow} ${skin.diffHead}`}>
                      <span>变化</span>
                      <span>Header</span>
                      <span>基准 A (#{left.row.id})</span>
                      <span>对比 B (#{right.row.id})</span>
                    </div>
                    {items.map((h, i) => (
                      <div key={i} className={skin.diffRow}>
                        <span>{kindBadge(h.kind)}</span>
                        <span>{h.name}</span>
                        <span>{h.left ?? "—"}</span>
                        <span>{h.right ?? "—"}</span>
                      </div>
                    ))}
                  </div>
                );
              return (
                <>
                  <div className={skin.diffMeta}>
                    <div className={skin.diffCard}>
                      <div className="between">
                        <b>
                          基准 A · #{left.row.id} ({aliasOf(left.row.source)})
                        </b>
                        <small>
                          {left.row.status} · {ms(left.row.ms)} ·{" "}
                          {bytes(left.response.bytes)}
                        </small>
                      </div>
                      <code title={left.row.url}>
                        {left.row.method} {left.row.url}
                      </code>
                    </div>
                    <div className={skin.diffCard}>
                      <div className="between">
                        <b>
                          对比 B · #{right.row.id} ({aliasOf(right.row.source)})
                        </b>
                        <small>
                          {right.row.status} · {ms(right.row.ms)} (
                          {right.row.ms - left.row.ms >= 0 ? "+" : ""}
                          {right.row.ms - left.row.ms}ms) ·{" "}
                          {bytes(right.response.bytes)}
                        </small>
                      </div>
                      <code title={right.row.url}>
                        {right.row.method} {right.row.url}
                      </code>
                    </div>
                  </div>
                  <div className="between">
                    <div className="tabs">
                      {[
                        `响应差异 (${resJson.isJson ? resJson.diffs.length : "文本"})`,
                        `请求差异 (${reqJson.isJson ? reqJson.diffs.length : "文本"})`,
                        `响应头 (${resHdr.length})`,
                        `请求头 (${reqHdr.length})`,
                        "响应正文并排",
                      ].map((label, i) => (
                        <button
                          key={i}
                          className={diffTab === i ? "active" : ""}
                          onClick={() => setDiffTab(i)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <button
                      className="border"
                      onClick={() => setComparePair([rightRaw, leftRaw])}
                    >
                      <ArrowLeftRight />
                      交换 A / B
                    </button>
                  </div>
                  {diffTab === 0 &&
                    renderJsonDiff(
                      resJson,
                      pretty(left.response.text),
                      pretty(right.response.text),
                    )}
                  {diffTab === 1 &&
                    renderJsonDiff(
                      reqJson,
                      pretty(left.request.text),
                      pretty(right.request.text),
                    )}
                  {diffTab === 2 && renderHeaderDiff(resHdr)}
                  {diffTab === 3 && renderHeaderDiff(reqHdr)}
                  {diffTab === 4 && (
                    <div className={skin.pair}>
                      <Code s={pretty(left.response.text)} />
                      <Code s={pretty(right.response.text)} />
                    </div>
                  )}
                </>
              );
            })()}
          {dialog === "查看内容" && (
            <>
              <Code s={big} />
              <div className="action">
                <button onClick={() => copy(big)}>
                  <Copy />
                  复制内容
                </button>
              </div>
            </>
          )}
          {dialog === "请求重放" && (
            <>
              <div className="flex">
                <select
                  value={draft.row.method}
                  onChange={(e) =>
                    draftSet({
                      ...draft,
                      row: { ...draft.row, method: e.target.value },
                    })
                  }
                >
                  {[
                    ...new Set([
                      "GET",
                      "POST",
                      "PUT",
                      "PATCH",
                      "DELETE",
                      "HEAD",
                      "OPTIONS",
                      draft.row.method,
                    ]),
                  ].map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
                <input
                  aria-label="请求地址"
                  value={draft.row.url}
                  placeholder="https://api.demo.test/orders"
                  onChange={(e) =>
                    draftSet({
                      ...draft,
                      row: { ...draft.row, url: e.target.value },
                    })
                  }
                />
              </div>
              <label>请求头 · 包含原始字段，发送前请核对身份信息</label>
              <textarea
                rows={4}
                value={rawHeaders}
                onChange={(e) => headerEdit(e.target.value)}
              />
              <div className="between">
                <label>请求正文</label>
                <button
                  className="border"
                  onClick={() =>
                    draftSet({
                      ...draft,
                      request: {
                        ...draft.request,
                        text: pretty(draft.request.text),
                      },
                    })
                  }
                >
                  格式化 JSON
                </button>
              </div>
              <Suspense fallback="加载编辑器…">
                <Editor
                  dark={dark}
                  value={draft.request.text}
                  onChange={(text) =>
                    draftSet((old) => ({
                      ...old,
                      request: { ...old.request, text },
                    }))
                  }
                />
              </Suspense>
              <div className="action">
                <small>将直接发送到目标地址</small>
                <button disabled={busy} className="primary" onClick={send}>
                  <Send />
                  发送请求
                </button>
              </div>
            </>
          )}
          {dialog === "历史记录" && (
            <>
              <p>
                保存所有设备的当前会话，包括未脱敏的正文与请求头。请妥善保护本机数据。手动保存的快照永远不会被自动静默删除。
              </p>
              {rt.storage?.warning && (
                <div className="alert warning">
                  <span>{rt.storage.warning}</span>
                </div>
              )}
              <div className="flex">
                <input
                  aria-label="会话名"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                <button
                  disabled={!name || busy || !list.length}
                  className="primary"
                  onClick={() =>
                    task(async () => setSaved(await session("save", 0, name)))
                  }
                >
                  <Save />
                  保存当前会话
                </button>
              </div>
              {saved.length ? (
                saved.map(([id, n, total]) => {
                  const expired =
                    capConfig.retention_days > 0 &&
                    Date.now() - id > capConfig.retention_days * 86400000;
                  return (
                    <div className="kv" key={id}>
                      <span className="ellipsis">
                        {n}
                        <br />
                        <small>
                          {total} 条 · {new Date(id).toLocaleString()}
                          {expired ? " · 已超保留期（需手动清理）" : ""}
                        </small>
                      </span>
                      <div className="flex">
                        <button
                          className="border"
                          onClick={() =>
                            task(async () => {
                              if (
                                list.length &&
                                !(await confirmAction(
                                  "用此会话替换当前临时记录？",
                                ))
                              )
                                return;
                              await session("load", id);
                              reload();
                              open("");
                            })
                          }
                        >
                          打开
                        </button>
                        <Btn
                          label="删除已保存会话"
                          act={() =>
                            task(async () => {
                              if (await confirmAction("永久删除该会话？"))
                                setSaved(await session("remove", id));
                            })
                          }
                        >
                          <Trash2 />
                        </Btn>
                      </div>
                    </div>
                  );
                })
              ) : (
                <div className="empty">暂无已保存的会话</div>
              )}
            </>
          )}
          {dialog === "流量统计" && tStats && (
            <>
              <div className={skin.statsGrid}>
                <div className={skin.statBox}>
                  <small>总请求数</small>
                  <b>{tStats.total}</b>
                </div>
                <div className={skin.statBox}>
                  <small>失败 / 业务异常</small>
                  <b>
                    {tStats.errors} / {tStats.business_errors}
                  </b>
                </div>
                <div className={skin.statBox}>
                  <small>平均耗时</small>
                  <b>{ms(tStats.avg_ms)}</b>
                </div>
                <div className={skin.statBox}>
                  <small>传输总流量</small>
                  <b>{fmtBytes(tStats.total_bytes)}</b>
                </div>
                <div className={skin.statBox}>
                  <small>SSE / WS 长连接</small>
                  <b>
                    {tStats.sse_total} / {tStats.ws_total} (活跃{" "}
                    {tStats.active_streams})
                  </b>
                </div>
                <div className={skin.statBox}>
                  <small>大文件落盘数</small>
                  <b>{tStats.large_spilled}</b>
                </div>
              </div>
              {rt.storage && (
                <div
                  className={
                    rt.storage.warning ? "alert warning" : "emucard between"
                  }
                  style={{ marginBottom: 12 }}
                >
                  <span>
                    <b>磁盘占用</b>：{fmtBytes(rt.storage.total_bytes)} /{" "}
                    {fmtBytes(rt.storage.max_disk_bytes)} · 临时大文件{" "}
                    {rt.storage.blobs_count} 个（
                    {fmtBytes(rt.storage.blobs_bytes)}）
                    {rt.storage.warning ? ` · ${rt.storage.warning}` : ""}
                  </span>
                  <button
                    className="border"
                    disabled={busy}
                    onClick={cleanupBlobsNow}
                  >
                    清理孤立临时文件
                  </button>
                </div>
              )}
              <h3>按来源分布</h3>
              <div className={skin.diffTable} style={{ marginBottom: 12 }}>
                <div className={`${skin.diffRow} ${skin.diffHead}`}>
                  <span>来源</span>
                  <span>请求数</span>
                  <span>错误数</span>
                  <span>流量 / 均值</span>
                </div>
                {tStats.by_source.length ? (
                  tStats.by_source.map((b) => (
                    <div key={b.name} className={skin.diffRow}>
                      <span>{aliasOf(b.name)}</span>
                      <span>{b.count}</span>
                      <span>{b.errors}</span>
                      <span>
                        {fmtBytes(b.bytes)} · {ms(b.avg_ms)}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="empty">暂无数据</div>
                )}
              </div>
              <h3>热点域名（点击筛选）</h3>
              <div className={skin.diffTable}>
                <div className={`${skin.diffRow} ${skin.diffHead}`}>
                  <span>域名</span>
                  <span>请求数</span>
                  <span>错误数</span>
                  <span>流量 / 均值</span>
                </div>
                {tStats.top_domains.length ? (
                  tStats.top_domains.map((d) => (
                    <div
                      key={d.name}
                      className={skin.diffRow}
                      style={{ cursor: "pointer" }}
                      onClick={() => {
                        domain(d.name);
                        open("");
                      }}
                    >
                      <code>{d.name}</code>
                      <span>{d.count}</span>
                      <span>{d.errors}</span>
                      <span>
                        {fmtBytes(d.bytes)} · {ms(d.avg_ms)}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="empty">暂无数据</div>
                )}
              </div>
            </>
          )}
          {dialog === "预览脱敏 HAR" && prepared.length > 0 && (
            <>
              <p>请逐条检查敏感内容，以下是即将写入的实际记录。</p>
              <div className="between">
                <button
                  disabled={preview <= 0}
                  onClick={() => page(preview - 1)}
                >
                  上一条
                </button>
                <span>
                  {preview + 1} / {prepared.length}
                </span>
                <button
                  disabled={preview >= prepared.length - 1}
                  onClick={() => page(preview + 1)}
                >
                  下一条
                </button>
              </div>
              <Code s={JSON.stringify(prepared[preview], null, 2)} />
              <div className="action">
                <button disabled={busy} onClick={saveHar} className="primary">
                  保存 HAR 文件
                </button>
              </div>
            </>
          )}
          {dialog === "导入与导出" && (
            <>
              <p>
                导出当前筛选的 {visible.length}{" "}
                条记录，自动隐藏常见认证头、密码、令牌与非结构化正文。自定义敏感字段可能保留，请检查文件后再分享。
              </p>
              <div className="action">
                <button disabled={busy} className="border" onClick={importHar}>
                  从 HAR 导入
                </button>
                <button
                  disabled={!visible.length || busy}
                  className="primary"
                  onClick={exportHar}
                >
                  导出脱敏 HAR
                </button>
              </div>
            </>
          )}
        </Modal>
      )}
    </>
  );
}
