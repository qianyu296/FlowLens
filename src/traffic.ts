export type Pair = [string, string];
export interface StreamEvent {
  seq: number;
  ts: number;
  dir: string;
  kind: string;
  event: string;
  text: string;
  bytes: number;
}
export interface Part {
  headers: Pair[];
  text: string;
  truncated: boolean;
  bytes: number;
  blob_path?: string;
}
export interface Row {
  id: number;
  ts: number;
  method: string;
  url: string;
  source: string;
  status: number;
  ms: number;
  size: number;
  protocol: string;
  note: string;
  star: boolean;
  business: string;
  modified?: string;
  stream_state?: string;
  event_count?: number;
}
export interface Entry {
  row: Row;
  request: Part;
  response: Part;
  original?: Part | null;
  events?: StreamEvent[];
}
const part = (): Part => ({
  headers: [],
  text: "",
  bytes: 0,
  truncated: false,
});
export function blank(): Entry {
  return {
    row: {
      id: 0,
      ts: Date.now(),
      method: "GET",
      url: "",
      source: "",
      status: 0,
      ms: 0,
      size: 0,
      protocol: "",
      note: "",
      star: false,
      business: "",
    },
    request: part(),
    response: part(),
  };
}
export const modes = ["全部", "接口", "异常", "慢请求", "收藏"];
export function view(row: Row) {
  let host = "未知域名",
    path = row.url;
  try {
    let u = new URL(row.url.includes("?") ? safeUrl(row.url) : row.url);
    host = u.host;
    path = row.method === "CONNECT" ? host : u.pathname + u.search;
  } catch {}
  return { ...row, host, path };
}
export type View = ReturnType<typeof view>;
export const failed = (r: Row) => !r.status || r.status >= 400 || !!r.business;
export function matches(
  r: View,
  source: string,
  host: string,
  mode: string,
  limit: number,
  method: string,
  query: string,
  body?: Set<number>,
) {
  if (
    (source && r.source !== source) ||
    (host && r.host !== host) ||
    (method && r.method !== method)
  )
    return false;
  if (
    (mode === "异常" && !failed(r)) ||
    (mode === "收藏" && !r.star) ||
    (mode === "慢请求" && r.ms < limit) ||
    (mode === "接口" &&
      (r.method === "CONNECT" ||
        /\.(png|jpe?g|svg|ico|woff2?|webp|css|js)(\?|$)/i.test(r.path)))
  )
    return false;
  return (
    !query ||
    body?.has(r.id) ||
    [r.url, r.status, r.method, r.source, r.business]
      .join(" ")
      .toLowerCase()
      .includes(query)
  );
}
const privateKey =
  /authori[sz]ation|cookie|token|api[-_]?key|passw(or)?d|secret|session|credential|signature|^pwd$|(?:^|[-_])auth(?:$|[-_])|^key$/i;
function safeUrl(s: string) {
  try {
    const u = new URL(s);
    u.username = u.password = u.hash = "";
    for (const k of [...u.searchParams.keys()])
      if (privateKey.test(k)) u.searchParams.set(k, "***");
    return u.href;
  } catch {
    return "";
  }
}
function maskText(s: string, level = 0): string {
  if (level > 5) return "[已隐藏多层编码内容]";
  if (!s) return "";
  try {
    return JSON.stringify(JSON.parse(s), (k, v) =>
      privateKey.test(k)
        ? "***"
        : typeof v === "string" && /^\s*[\[{]/.test(v)
          ? maskText(v, level + 1)
          : v,
    );
  } catch {
    if (/^[\w%.-]+=/.test(s) && !/[\r\n]/.test(s)) {
      let form = new URLSearchParams(s);
      for (const k of [...form.keys()])
        if (privateKey.test(k)) form.set(k, "***");
      return form.toString();
    }
    return "[已隐藏非结构化正文]";
  }
}
const maskedPart = (p: Part): Part => ({
  ...p,
  headers: p.headers.map(([k, v]) => [
    k,
    privateKey.test(k)
      ? "***"
      : /^(referer|location)$/i.test(k)
        ? safeUrl(v)
        : v,
  ]),
  text: p.truncated ? "[已隐藏截断内容]" : maskText(p.text),
});
export const masked = (r: Entry): Entry => ({
  row: { ...r.row, url: safeUrl(r.row.url) },
  request: maskedPart(r.request),
  response: maskedPart(r.response),
  original: r.original ? maskedPart(r.original) : undefined,
  events: r.events,
});
export function curl(input: Entry) {
  const r = masked(input);
  const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";
  return [
    "curl",
    "-X",
    quote(r.row.method),
    quote(r.row.url),
    ...r.request.headers
      .filter(
        ([k]) =>
          !/^host$|^content-length$|^content-encoding$|^connection$/i.test(k),
      )
      .map(([k, v]) => "-H " + quote(k + ": " + v)),
    ...(r.request.text ? ["--data-raw " + quote(r.request.text)] : []),
  ].join(" ");
}
export function pretty(s: string) {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}
export function harEntry(input: Entry) {
  const { row: r, request: a, response: b } = masked(input);
  const kv = ([name, value]: Pair) => ({ name, value });
  const base = (p: Part) => ({
    headers: p.headers.map(kv),
    cookies: [],
    headersSize: -1,
    bodySize: p.bytes,
    httpVersion: r.protocol || "HTTP/1.1",
  });
  const type = (p: Part) =>
    p.headers.find(([k]) => k.toLowerCase() === "content-type")?.[1] ||
    "text/plain";
  return {
    _flowlensSource: r.source.replace(/^HAR · /, ""),
    startedDateTime: new Date(r.ts).toISOString(),
    time: r.ms,
    request: {
      ...base(a),
      url: r.url,
      method: r.method,
      queryString: [...new URL(r.url).searchParams].map(kv),
      ...(a.text ? { postData: { mimeType: type(a), text: a.text } } : {}),
    },
    response: {
      ...base(b),
      status: r.status,
      statusText: "",
      content: { mimeType: type(b), size: b.bytes, text: b.text },
      redirectURL: "",
    },
    cache: {},
    timings: { send: 0, wait: r.ms, receive: 0 },
  };
}
export function fromHar(data: any): Entry[] {
  const list = data?.log?.entries;
  if (!Array.isArray(list) || list.length > 100000)
    throw Error("HAR 格式错误或超过 10 万条");
  return list.map((v) => {
    const r = blank(),
      a = v.request,
      b = v.response;
    if (
      typeof a?.url !== "string" ||
      !/^https?:\/\//i.test(a.url) ||
      !b ||
      !Number.isFinite(b.status)
    )
      throw Error("HAR 中存在无效的请求或响应");
    const url = new URL(a.url);
    url.username = url.password = "";
    Object.assign(r.row, {
      source: v._flowlensSource
        ? "HAR · " + String(v._flowlensSource).slice(0, 32)
        : "HAR",
      method: String(a.method || "GET"),
      url: url.href,
      status: b.status,
      ts: Date.parse(v.startedDateTime) || Date.now(),
      protocol: String(b.httpVersion || ""),
      ms: Math.max(0, Math.round(v.time) || 0),
      size: Math.max(0, Math.round(b.content?.size) || 0),
    });
    function read(p: any, text: unknown): Part {
      let s = String(text ?? "");
      return {
        headers: (p.headers || []).map((h: any) => [
          String(h.name),
          String(h.value),
        ]),
        text: s.slice(0, 524288),
        bytes: new TextEncoder().encode(s).length,
        truncated: s.length > 524288 || p.content?.encoding === "base64",
      };
    }
    r.request = read(a, a.postData?.text);
    r.response = read(b, b.content?.text);
    return r;
  });
}
