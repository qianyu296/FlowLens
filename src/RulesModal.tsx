import React, { useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Plus, RotateCcw, Trash2 } from "lucide-react";
import type { Pair, View } from "./traffic";
import skin from "./App.module.css";

export interface BusinessRule {
  id: string;
  name: string;
  enabled: boolean;
  domain: string;
  path: string;
  field: string;
  equals: string;
  message: string;
}

export interface MockRule {
  id: string;
  name: string;
  enabled: boolean;
  kind: "mock" | "rewrite";
  domain: string;
  path: string;
  method: string;
  status: number;
  content_type: string;
  headers: Pair[];
  body: string;
  delay_ms: number;
}

export interface BreakpointRule {
  id: string;
  name: string;
  enabled: boolean;
  domain: string;
  path: string;
  method: string;
  phase: "request" | "response" | "both";
  timeout_secs: number;
}

export interface Ruleset {
  business: BusinessRule[];
  mocks: MockRule[];
  breakpoints: BreakpointRule[];
}

export interface PendingBreak {
  id: string;
  rule_name: string;
  phase: "request" | "response";
  method: string;
  url: string;
  status: number;
  headers: Pair[];
  body: string;
  created_at: number;
  deadline_at: number;
}

export const emptyRuleset: Ruleset = {
  business: [],
  mocks: [],
  breakpoints: [],
};

function hostMatches(pattern: string, host: string) {
  const p = pattern.trim().toLowerCase();
  const h = host.trim().toLowerCase().split(":")[0];
  if (!p || !h) return false;
  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    return h === suffix || h.endsWith("." + suffix);
  }
  return p === h;
}

function previewHits(
  list: View[],
  domain: string,
  path: string,
  method = "",
): number {
  if (!domain.trim()) return 0;
  let n = 0;
  for (const r of list) {
    if (r.method === "CONNECT") continue;
    if (method && r.method.toUpperCase() !== method.toUpperCase()) continue;
    if (!hostMatches(domain, r.host)) continue;
    if (path && !r.path.startsWith(path)) continue;
    n++;
  }
  return n;
}

function moveItem<T>(arr: T[], idx: number, dir: -1 | 1): T[] {
  const target = idx + dir;
  if (target < 0 || target >= arr.length) return arr;
  const copy = [...arr];
  [copy[idx], copy[target]] = [copy[target], copy[idx]];
  return copy;
}

function headersToText(pairs: Pair[]): string {
  return pairs.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function textToHeaders(text: string): Pair[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const i = line.indexOf(":");
      return i > 0
        ? ([line.slice(0, i).trim(), line.slice(i + 1).trim()] as Pair)
        : ([line, ""] as Pair);
    });
}

export function RulesEditor({
  ruleset,
  onChange,
  list,
  canRollback,
  busy,
  onSave,
  onRollback,
}: {
  ruleset: Ruleset;
  onChange: (next: Ruleset) => void;
  list: View[];
  canRollback: boolean;
  busy: boolean;
  onSave: () => void;
  onRollback: () => void;
}) {
  const [tab, setTab] = useState(0);

  const addBusiness = () =>
    onChange({
      ...ruleset,
      business: [
        ...ruleset.business,
        {
          id: "biz-" + Date.now(),
          name: `业务规则 ${ruleset.business.length + 1}`,
          enabled: true,
          domain: "",
          path: "/",
          field: "success",
          equals: "false",
          message: "message",
        },
      ],
    });

  const addMock = (kind: "mock" | "rewrite") =>
    onChange({
      ...ruleset,
      mocks: [
        ...ruleset.mocks,
        {
          id: `${kind}-${Date.now()}`,
          name: kind === "mock" ? "模拟响应" : "改写响应",
          enabled: true,
          kind,
          domain: "",
          path: "/",
          method: "",
          status: kind === "mock" ? 200 : 0,
          content_type: "application/json; charset=utf-8",
          headers: [],
          body: kind === "mock" ? '{\n  "ok": true,\n  "mock": true\n}' : "",
          delay_ms: 0,
        },
      ],
    });

  const addBreak = () =>
    onChange({
      ...ruleset,
      breakpoints: [
        ...ruleset.breakpoints,
        {
          id: "bp-" + Date.now(),
          name: `断点 ${ruleset.breakpoints.length + 1}`,
          enabled: true,
          domain: "",
          path: "/",
          method: "",
          phase: "response",
          timeout_secs: 30,
        },
      ],
    });

  return (
    <>
      <div className="tabs">
        {[
          `业务判定 (${ruleset.business.length})`,
          `模拟与改写 (${ruleset.mocks.length})`,
          `断点 (${ruleset.breakpoints.length})`,
        ].map((label, i) => (
          <button
            key={label}
            className={tab === i ? "active" : ""}
            onClick={() => setTab(i)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 0 && (
        <>
          <div className="between">
            <small>
              按从上到下顺序匹配，命中第一条启用规则即标记业务失败（保留原 HTTP
              状态码）。支持 *.example.com 通配符。
            </small>
            <button className="border" onClick={addBusiness}>
              <Plus />
              新增业务规则
            </button>
          </div>
          {ruleset.business.length === 0 && (
            <div className="empty">暂无业务判定规则</div>
          )}
          {ruleset.business.map((r, i) => {
            const hits = previewHits(list, r.domain, r.path);
            const update = (patch: Partial<BusinessRule>) => {
              const next = [...ruleset.business];
              next[i] = { ...r, ...patch };
              onChange({ ...ruleset, business: next });
            };
            return (
              <div key={r.id} className={skin.ruleCard}>
                <div className="between">
                  <label className={skin.checkRow} style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={(e) => update({ enabled: e.target.checked })}
                    />
                    <input
                      value={r.name}
                      placeholder="规则名称"
                      onChange={(e) => update({ name: e.target.value })}
                    />
                  </label>
                  <div className="flex">
                    <small>当前列表命中 {hits} 条</small>
                    <button
                      className="icon"
                      title="上移"
                      disabled={i === 0}
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          business: moveItem(ruleset.business, i, -1),
                        })
                      }
                    >
                      <ArrowUp />
                    </button>
                    <button
                      className="icon"
                      title="下移"
                      disabled={i === ruleset.business.length - 1}
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          business: moveItem(ruleset.business, i, 1),
                        })
                      }
                    >
                      <ArrowDown />
                    </button>
                    <button
                      className="icon"
                      title="删除"
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          business: ruleset.business.filter((_, j) => j !== i),
                        })
                      }
                    >
                      <Trash2 />
                    </button>
                  </div>
                </div>
                <div className={skin.ruleGrid}>
                  <input
                    value={r.domain}
                    placeholder="域名（如 api.demo.test 或 *.demo.test）"
                    onChange={(e) => update({ domain: e.target.value })}
                  />
                  <input
                    value={r.path}
                    placeholder="路径前缀（如 /v1/orders）"
                    onChange={(e) => update({ path: e.target.value })}
                  />
                  <input
                    value={r.field}
                    placeholder="JSON 判断字段（如 data.success）"
                    onChange={(e) => update({ field: e.target.value })}
                  />
                  <input
                    value={r.equals}
                    placeholder="失败值（如 false）"
                    onChange={(e) => update({ equals: e.target.value })}
                  />
                  <input
                    value={r.message}
                    placeholder="提示字段（如 message）"
                    onChange={(e) => update({ message: e.target.value })}
                  />
                </div>
              </div>
            );
          })}
        </>
      )}

      {tab === 1 && (
        <>
          <div className="between">
            <small>
              仅用于受控测试域名。Mock
              直接返回模拟响应；改写会先请求上游并保留原始内容供对比。
            </small>
            <div className="flex">
              <button className="border" onClick={() => addMock("mock")}>
                <Plus />
                新增 Mock
              </button>
              <button className="border" onClick={() => addMock("rewrite")}>
                <Plus />
                新增改写
              </button>
            </div>
          </div>
          {ruleset.mocks.length === 0 && (
            <div className="empty">暂无模拟或改写规则</div>
          )}
          {ruleset.mocks.map((m, i) => {
            const hits = previewHits(list, m.domain, m.path, m.method);
            const update = (patch: Partial<MockRule>) => {
              const next = [...ruleset.mocks];
              next[i] = { ...m, ...patch };
              onChange({ ...ruleset, mocks: next });
            };
            return (
              <div key={m.id} className={skin.ruleCard}>
                <div className="between">
                  <label className={skin.checkRow} style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={m.enabled}
                      onChange={(e) => update({ enabled: e.target.checked })}
                    />
                    <span
                      className={`${skin.tag} ${
                        m.kind === "mock" ? skin.tagType : skin.tagChanged
                      }`}
                    >
                      {m.kind === "mock" ? "Mock" : "改写"}
                    </span>
                    <input
                      value={m.name}
                      placeholder="规则名称"
                      onChange={(e) => update({ name: e.target.value })}
                    />
                  </label>
                  <div className="flex">
                    <small>当前列表命中 {hits} 条</small>
                    <button
                      className="icon"
                      title="上移"
                      disabled={i === 0}
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          mocks: moveItem(ruleset.mocks, i, -1),
                        })
                      }
                    >
                      <ArrowUp />
                    </button>
                    <button
                      className="icon"
                      title="下移"
                      disabled={i === ruleset.mocks.length - 1}
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          mocks: moveItem(ruleset.mocks, i, 1),
                        })
                      }
                    >
                      <ArrowDown />
                    </button>
                    <button
                      className="icon"
                      title="删除"
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          mocks: ruleset.mocks.filter((_, j) => j !== i),
                        })
                      }
                    >
                      <Trash2 />
                    </button>
                  </div>
                </div>
                <div className={skin.ruleGrid}>
                  <input
                    value={m.domain}
                    placeholder="受控域名（如 api.demo.test）"
                    onChange={(e) => update({ domain: e.target.value })}
                  />
                  <input
                    value={m.path}
                    placeholder="路径前缀（如 /v1/orders）"
                    onChange={(e) => update({ path: e.target.value })}
                  />
                  <input
                    value={m.method}
                    placeholder="方法（留空=全部）"
                    onChange={(e) => update({ method: e.target.value })}
                  />
                  <input
                    type="number"
                    value={m.status}
                    placeholder={
                      m.kind === "mock" ? "状态码 (200)" : "覆盖状态码 (0=不变)"
                    }
                    onChange={(e) => update({ status: +e.target.value || 0 })}
                  />
                  {m.kind === "mock" && (
                    <input
                      type="number"
                      min={0}
                      max={30000}
                      value={m.delay_ms}
                      placeholder="延迟毫秒"
                      onChange={(e) =>
                        update({ delay_ms: Math.max(0, +e.target.value || 0) })
                      }
                    />
                  )}
                </div>
                <textarea
                  rows={2}
                  value={headersToText(m.headers)}
                  placeholder="附加/覆盖响应头（可选，每行 Key: Value）"
                  onChange={(e) =>
                    update({ headers: textToHeaders(e.target.value) })
                  }
                />
                <textarea
                  rows={3}
                  value={m.body}
                  placeholder={
                    m.kind === "mock"
                      ? "模拟响应正文（JSON / 文本）"
                      : "替换响应正文（留空则保留原正文，仅改状态码/头）"
                  }
                  onChange={(e) => update({ body: e.target.value })}
                />
              </div>
            );
          })}
        </>
      )}

      {tab === 2 && (
        <>
          <div className="between">
            <small>
              命中后暂停请求或响应供现场修改，超时自动放行原内容，绝不永久阻塞连接。
            </small>
            <button className="border" onClick={addBreak}>
              <Plus />
              新增断点
            </button>
          </div>
          {ruleset.breakpoints.length === 0 && (
            <div className="empty">暂无断点规则</div>
          )}
          {ruleset.breakpoints.map((b, i) => {
            const hits = previewHits(list, b.domain, b.path, b.method);
            const update = (patch: Partial<BreakpointRule>) => {
              const next = [...ruleset.breakpoints];
              next[i] = { ...b, ...patch };
              onChange({ ...ruleset, breakpoints: next });
            };
            return (
              <div key={b.id} className={skin.ruleCard}>
                <div className="between">
                  <label className={skin.checkRow} style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={b.enabled}
                      onChange={(e) => update({ enabled: e.target.checked })}
                    />
                    <input
                      value={b.name}
                      placeholder="断点名称"
                      onChange={(e) => update({ name: e.target.value })}
                    />
                  </label>
                  <div className="flex">
                    <small>当前列表命中 {hits} 条</small>
                    <button
                      className="icon"
                      title="删除"
                      onClick={() =>
                        onChange({
                          ...ruleset,
                          breakpoints: ruleset.breakpoints.filter(
                            (_, j) => j !== i,
                          ),
                        })
                      }
                    >
                      <Trash2 />
                    </button>
                  </div>
                </div>
                <div className={skin.ruleGrid}>
                  <input
                    value={b.domain}
                    placeholder="域名（如 api.demo.test）"
                    onChange={(e) => update({ domain: e.target.value })}
                  />
                  <input
                    value={b.path}
                    placeholder="路径前缀（如 /v1/pay）"
                    onChange={(e) => update({ path: e.target.value })}
                  />
                  <input
                    value={b.method}
                    placeholder="方法（留空=全部）"
                    onChange={(e) => update({ method: e.target.value })}
                  />
                  <select
                    value={b.phase}
                    onChange={(e) =>
                      update({
                        phase: e.target.value as BreakpointRule["phase"],
                      })
                    }
                  >
                    <option value="request">拦截请求</option>
                    <option value="response">拦截响应</option>
                    <option value="both">请求与响应</option>
                  </select>
                  <input
                    type="number"
                    min={5}
                    max={120}
                    value={b.timeout_secs}
                    title="超时自动放行秒数 (5-120)"
                    onChange={(e) =>
                      update({
                        timeout_secs: Math.min(
                          120,
                          Math.max(5, +e.target.value || 30),
                        ),
                      })
                    }
                  />
                </div>
              </div>
            );
          })}
        </>
      )}

      <div className="action">
        {canRollback && (
          <button className="border" disabled={busy} onClick={onRollback}>
            <RotateCcw />
            回滚上次规则
          </button>
        )}
        <button className="primary" disabled={busy} onClick={onSave}>
          保存并应用规则
        </button>
      </div>
    </>
  );
}

export function BreakpointPanel({
  item,
  busy,
  onResolve,
}: {
  item: PendingBreak;
  busy: boolean;
  onResolve: (
    id: string,
    decision: {
      action: "continue" | "modify" | "abort";
      status?: number;
      headers?: Pair[];
      body?: string;
    },
  ) => void;
}) {
  const [status, setStatus] = useState(item.status || 200);
  const [hdrText, setHdrText] = useState(headersToText(item.headers));
  const [body, setBody] = useState(item.body);
  const [leftSec, setLeftSec] = useState(
    Math.max(0, Math.ceil((item.deadline_at - Date.now()) / 1000)),
  );

  useEffect(() => {
    setStatus(item.status || 200);
    setHdrText(headersToText(item.headers));
    setBody(item.body);
  }, [item.id]);

  useEffect(() => {
    const t = window.setInterval(() => {
      setLeftSec(
        Math.max(0, Math.ceil((item.deadline_at - Date.now()) / 1000)),
      );
    }, 500);
    return () => clearInterval(t);
  }, [item.deadline_at]);

  return (
    <>
      <div className="alert warning">
        <span>
          <b>
            {item.phase === "request" ? "请求断点" : "响应断点"} ·{" "}
            {item.rule_name}
          </b>{" "}
          · {item.method} {item.url}
        </span>
        <b>{leftSec}s 后自动放行</b>
      </div>
      {item.phase === "response" && (
        <>
          <label>HTTP 状态码</label>
          <input
            type="number"
            min={100}
            max={599}
            value={status}
            onChange={(e) => setStatus(+e.target.value || 200)}
          />
        </>
      )}
      <label>{item.phase === "request" ? "请求头" : "响应头"}</label>
      <textarea
        rows={4}
        value={hdrText}
        onChange={(e) => setHdrText(e.target.value)}
      />
      <label>{item.phase === "request" ? "请求正文" : "响应正文"}</label>
      <textarea
        rows={7}
        value={body}
        onChange={(e) => setBody(e.target.value)}
      />
      <div className="action">
        <button
          className="border bad"
          disabled={busy}
          onClick={() => onResolve(item.id, { action: "abort" })}
        >
          中断请求 (502)
        </button>
        <button
          className="border"
          disabled={busy}
          onClick={() => onResolve(item.id, { action: "continue" })}
        >
          原样放行
        </button>
        <button
          className="primary"
          disabled={busy}
          onClick={() =>
            onResolve(item.id, {
              action: "modify",
              status: item.phase === "response" ? status : undefined,
              headers: textToHeaders(hdrText),
              body,
            })
          }
        >
          应用修改并放行
        </button>
      </div>
    </>
  );
}
