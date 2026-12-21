import type { Pair } from "./traffic";

export type JsonDiffKind = "added" | "removed" | "changed" | "type_changed";

export interface JsonDiffItem {
  path: string;
  kind: JsonDiffKind;
  left?: unknown;
  right?: unknown;
  leftType?: string;
  rightType?: string;
}

export interface HeaderDiffItem {
  name: string;
  kind: "added" | "removed" | "changed";
  left?: string;
  right?: string;
}

const MAX_DIFFS = 2000;

export function jsonType(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

export function formatDiffValue(v: unknown): string {
  if (v === undefined) return "—";
  if (typeof v === "string") return JSON.stringify(v);
  try {
    const s = JSON.stringify(v);
    return s.length > 200 ? s.slice(0, 200) + "…" : s;
  } catch {
    return String(v);
  }
}

export function diffJson(
  left: unknown,
  right: unknown,
  path = "$",
  out: JsonDiffItem[] = [],
): JsonDiffItem[] {
  if (out.length >= MAX_DIFFS) return out;
  const lt = jsonType(left);
  const rt = jsonType(right);
  if (lt !== rt) {
    out.push({
      path,
      kind: "type_changed",
      left,
      right,
      leftType: lt,
      rightType: rt,
    });
    return out;
  }
  if (lt === "array") {
    const a = left as unknown[];
    const b = right as unknown[];
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen && out.length < MAX_DIFFS; i++) {
      const p = `${path}[${i}]`;
      if (i >= a.length) {
        out.push({
          path: p,
          kind: "added",
          right: b[i],
          rightType: jsonType(b[i]),
        });
      } else if (i >= b.length) {
        out.push({
          path: p,
          kind: "removed",
          left: a[i],
          leftType: jsonType(a[i]),
        });
      } else {
        diffJson(a[i], b[i], p, out);
      }
    }
    return out;
  }
  if (lt === "object") {
    const a = left as Record<string, unknown>;
    const b = right as Record<string, unknown>;
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
    for (const k of keys) {
      if (out.length >= MAX_DIFFS) break;
      const p = /^[A-Za-z_$][\w$]*$/.test(k)
        ? `${path}.${k}`
        : `${path}[${JSON.stringify(k)}]`;
      const inA = Object.prototype.hasOwnProperty.call(a, k);
      const inB = Object.prototype.hasOwnProperty.call(b, k);
      if (!inA && inB) {
        out.push({
          path: p,
          kind: "added",
          right: b[k],
          rightType: jsonType(b[k]),
        });
      } else if (inA && !inB) {
        out.push({
          path: p,
          kind: "removed",
          left: a[k],
          leftType: jsonType(a[k]),
        });
      } else {
        diffJson(a[k], b[k], p, out);
      }
    }
    return out;
  }
  if (!Object.is(left, right)) {
    out.push({
      path,
      kind: "changed",
      left,
      right,
      leftType: lt,
      rightType: rt,
    });
  }
  return out;
}

export function diffJsonText(
  leftText: string,
  rightText: string,
): { isJson: boolean; diffs: JsonDiffItem[] } {
  if (!leftText.trim() && !rightText.trim()) {
    return { isJson: true, diffs: [] };
  }
  try {
    const a = leftText.trim() ? JSON.parse(leftText) : null;
    const b = rightText.trim() ? JSON.parse(rightText) : null;
    return { isJson: true, diffs: diffJson(a, b) };
  } catch {
    return { isJson: false, diffs: [] };
  }
}

export function diffHeaders(left: Pair[], right: Pair[]): HeaderDiffItem[] {
  const group = (pairs: Pair[]) => {
    const map = new Map<string, string[]>();
    for (const [k, v] of pairs) {
      const key = k.toLowerCase();
      const arr = map.get(key) || [];
      arr.push(v);
      map.set(key, arr);
    }
    return map;
  };
  const a = group(left);
  const b = group(right);
  const keys = [...new Set([...a.keys(), ...b.keys()])].sort();
  const out: HeaderDiffItem[] = [];
  for (const k of keys) {
    const va = a.get(k)?.join(", ");
    const vb = b.get(k)?.join(", ");
    if (va === undefined && vb !== undefined) {
      out.push({ name: k, kind: "added", right: vb });
    } else if (va !== undefined && vb === undefined) {
      out.push({ name: k, kind: "removed", left: va });
    } else if (va !== vb) {
      out.push({ name: k, kind: "changed", left: va, right: vb });
    }
  }
  return out;
}
