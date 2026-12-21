import assert from "node:assert/strict";
import test from "node:test";
import { diffHeaders, diffJson, diffJsonText } from "../src/diff.ts";

test("diffJson distinguishes added, removed, changed, and type_changed", () => {
  const a = {
    id: 1001,
    status: "ok",
    price: 19.5,
    legacy: true,
    items: [{ sku: "A1", qty: 1 }],
  };
  const b = {
    id: "1001",
    status: "paid",
    price: 19.5,
    coupon: "VIP",
    items: [
      { sku: "A1", qty: 2 },
      { sku: "B2", qty: 1 },
    ],
  };
  const diffs = diffJson(a, b);
  const byPath = new Map(diffs.map((d) => [d.path, d]));

  assert.equal(byPath.get("$.id")?.kind, "type_changed");
  assert.equal(byPath.get("$.id")?.leftType, "number");
  assert.equal(byPath.get("$.id")?.rightType, "string");

  assert.equal(byPath.get("$.status")?.kind, "changed");
  assert.equal(byPath.get("$.status")?.left, "ok");
  assert.equal(byPath.get("$.status")?.right, "paid");

  assert.equal(byPath.get("$.legacy")?.kind, "removed");
  assert.equal(byPath.get("$.coupon")?.kind, "added");
  assert.equal(byPath.get("$.items[0].qty")?.kind, "changed");
  assert.equal(byPath.get("$.items[1]")?.kind, "added");
  assert.equal(byPath.has("$.price"), false);
});

test("diffJsonText handles non-JSON gracefully", () => {
  const res = diffJsonText("<html>a</html>", "<html>b</html>");
  assert.equal(res.isJson, false);
  assert.deepEqual(res.diffs, []);
});

test("diffHeaders detects added, removed, and changed headers", () => {
  const diffs = diffHeaders(
    [
      ["Content-Type", "application/json"],
      ["X-Env", "staging"],
      ["X-Old", "1"],
    ],
    [
      ["content-type", "application/json"],
      ["X-Env", "prod"],
      ["X-Trace", "abc"],
    ],
  );
  assert.deepEqual(diffs, [
    { name: "x-env", kind: "changed", left: "staging", right: "prod" },
    { name: "x-old", kind: "removed", left: "1" },
    { name: "x-trace", kind: "added", right: "abc" },
  ]);
});
