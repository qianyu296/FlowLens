import test from "node:test";
import assert from "node:assert/strict";
import {
  masked,
  fromHar,
  harEntry,
  curl,
  view,
  matches,
  blank,
} from "../src/traffic.ts";
test("redacts before sharing", () => {
  const r = blank();
  r.row.url = "https://api.test/x?token=secret";
  r.request.headers = [
    ["Authorization", "secret"],
    ["Cookie", "secret"],
  ];
  r.response.text = '{"nested":[{"password":"secret","ok":false}]}';
  r.request.text = "token=secret&foo=1";
  assert.ok(!JSON.stringify(harEntry(r)).includes("secret"));
  assert.ok(!curl(r).includes("secret"));
  assert.ok(r.row.url.includes("secret"));
  assert.match(masked(r).response.text, /false/);
});
test("HAR round trip and malformed input", () => {
  const r = blank();
  r.row.url = "https://api.test/order";
  r.response.text = '{"a":2}';
  r.row.status = 200;
  const [a] = fromHar({ log: { entries: [harEntry(r)] } });
  assert.equal(a.row.status, 200);
  assert.equal(a.response.text, r.response.text);
  assert.throws(() => fromHar({ log: { entries: [{}] } }));
});
test("filter business failures and source", () => {
  const r = blank().row;
  r.url = "https://api.test/a";
  r.status = 200;
  r.business = "失败";
  r.source = "MuMu 1";
  const v = view(r);
  assert.ok(matches(v, "MuMu 1", "api.test", "异常", 1000, "", ""));
  assert.ok(!matches(v, "本机", "", "全部", 1000, "", ""));
});
test("large lists keep IDs and device counts", () => {
  const r = blank().row;
  r.url = "https://api.test/a";
  r.source = "MuMu 1";
  const all = Array.from({ length: 100000 }, (_, id) => view({ ...r, id }));
  assert.equal(
    all.filter((v) => matches(v, "MuMu 1", "", "全部", 1000, "", "")).length,
    100000,
  );
});

test("sensitive parameters hidden in list", () => {
  const r = blank();
  r.row.url = "https://api.test/a?token=secret";
  assert.ok(!view(r.row).path.includes("secret"));
});

test("non-form text and X-Auth do not leak on export", () => {
  const r = blank();
  r.row.url = "https://api.test/a";
  r.request.headers = [["X-Auth", "private-example"]];
  r.request.text = "sample=ok\nAuthorization: Bearer private-example";
  assert.ok(!JSON.stringify(harEntry(r)).includes("private-example"));
  assert.ok(!curl(r).includes("private-example"));
});

test("nested JSON values and independent MuMu identities survive safe export", () => {
  const r = blank();
  r.row.url = "https://api.test/path";
  r.row.source = "MuMu 2";
  r.response.text = JSON.stringify({
    packed: JSON.stringify({ token: "private-example" }),
  });
  const item = harEntry(r);
  assert.ok(!JSON.stringify(item).includes("private-example"));
  assert.equal(
    fromHar({ log: { entries: [item] } })[0].row.source,
    "HAR · MuMu 2",
  );
});
