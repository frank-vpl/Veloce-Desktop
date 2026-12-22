import test from "node:test";
import assert from "node:assert/strict";
import {
  normalize,
  incoming,
  unpack,
  replaceSource,
  clock,
  flag,
  bytes,
} from "../src/model.ts";
test("private deep link and malformed URL", () => {
  const url = "https://sub.example/path?key=a+b";
  assert.equal(
    incoming("veloce://import?url=" + encodeURIComponent(url)).url,
    url,
  );
  assert.throws(() => incoming("veloce://add?url=1&url=2"));
  assert.throws(() => incoming("https://user:pass@example.org"));
  assert.throws(() => incoming("file:///etc/hosts"));
  assert.equal(incoming("http://example.org").http, true);
});
test("Base64 layers and native endpoint wrapper", () => {
  const raw = "vless://test@localhost:443";
  assert.equal(normalize(btoa(btoa(raw))), raw);
  assert.equal(
    JSON.parse(normalize('{"type":"wireguard"}')).endpoints.length,
    1,
  );
});
test("preserve chained outbounds, endpoint and resolver, deduplicate", () => {
  const one = {
    type: "vless",
    server: "s",
    tag: "One § 0",
    detour: "two",
    domain_resolver: { server: "dn" },
  };
  const cfg = {
    outbounds: [
      one,
      { ...one, tag: "alias" },
      { tag: "two", type: "socks", server: "t", detour: "wg" },
      { tag: "drop", type: "selector" },
    ],
    endpoints: [{ tag: "wg", type: "wireguard" }],
    dns: { servers: [{ tag: "dn", type: "https" }] },
  };
  const list = unpack(cfg, "key");
  assert.equal(list.length, 3);
  assert.equal(list[0].name, "One");
  for (const v of Object.values(list[0].deps)) assert.equal(v.length, 1);
  assert.throws(() => unpack({ outbounds: [{ type: "direct" }] }, "x"));
});
test("refresh never silently switches to another node", () => {
  const next = replaceSource(
    {
      stars: ["a"],
      selected: "a",
      sources: [{ id: "p", nodes: [{ id: "a" }] }],
    },
    { id: "p", nodes: [{ id: "b" }] },
  );
  assert.equal(next.selected, "");
  assert.deepEqual(next.stars, []);
});
test("desktop formatters", () => {
  assert.equal(flag("🇩🇪 Germany"), "de");
  assert.equal(clock(3691), "01:01:31");
  assert.equal(bytes(1024)[1], "KB");
});
