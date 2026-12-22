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
  isWireGuard,
  wireguard,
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
const wgKey = "A".repeat(43) + "=";
const wgConf = `# provider config
[Interface]
PrivateKey = ${wgKey}
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1, 1.1.1.1, example.com
MTU = 1280
PostUp = echo should-never-run

[Peer]
PublicKey = ${"B".repeat(43)}=
PresharedKey = ${"C".repeat(43)}=
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`;
test("WireGuard .conf converts to a sing-box endpoint", () => {
  assert.equal(isWireGuard(wgConf), true);
  assert.equal(isWireGuard("vless://test@localhost:443"), false);
  assert.equal(wireguard("vless://test@localhost:443"), null);
  const ep = wireguard(wgConf, "My WG");
  assert.equal(ep.type, "wireguard");
  assert.equal(ep.tag, "My WG");
  assert.deepEqual(ep.address, ["10.2.0.2/32", "fd00::2/128"]);
  assert.equal(ep.private_key, wgKey);
  assert.equal(ep.mtu, 1280);
  assert.deepEqual(ep.dns, ["10.2.0.1", "1.1.1.1"]);
  assert.deepEqual(ep.peers, [
    {
      address: "wg.example.com",
      port: 51820,
      public_key: "B".repeat(43) + "=",
      pre_shared_key: "C".repeat(43) + "=",
      allowed_ips: ["0.0.0.0/0", "::/0"],
      persistent_keepalive_interval: 25,
    },
  ]);
  assert.ok(!JSON.stringify(ep).includes("should-never-run"));
  const nodes = unpack(JSON.parse(normalize(wgConf, "My WG")), "src");
  assert.equal(nodes.length, 1);
  assert.equal(nodes[0].endpoint, true);
  assert.equal(nodes[0].name, "My WG");
});
test("WireGuard defaults, IPv6 endpoint and repeated keys", () => {
  const ep = wireguard(`[interface]
privatekey=${wgKey}
address=10.0.0.2
address=fd00::2
[peer]
publickey=${wgKey}
endpoint=[2001:db8::1]:51820
`);
  assert.equal(ep.tag, "2001:db8::1");
  assert.deepEqual(ep.address, ["10.0.0.2/32", "fd00::2/128"]);
  assert.deepEqual(ep.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"]);
  assert.equal(ep.peers[0].port, 51820);
  assert.equal("dns" in ep, false);
  assert.equal("mtu" in ep, false);
});
test("WireGuard rejects incomplete or invalid configs", () => {
  const peer = `[Peer]\nPublicKey=${wgKey}\nEndpoint=wg.example.com:51820\n`;
  const iface = `[Interface]\nPrivateKey=${wgKey}\nAddress=10.0.0.2/32\n`;
  assert.throws(() => wireguard(iface), /missing \[Peer\]/);
  assert.throws(() => wireguard(peer), /missing \[Interface\]/);
  assert.throws(
    () => wireguard(iface.replace(wgKey, "short") + peer),
    /Invalid WireGuard private key/,
  );
  assert.throws(
    () =>
      wireguard(iface + peer.replace("wg.example.com:51820", "wg.example.com")),
    /Invalid WireGuard endpoint/,
  );
  assert.throws(
    () => wireguard(iface + peer + "AllowedIPs=999.0.0.0/0\n"),
    /Invalid WireGuard AllowedIPs/,
  );
  assert.throws(
    () => wireguard(iface.replace("10.0.0.2/32", "10.0.0.2/99") + peer),
    /Invalid WireGuard address/,
  );
  assert.throws(
    () => wireguard(iface + "DNS=example.com\n" + peer),
    /Invalid WireGuard DNS/,
  );
});
test("native WireGuard JSON keeps its DNS list locally", async () => {
  const { nativeWireGuard } = await import("../src/model.ts");
  const ep = wireguard(wgConf, "My WG");
  assert.deepEqual(nativeWireGuard(JSON.stringify({ endpoints: [ep] })), {
    endpoints: [ep],
  });
  assert.deepEqual(nativeWireGuard(JSON.stringify(ep)), { endpoints: [ep] });
  assert.equal(nativeWireGuard('{"type":"vless"}'), null);
  assert.equal(nativeWireGuard('{"type":"wireguard"}'), null);
  assert.equal(nativeWireGuard("not json"), null);
});

test("Aether profile: defaults, validation and stable identity", async () => {
  const {
    aetherDefaults,
    aetherError,
    aetherRaw,
    aetherSettings,
    nativeAether,
  } = await import("../src/model.ts");
  assert.equal(aetherError(aetherDefaults), "");
  const raw = aetherRaw(
    "My WARP",
    { ...aetherDefaults, protocol: "gool", nat64: "NL,GB" },
    "id-1",
  );
  assert.equal(raw.type, "aether");
  assert.equal(raw.tag, "My WARP");
  const nodes = unpack({ outbounds: [raw] }, "src");
  assert.equal(nodes.length, 1);
  assert.equal(nodes[0].name, "My WARP");
  assert.equal(nodes[0].endpoint, false);
  // Editing (rename + settings) keeps the node id, so the selection
  // and favorites survive a save from the pencil form.
  const edited = aetherRaw(
    "Renamed",
    { ...aetherSettings(raw), scan: "turbo" },
    "id-1",
  );
  assert.equal(unpack({ outbounds: [edited] }, "src")[0].id, nodes[0].id);
  assert.equal(aetherSettings(edited).scan, "turbo");
  assert.equal(aetherSettings(edited).nat64, "NL,GB");
  // Exported JSON re-imports locally, never through the core parser.
  assert.deepEqual(nativeAether(JSON.stringify({ outbounds: [raw] })), {
    outbounds: [raw],
  });
  assert.equal(nativeAether('{"type":"vless"}'), null);
  assert.equal(
    nativeAether(JSON.stringify({ ...raw, aether: { protocol: "warp" } })),
    null,
  );
  for (const bad of [
    { protocol: "warp" },
    { scan: "fast" },
    { peer: "example.com:443" },
    { peer: "1.2.3.4:443,5.6.7.8:443" },
    { protocol: "mim", peer: "1.2.3.4:443,1.2.3.4:443" },
    { exitLoc: "IRAN" },
    { nat64: "example.com" },
    { dns: "dns.example" },
    { keepalive: 99999 },
  ])
    assert.notEqual(
      aetherError({ ...aetherDefaults, ...bad }),
      "",
      JSON.stringify(bad),
    );
  assert.equal(
    aetherError({
      ...aetherDefaults,
      protocol: "gool-classic",
      peer: "1.2.3.4:2408,5.6.7.8:2408",
    }),
    "",
  );
});
