import test from "node:test";
import assert from "node:assert/strict";
import {
  normalize,
  incoming,
  unpack,
  replaceSource,
  normalizeStoredNames,
  selectedSourceId,
  initialEditName,
  editedSourceName,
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
  // A provider '#label' fragment (or a bare trailing '#') is
  // stripped, not rejected; the query survives untouched.
  assert.equal(
    incoming("https://example.org/sub.txt#(Provider.t.me)").url,
    "https://example.org/sub.txt",
  );
  assert.equal(
    incoming("https://example.org/sub.txt#").url,
    "https://example.org/sub.txt",
  );
  assert.equal(
    incoming("https://example.org/sub.txt?x=a+b#name").url,
    "https://example.org/sub.txt?x=a+b",
  );
  assert.equal(
    incoming("veloce://https://example.org/sub.txt#(Provider)").url,
    "https://example.org/sub.txt",
  );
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
test("duplicate names show the original name only, ids stay stable", () => {
  const cfg = {
    outbounds: [
      { type: "vless", server: "a.example", server_port: 443, tag: "Super Tunnel 1 \u00a7 0", uuid: "u1" },
      { type: "vless", server: "b.example", server_port: 443, tag: "Super Tunnel 1 \u00a7 1", uuid: "u2" },
      { type: "vless", server: "c.example", server_port: 443, tag: "Super Tunnel 1", uuid: "u3" },
      { type: "vless", server: "d.example", server_port: 443, tag: "Other", uuid: "u4" },
    ],
  };
  const list = unpack(cfg, "sub");
  // No "(2)"/"(3)" and no core suffix: duplicates are identical.
  assert.deepEqual(list.map((n) => n.name), [
    "Super Tunnel 1",
    "Super Tunnel 1",
    "Super Tunnel 1",
    "Other",
  ]);
  // Refreshing the same subscription reproduces the same ids and
  // names, so the selection and favorites survive.
  const again = unpack(cfg, "sub");
  assert.deepEqual(again.map((n) => n.id), list.map((n) => n.id));
  assert.deepEqual(again.map((n) => n.name), list.map((n) => n.name));
});
test("merge and stored data keep names unnumbered, ids untouched", () => {
  const node = (id, name) => ({ id, name, raw: { type: "vless" }, endpoint: false, deps: {} });
  const store = {
    sources: [
      {
        id: "loc",
        name: "Local",
        url: "",
        local: true,
        updated: 1,
        nodes: [node("a", "Name"), node("b", "Name (2)")],
      },
    ],
    settings: {},
    selected: "b",
    stars: ["a", "b"],
  };
  // Merging another "Name" into the local subscription adds no
  // number, and a leftover duplicate-generated "(2)" next to the
  // plain base name is stripped; ids, selection and stars stay.
  const merged = replaceSource(store, {
    ...store.sources[0],
    nodes: [...store.sources[0].nodes, node("c", "Name")],
  });
  assert.deepEqual(merged.sources[0].nodes.map((n) => n.name), [
    "Name",
    "Name",
    "Name",
  ]);
  assert.deepEqual(merged.sources[0].nodes.map((n) => n.id), ["a", "b", "c"]);
  assert.equal(merged.selected, "b");
  assert.deepEqual(merged.stars, ["a", "b"]);
  // Stored names: a trailing core suffix is stripped and a
  // duplicate-generated "(N)" beside its base name goes too, but a
  // genuinely unique "Unique (2)" (no plain "Unique" beside it)
  // keeps its name.
  const loaded = normalizeStoredNames({
    ...store,
    sources: [
      {
        ...store.sources[0],
        nodes: [
          node("a", "Name \u00a7 2"),
          node("b", "Name"),
          node("c", "Name (2)"),
          node("d", "Name (3)"),
          node("e", "Unique (2)"),
        ],
      },
      {
        id: "solo",
        name: "Solo",
        url: "",
        updated: 1,
        nodes: [node("f", "Solo (2)")],
      },
    ],
  });
  assert.deepEqual(loaded.sources[0].nodes.map((n) => n.name), [
    "Name",
    "Name",
    "Name",
    "Name",
    "Unique (2)",
  ]);
  assert.deepEqual(loaded.sources[1].nodes.map((n) => n.name), ["Solo (2)"]);
  assert.deepEqual(loaded.sources[0].nodes.map((n) => n.id), ["a", "b", "c", "d", "e"]);
  assert.equal(loaded.selected, "b");
});
test("server list opens on the selected config's subscription", () => {
  const node = (id) => ({ id, name: id, raw: { type: "vless" }, endpoint: false, deps: {} });
  const store = {
    sources: [
      { id: "sub-a", name: "A", url: "https://a.example", updated: 1, nodes: [node("a1")] },
      { id: "sub-b", name: "B", url: "https://b.example", updated: 1, nodes: [node("b1"), node("b2")] },
      { id: "loc", name: "Local", url: "", local: true, updated: 1, nodes: [node("l1")] },
      { id: "manual", name: "Manual", url: "", updated: 1, nodes: [node("m1")] },
    ],
    settings: {},
    selected: "b2",
    stars: [],
  };
  assert.equal(selectedSourceId(store), "sub-b");
  // A local/manual selection lands on its own group.
  assert.equal(selectedSourceId({ ...store, selected: "l1" }), "loc");
  assert.equal(selectedSourceId({ ...store, selected: "m1" }), "manual");
  // No selection (or a stale one) falls back to all profiles.
  assert.equal(selectedSourceId({ ...store, selected: "" }), "");
  assert.equal(selectedSourceId({ ...store, selected: "gone" }), "");
});
test("edit form starts with the config name, not the subscription name", () => {
  const node = (id, name) => ({ id, name, raw: { type: "aether" }, endpoint: false, deps: {} });
  const local = {
    id: "loc",
    name: "My Group",
    url: "",
    local: true,
    updated: 1,
    nodes: [node("a1", "My Aether"), node("v1", "Other")],
  };
  // Aether/Psiphon/Tor/manual/VPN edits all start from the saved
  // config name; the group name must never appear in the field.
  assert.equal(initialEditName(local.nodes[0], local), "My Aether");
  // Editing a whole subscription/profile (no single config) still
  // starts from the source name, and adding starts empty.
  assert.equal(initialEditName(undefined, local), "My Group");
  assert.equal(initialEditName(undefined, undefined), "");
  // Saving one config keeps a local subscription's name even when
  // it holds a single config, and keeps any multi-config source
  // name; only a standalone single-config profile mirrors it.
  const soloLocal = { ...local, nodes: [local.nodes[0]] };
  assert.equal(editedSourceName(soloLocal, "Renamed"), "My Group");
  assert.equal(editedSourceName(local, "Renamed"), "My Group");
  const standalone = { ...soloLocal, local: undefined, name: "My Aether" };
  assert.equal(editedSourceName(standalone, "Renamed"), "Renamed");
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
const awgConf = `# Name = Germany AWG
[Interface]
PrivateKey = ${wgKey}
Address = 10.8.0.2/32
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 12
H1 = 100000-100500
H2 = 200000-200500
H3 = 300000-300500
H4 = 400000-400500
I1 = <b 0xc0ffee><r 24><t>
HeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
ContentPaddingAddition = 0-16
RekeyAfterTime = 100-120
RandomTrailers = on
DisableCookies = true

[Peer]
PublicKey = ${"B".repeat(43)}=
PresharedKey = ${"C".repeat(43)}=
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25-35
`;
test("AmneziaWG .conf converts to an awg endpoint, plain stays WireGuard", async () => {
  const { isAmneziaWG, detectFormat } = await import("../src/model.ts");
  assert.equal(isAmneziaWG(awgConf), true);
  assert.equal(isAmneziaWG(wgConf), false);
  assert.equal(detectFormat(awgConf), "amneziawg");
  const ep = wireguard(awgConf);
  assert.equal(ep.type, "awg");
  assert.equal(ep.tag, "Germany AWG");
  assert.deepEqual(ep.dns, ["1.1.1.1"]);
  assert.equal(ep.awg.jc, 4);
  assert.equal(ep.awg.jmin, 40);
  assert.equal(ep.awg.jmax, 70);
  assert.equal(ep.awg.s1, 15);
  assert.equal(ep.awg.s4, 12);
  assert.equal(ep.awg.h1, "100000-100500");
  assert.equal(ep.awg.h4, "400000-400500");
  assert.equal(ep.awg.i1, "<b 0xc0ffee><r 24><t>");
  // Base64 in the file, 64 hex digits for the core.
  assert.equal(
    ep.awg.header_protection_key,
    "0202020202020202020202020202020202020202020202020202020202020202",
  );
  assert.equal(ep.awg.content_padding_addition, "0-16");
  assert.equal(ep.awg.rekey_after_time, "100-120");
  assert.equal(ep.awg.random_trailers, true);
  assert.equal(ep.awg.disable_cookies, true);
  // The awg endpoint spells it preshared_key, not pre_shared_key.
  assert.equal(ep.peers[0].preshared_key, "C".repeat(43) + "=");
  assert.equal("pre_shared_key" in ep.peers[0], false);
  // Keepalive range: the core takes a fixed interval (lower bound).
  assert.equal(ep.peers[0].persistent_keepalive_interval, 25);
  const nodes = unpack(JSON.parse(normalize(awgConf)), "src");
  assert.equal(nodes.length, 1);
  assert.equal(nodes[0].endpoint, true);
  assert.equal(nodes[0].name, "Germany AWG");
  // A plain WireGuard file never gains an awg block.
  const plain = wireguard(wgConf, "My WG");
  assert.equal(plain.type, "wireguard");
  assert.equal("awg" in plain, false);
});
test("AmneziaWG [Device] section and bad values", () => {
  const device = awgConf
    .replace("Jc = 4\n", "")
    .replace("[Peer]", "[Device]\nJc = 4\n\n[Peer]");
  const ep = wireguard(device, "Dev");
  assert.equal(ep.type, "awg");
  assert.equal(ep.awg.jc, 4);
  for (const bad of [
    awgConf.replace("Jc = 4", "Jc = many"),
    awgConf.replace("Jmax = 70", "Jmax = 10"),
    awgConf.replace("H2 = 200000-200500", "H2 = 100400-100900"),
    awgConf.replace("RandomTrailers = on", "RandomTrailers = maybe"),
    awgConf.replace(
      `HeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=`,
      "HeaderProtectionKey = short",
    ),
  ])
    assert.throws(() => wireguard(bad), /Invalid WireGuard configuration/);
});
test("native WireGuard JSON keeps its DNS list locally", async () => {
  const { nativeWireGuard } = await import("../src/model.ts");
  const ep = wireguard(wgConf, "My WG");
  assert.deepEqual(nativeWireGuard(JSON.stringify({ endpoints: [ep] })), {
    endpoints: [ep],
  });
  assert.deepEqual(nativeWireGuard(JSON.stringify(ep)), { endpoints: [ep] });
  const awg = wireguard(awgConf);
  assert.deepEqual(nativeWireGuard(JSON.stringify({ endpoints: [awg] })), {
    endpoints: [awg],
  });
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

test("OpenVPN .ovpn converts to a sing-box endpoint", async () => {
  const { isOpenVPN, openvpn, detectFormat } = await import("../src/model.ts");
  const ovpn = `client
dev tun
proto udp
remote vpn.example.com 1194
remote backup.example.com 443 tcp
auth-user-pass
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
key-direction 1
dhcp-option DNS 10.8.0.1
up /etc/openvpn/evil.sh
<ca>
-----BEGIN CERTIFICATE-----
CA-DATA
-----END CERTIFICATE-----
</ca>
<cert>
CERT-DATA
</cert>
<key>
KEY-DATA
</key>
<tls-auth>
TA-DATA
</tls-auth>
<auth-user-pass>
alice
wonderland
</auth-user-pass>
`;
  assert.equal(isOpenVPN(ovpn), true);
  assert.equal(detectFormat(ovpn), "openvpn");
  assert.equal(openvpn("vless://test@localhost:443"), null);
  const ep = openvpn(ovpn, "My OVPN");
  assert.equal(ep.type, "openvpn-client");
  assert.equal(ep.tag, "My OVPN");
  assert.equal(ep.server, "vpn.example.com");
  assert.equal(ep.server_port, 1194);
  assert.equal(ep.network, "udp");
  assert.equal(ep.servers.length, 2);
  assert.equal(ep.username, "alice");
  assert.equal(ep.password, "wonderland");
  assert.equal(ep.cipher, undefined);
  assert.equal(ep.data_ciphers_fallback, "AES-256-GCM");
  assert.deepEqual(ep.data_ciphers, ["AES-256-GCM", "AES-128-GCM"]);
  assert.deepEqual(ep.dns, ["10.8.0.1"]);
  assert.ok(ep.tls.certificate.includes("CA-DATA"));
  assert.equal(ep.tls.client_certificate, "CERT-DATA");
  assert.equal(ep.tls.client_key, "KEY-DATA");
  assert.deepEqual(ep.tls.control_wrap, {
    type: "tls_auth",
    key: "TA-DATA",
    direction: "client",
  });
  assert.ok(!JSON.stringify(ep).includes("evil.sh"));
  const nodes = unpack(JSON.parse(normalize(ovpn, "My OVPN")), "src");
  assert.equal(nodes[0].endpoint, true);
  assert.throws(
    () => openvpn("client\ndev tap\nremote vpn.example.com\n"),
    /TAP mode is not supported/,
  );
  // Without a remote line it is not sniffed as OpenVPN at all; the
  // VPN tab reports that as an invalid .ovpn instead.
  assert.equal(openvpn("client\ndev tun\nauth-user-pass\n"), null);
  // Windscribe-style provider file: reneg-sec far past a day and the
  // legacy ncp-ciphers name must import, not error or drop ciphers.
  const ws = openvpn(
    "client\ndev tun\nproto udp\nremote vpn.example.com 443\nauth-user-pass\nreneg-sec 432000\ncipher AES-256-GCM\nncp-ciphers AES-256-GCM:AES-256-CBC:AES-128-GCM\nauth SHA512\nkey-direction 1\n<ca>\nCA-DATA\n</ca>\n<tls-auth>\nTA-DATA\n</tls-auth>\n",
    "Windscribe",
  );
  assert.equal(ws.renegotiate_interval, "432000s");
  assert.deepEqual(ws.data_ciphers, [
    "AES-256-GCM",
    "AES-256-CBC",
    "AES-128-GCM",
  ]);
  assert.equal(ws.data_ciphers_fallback, "AES-256-GCM");
  const noReneg = openvpn(
    "client\ndev tun\nremote vpn.example.com 1194\nreneg-sec 0\n<ca>\nCA-DATA\n</ca>\n",
    "NoReneg",
  );
  assert.equal(noReneg.renegotiate_disabled, true);
  assert.equal(noReneg.renegotiate_interval, undefined);
});

test("auth-user-pass .ovpn without credentials imports and asks at connect", async () => {
  const {
    openvpn,
    profileError,
    openvpnNeedsCredentials,
    openvpnCredentialTarget,
    withOpenVPNCredentials,
    nativeOpenVPN,
  } = await import("../src/model.ts");
  // Dummy values only, mirroring a provider file's structure: bare
  // auth-user-pass, no client certificate, inline CA + tls-crypt.
  for (const proto of ["udp", "tcp"]) {
    const ovpn = `client
dev tun
proto ${proto}
remote vpn.example.com 1194
resolv-retry infinite
nobind
persist-key
persist-tun
${proto === "udp" ? "explicit-exit-notify 3\n" : ""}remote-cert-tls server
auth-user-pass
setenv CLIENT_CERT 0
setenv opt block-outside-dns
cipher AES-256-CBC
auth SHA256
verb 3
<ca>
-----BEGIN CERTIFICATE-----
DUMMY-CA
-----END CERTIFICATE-----
</ca>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
DUMMY-KEY
-----END OpenVPN Static key V1-----
</tls-crypt>
`;
    const ep = openvpn(ovpn, "dummy");
    assert.equal(ep.type, "openvpn-client");
    assert.equal(ep.network, proto);
    assert.equal(ep.auth_user_pass, true);
    assert.equal(ep.username, undefined);
    assert.equal(ep.password, undefined);
    assert.equal(ep.tls.control_wrap.type, "tls_crypt");
    // Import/edit validation must not reject the missing
    // credentials; they are asked for when connecting.
    assert.equal(profileError(ep), "");
    assert.equal(openvpnNeedsCredentials(ep), true);
    const filled = withOpenVPNCredentials(ep, "alice", "wonderland");
    assert.equal(filled.username, "alice");
    assert.equal(openvpnNeedsCredentials(filled), false);
    // The edited endpoint JSON round-trips locally, keeping the
    // app-only flag instead of going through the core parser.
    const native = nativeOpenVPN(JSON.stringify(filled));
    assert.equal(native.endpoints[0].auth_user_pass, true);
    assert.equal(native.endpoints[0].username, "alice");
  }
  // Inline credentials need no prompt, and neither does a
  // certificate-only profile.
  assert.equal(
    openvpnNeedsCredentials({
      type: "openvpn-client",
      auth_user_pass: true,
      username: "alice",
      password: "wonderland",
    }),
    false,
  );
  assert.equal(
    openvpnNeedsCredentials({
      type: "openvpn-client",
      tls: { client_certificate: "CERT", client_key: "KEY" },
    }),
    false,
  );
  // A profile imported before the flag existed (no credentials, no
  // client certificate) still prompts instead of failing to connect.
  assert.equal(
    openvpnNeedsCredentials({
      type: "openvpn-client",
      tls: { certificate: "CA" },
    }),
    true,
  );
  // The server embedded in a Psiphon chain profile is found too.
  const chained = {
    type: "psiphon",
    psiphon: {
      server: { type: "openvpn-client", auth_user_pass: true },
    },
  };
  assert.equal(openvpnCredentialTarget(chained), chained.psiphon.server);
  assert.equal(
    withOpenVPNCredentials(chained, "alice", "wonderland").psiphon.server
      .username,
    "alice",
  );
});
test("SIP008 and content sniffing ignore file extensions", async () => {
  const { sip008, detectFormat } = await import("../src/model.ts");
  const sip = JSON.stringify({
    version: 1,
    servers: [
      {
        id: "1",
        remarks: "SS008",
        server: "ss.example.com",
        server_port: 8388,
        password: "secret1",
        method: "aes-256-gcm",
        plugin: "obfs-local",
        plugin_opts: "obfs=http",
      },
    ],
  });
  assert.equal(detectFormat(sip), "sip008");
  const out = sip008(sip).outbounds[0];
  assert.equal(out.type, "shadowsocks");
  assert.equal(out.tag, "SS008");
  assert.equal(out.plugin_opts, "obfs=http");
  assert.equal(sip008('{"type":"vless"}'), null);
  assert.equal(
    detectFormat("proxies:\n  - {name: A, type: ss, server: s, port: 1}\n"),
    "clash",
  );
  assert.equal(detectFormat('{"proxies":[]}'), "clash");
  assert.equal(detectFormat('{"outbounds":[]}'), "json");
  assert.equal(detectFormat(wgConf), "wireguard");
  assert.equal(detectFormat(btoa(wgConf)), "wireguard");
  assert.equal(detectFormat("vless://test@localhost:443"), "links");
  // Base64-wrapped .ovpn still converts locally.
  const wrapped = btoa("client\ndev tun\nremote vpn.example.com 1194\n");
  assert.equal(
    JSON.parse(normalize(wrapped)).endpoints[0].type,
    "openvpn-client",
  );
});
test("local subscription sources survive replaceSource", () => {
  const local = { id: "loc", name: "Mine", url: "", local: true, nodes: [] };
  const store = replaceSource(
    { sources: [], settings: {}, stars: [], selected: "" },
    local,
  );
  assert.equal(store.sources[0].local, true);
  assert.equal(store.sources[0].nodes.length, 0);
  const withNode = replaceSource(store, {
    ...local,
    nodes: [{ id: "loc-a-0" }],
  });
  assert.equal(withNode.sources[0].nodes.length, 1);
});
test("manual WireGuard form builds an endpoint and validates", async () => {
  const { wireguardManual, wireguardFields, profileError } =
    await import("../src/model.ts");
  const built = wireguardManual({
    tag: "Manual WG",
    privateKey: wgKey,
    address: "10.2.0.2/32",
    dns: "10.2.0.1",
    mtu: "1280",
    publicKey: "B".repeat(43) + "=",
    presharedKey: "",
    endpointHost: "wg.example.com",
    endpointPort: "51820",
    allowedIps: "",
    keepalive: "25",
  });
  assert.equal(built.error, "");
  assert.equal(built.raw.type, "wireguard");
  assert.deepEqual(built.raw.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"]);
  assert.equal(built.raw.peers[0].persistent_keepalive_interval, 25);
  assert.deepEqual(built.raw.dns, ["10.2.0.1"]);
  // Round trip: editing prefills the same fields.
  const fields = wireguardFields(built.raw);
  assert.equal(fields.endpointHost, "wg.example.com");
  assert.equal(fields.privateKey, wgKey);
  assert.equal(
    wireguardManual({ ...fields, privateKey: "short" }).error,
    "Invalid WireGuard private key",
  );
  assert.equal(profileError(built.raw), "");
  assert.equal(
    profileError({ type: "openconnect", username: "u" }),
    "Missing server",
  );
  assert.equal(
    profileError({ type: "ikev2-client", server: "ike.example.com" }),
    "",
  );
  assert.equal(
    profileError({ type: "ikev2-client", server: "v", server_port: 0 }),
    "Invalid server port",
  );
});
test("editing VLESS and WireGuard keeps id, selection and favorite", async () => {
  const { wireguardManual } = await import("../src/model.ts");
  const vless = {
    type: "vless",
    tag: "V1",
    server: "v.example.com",
    server_port: 443,
    uuid: "00000000-0000-4000-8000-000000000000",
    tls: { enabled: true, server_name: "v.example.com" },
  };
  const wg = wireguardManual({
    tag: "WG1",
    privateKey: wgKey,
    address: "10.2.0.2/32",
    dns: "",
    mtu: "",
    publicKey: "B".repeat(43) + "=",
    presharedKey: "",
    endpointHost: "wg.example.com",
    endpointPort: "51820",
    allowedIps: "",
    keepalive: "",
  }).raw;
  const source = {
    id: "loc",
    name: "Mine",
    url: "",
    local: true,
    updated: 1,
    nodes: unpack({ outbounds: [vless], endpoints: [wg] }, "loc"),
  };
  const [vNode, wgNode] = source.nodes;
  assert.equal(vNode.raw.type, "vless");
  assert.equal(wgNode.endpoint, true);
  // Simulate the pencil edit: change server/port, replace the node
  // in its local subscription with the id forced to the old one.
  const editedVless = {
    ...unpack(
      {
        outbounds: [{ ...vless, server: "new.example.com", server_port: 8443 }],
      },
      "loc",
    )[0],
    id: vNode.id,
  };
  const editedWg = {
    ...unpack(
      {
        endpoints: [
          {
            ...wg,
            peers: [
              { ...wg.peers[0], address: "wg2.example.com", port: 51821 },
            ],
          },
        ],
      },
      "loc",
    )[0],
    id: wgNode.id,
  };
  const store = replaceSource(
    {
      sources: [source],
      settings: {},
      selected: vNode.id,
      stars: [vNode.id, wgNode.id],
    },
    { ...source, nodes: [editedVless, editedWg] },
  );
  assert.equal(store.selected, vNode.id);
  assert.deepEqual(store.stars, [vNode.id, wgNode.id]);
  assert.equal(store.sources[0].local, true);
  assert.equal(store.sources[0].nodes[0].raw.server, "new.example.com");
  assert.equal(
    store.sources[0].nodes[1].raw.peers[0].address,
    "wg2.example.com",
  );
});
test("Psiphon modes, validation and stable identity", async () => {
  const {
    psiphonError,
    psiphonRaw,
    psiphonSettings,
    nativePsiphon,
    psiphonRegions,
    aetherDefaults,
  } = await import("../src/model.ts");
  // The exit-region select box: unique ISO codes, no Automatic
  // entry (that is the empty value), names for localization.
  const codes = psiphonRegions.map(([code]) => code);
  assert.equal(new Set(codes).size, codes.length);
  assert.ok(codes.every((code) => /^[A-Z]{2}$/.test(code)));
  assert.ok(psiphonRegions.every(([, name]) => name));
  for (const code of ["DE", "NL", "GB", "US", "CA", "JP", "SG", "AU"])
    assert.ok(codes.includes(code), code);
  const base = {
    mode: "alone",
    region: "de",
    serverLink: "",
    server: null,
    aether: aetherDefaults,
  };
  assert.equal(psiphonError(base), "");
  assert.equal(
    psiphonError({ ...base, region: "DEU" }),
    "Invalid Psiphon region",
  );
  assert.equal(
    psiphonError({ ...base, mode: "server-after" }),
    "Choose a server or paste its link or config for this Psiphon chain mode",
  );
  // Any sing-box protocol chains with Psiphon, not only VLESS.
  for (const server of [
    { type: "vless", server: "v.example.com", server_port: 443, uuid: "u" },
    {
      type: "trojan",
      server: "t.example.com",
      server_port: 443,
      password: "p",
    },
    {
      type: "shadowsocks",
      server: "s.example.com",
      server_port: 8388,
      method: "aes-256-gcm",
      password: "p",
    },
    {
      type: "wireguard",
      address: ["10.0.0.2/32"],
      private_key: "k",
      peers: [],
    },
    {
      type: "openconnect",
      server: "oc.example.com",
      username: "u",
      password: "p",
    },
  ]) {
    assert.equal(
      psiphonError({ ...base, mode: "server-after", server }),
      "",
      server.type,
    );
    assert.equal(
      psiphonError({ ...base, mode: "after-server", server }),
      "",
      server.type,
    );
  }
  // Aether/Psiphon themselves are not chainable servers.
  assert.notEqual(
    psiphonError({ ...base, mode: "after-server", server: { type: "aether" } }),
    "",
  );
  // Legacy VLESS-specific profile shape still loads.
  const legacy = psiphonSettings({
    type: "psiphon",
    psiphon: {
      mode: "after-vless",
      vlessLink: "vless://x",
      vless: { type: "vless", server: "v.example.com" },
    },
  });
  assert.equal(legacy.mode, "after-server");
  assert.equal(legacy.server.type, "vless");
  assert.equal(psiphonError(legacy), "");
  assert.match(
    psiphonError({
      ...base,
      mode: "aether-after",
      aether: { ...aetherDefaults, protocol: "wg" },
    }),
    /cannot ride Psiphon/,
  );
  // Tor chains in both directions, with Tor hop settings kept.
  for (const mode of ["tor-after", "after-tor"]) {
    const settings = { ...base, mode, torExitCountry: "nl", torBridges: "" };
    assert.equal(psiphonError(settings), "", mode);
    const torRaw = psiphonRaw("Chain", settings, "id-9");
    assert.equal(torRaw.psiphon.mode, mode);
    assert.equal(torRaw.psiphon.torExitCountry, "NL");
    assert.equal(psiphonSettings(torRaw).mode, mode);
    assert.deepEqual(nativePsiphon(JSON.stringify(torRaw)), { outbounds: [torRaw] });
  }
  assert.match(
    psiphonError({ ...base, mode: "tor-after", torExitCountry: "NLD" }),
    /Tor exit country/,
  );
  assert.match(
    psiphonError({ ...base, mode: "after-tor", torBridges: "not a bridge" }),
    /bridge/,
  );
  const raw = psiphonRaw("Chain", { ...base, mode: "after-aether" }, "id-9");
  assert.equal(raw.psiphon.region, "DE");
  const nodes = unpack({ outbounds: [raw] }, "src");
  assert.equal(nodes[0].raw.type, "psiphon");
  const edited = psiphonRaw("Renamed", psiphonSettings(raw), "id-9");
  assert.equal(unpack({ outbounds: [edited] }, "src")[0].id, nodes[0].id);
  assert.deepEqual(nativePsiphon(JSON.stringify(raw)), { outbounds: [raw] });
  assert.equal(nativePsiphon('{"type":"vless"}'), null);
});

import {
  profileError,
  torError,
  torBridgeUrl,
  validBridgeLine,
  extractBridges,
  mergeBridges,
  torRaw,
  torSettings,
  nativeTor,
  readRules,
  blankRule,
  ruleError,
  coreRule,
  lanError,
  lanLink,
  parseIpWho,
  parseFreeIpApi,
  exitRetryDelays,
  ensureExitLocation,
  clearExitLocation,
  exitSnapshot,
  resetSettings,
  defaults,
  normalizeSettings,
  statusIconMode,
  DEFAULT_TEST_URL,
  proxyPortError,
} from "../src/model.ts";
test("SSTP, MASQUE and Tailscale manual validation", () => {
  assert.equal(
    profileError({ type: "sstp-client", server: "s.example.com", server_port: 443, auth_methods: ["mschapv2"] }),
    "",
  );
  assert.equal(profileError({ type: "sstp-client" }), "Missing server");
  assert.match(
    profileError({ type: "sstp-client", server: "s.example.com", auth_methods: ["bogus"] }),
    /SSTP/,
  );
  assert.equal(
    profileError({ type: "masque-client", server: "m.example.com", version: 3, path: "/.well-known/masque/ip", address: ["10.0.0.2/32"] }),
    "",
  );
  assert.match(profileError({ type: "masque-client", server: "m.example.com", version: 9 }), /MASQUE/);
  assert.match(profileError({ type: "masque-client", server: "m.example.com", path: "x" }), /MASQUE/);
  assert.equal(
    profileError({ type: "tailscale", auth_key: "tskey-x", hostname: "veloce", advertise_routes: ["192.168.1.0/24"] }),
    "",
  );
  assert.match(profileError({ type: "tailscale", control_url: "ftp://x" }), /Tailscale/);
  assert.match(profileError({ type: "tailscale", advertise_routes: ["999.0.0.0/24"] }), /Tailscale/);
});
test("Tor modes, validation and stable identity", () => {
  const server = { type: "trojan", tag: "T", server: "t.example.com", server_port: 443 };
  for (const mode of [
    "alone",
    "server-after",
    "tor-after",
    "tor-aether",
    "aether-after",
    "psiphon-after",
    "tor-after-psiphon",
  ]) {
    const settings = {
      ...torSettings({}),
      mode,
      server,
      exitCountry: "de",
      psiphonRegion: "nl",
    };
    assert.equal(torError(settings), "", mode);
    const raw = torRaw("My Tor", settings, "tor-1");
    assert.equal(raw.tor.exitCountry, "DE");
    assert.equal(raw.tor.mode, mode);
    assert.equal(raw.tor.psiphonRegion, "NL");
    assert.equal(torSettings(raw).mode, mode);
    const nodes = unpack({ outbounds: [raw] }, "src");
    assert.equal(nodes[0].raw.type, "tor");
    // Renaming keeps identity via tor_id.
    const renamed = unpack({ outbounds: [torRaw("Other", settings, "tor-1")] }, "src");
    assert.equal(renamed[0].id, nodes[0].id);
  }
  assert.match(torError({ ...torSettings({}), mode: "server-after" }), /other hop/);
  assert.match(
    torError({ ...torSettings({}), mode: "psiphon-after", psiphonRegion: "NLD" }),
    /Psiphon region/,
  );
  // Aether after Tor cannot ride Tor over WireGuard.
  assert.match(
    torError({
      ...torSettings({}),
      mode: "aether-after",
      aether: { ...torSettings({}).aether, protocol: "wg" },
    }),
    /MASQUE/,
  );
  assert.match(torError({ ...torSettings({}), exitCountry: "DEU" }), /exit country/);
  assert.match(torError({ ...torSettings({}), bridges: "not a bridge" }), /bridge/);
  assert.equal(
    torError({ ...torSettings({}), bridges: "203.0.113.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01" }),
    "",
  );
  const native = nativeTor(JSON.stringify(torRaw("Tor", torSettings({}), "x")));
  assert.equal(native.outbounds[0].type, "tor");
  assert.equal(nativeTor('{"type":"tor","tag":"plain"}'), null);
});
test("custom routing rules validate and build core rules", () => {
  const rule = {
    ...blankRule("1"),
    action: "direct",
    domainSuffixes: ".example.com, bank.example",
    ipCidrs: "203.0.113.0/24, 198.51.100.7",
    ports: "443, 8000:9000",
    processNames: "firefox.exe",
    network: "tcp",
  };
  assert.equal(ruleError(rule), "");
  const core = coreRule(rule);
  assert.deepEqual(core.domain_suffix, ["example.com", "bank.example"]);
  assert.deepEqual(core.ip_cidr, ["203.0.113.0/24", "198.51.100.7/32"]);
  assert.deepEqual(core.port, [443]);
  assert.deepEqual(core.port_range, ["8000:9000"]);
  assert.deepEqual(core.process_name, ["firefox.exe"]);
  assert.equal(core.outbound, "v-direct");
  assert.equal(coreRule({ ...rule, action: "block" }).action, "reject");
  assert.equal(coreRule({ ...rule, action: "proxy" }).outbound, "v-selected");
  assert.match(ruleError(blankRule("2")), /at least one condition/);
  assert.match(ruleError({ ...rule, ipCidrs: "999.0.0.0/24" }), /CIDR/);
  assert.match(ruleError({ ...rule, ports: "9000:8000" }), /port/);
  assert.equal(readRules([rule, { action: "bogus" }])[1].action, "proxy");
  assert.deepEqual(readRules("nope"), []);
});
test("LAN sharing validation and links", () => {
  const base = { ...defaults, share: true, lanPort: 2080, password: "12345678" };
  assert.equal(lanError(base), "");
  assert.equal(lanLink(base, "192.168.1.5"), "socks5://veloce:12345678@192.168.1.5:2080");
  assert.equal(
    lanLink({ ...base, lanProtocol: "http", lanAuth: false }, "192.168.1.5"),
    "http://192.168.1.5:2080",
  );
  assert.match(lanError({ ...base, lanProtocol: "udp" }), /protocol/);
  assert.match(lanError({ ...base, lanPort: 80 }), /1024/);
  assert.match(lanError({ ...base, password: "short" }), /password/);
  assert.equal(lanError({ ...base, lanAuth: false, password: "" }), "");
});
test("exit location parsing and retry schedule", () => {
  assert.deepEqual(exitRetryDelays, [2000, 2000, 2000, 2000, 2000]);
  const who = parseIpWho({ success: true, ip: "203.0.113.7", country: "Germany", country_code: "de", city: "Frankfurt", region: "Hesse" });
  assert.equal(who.countryCode, "DE");
  assert.equal(parseIpWho({ success: false, country_code: "DE" }), null);
  const free = parseFreeIpApi({ ipAddress: "198.51.100.3", countryName: "Netherlands", countryCode: "NL", cityName: "Amsterdam", regionName: "North Holland" });
  assert.equal(free.countryCode, "NL");
  assert.equal(parseFreeIpApi({ countryCode: "" }), null);
});
test("exit location persists per connection, no refetch on remount/refocus", async () => {
  const tick = () => new Promise((r) => setTimeout(r, 15));
  const de = { ip: "203.0.113.7", country: "Germany", countryCode: "DE", city: "Frankfurt", region: "" };
  let calls = 0;
  const fetchDe = async () => { calls++; return de; };
  clearExitLocation();
  ensureExitLocation("1:a", fetchDe, [0, 0, 0]);
  await tick();
  assert.equal(calls, 1);
  assert.equal(exitSnapshot().location.countryCode, "DE");
  // Tab switch / server list / focus regain / remount re-ensure
  // with the same identity: no clear, no refetch.
  ensureExitLocation("1:a", fetchDe, [0, 0, 0]);
  ensureExitLocation("1:a", fetchDe, [0, 0, 0]);
  await tick();
  assert.equal(calls, 1);
  assert.equal(exitSnapshot().location.countryCode, "DE");
  // Disconnect clears; reconnecting (new sequence, same server)
  // looks up again.
  clearExitLocation();
  assert.equal(exitSnapshot(), null);
  ensureExitLocation("2:a", fetchDe, [0, 0, 0]);
  await tick();
  assert.equal(calls, 2);
  clearExitLocation();
});
test("exit location: confirmation re-lookup replaces a stale first answer", async () => {
  const tick = () => new Promise((r) => setTimeout(r, 15));
  const berlin = { ip: "", country: "Germany", countryCode: "DE", city: "Berlin", region: "", latitude: 52.52, longitude: 13.405 };
  const kyiv = { ip: "", country: "Ukraine", countryCode: "UA", city: "Kyiv", region: "", latitude: 50.45, longitude: 30.52 };
  let calls = 0;
  clearExitLocation();
  ensureExitLocation("9:ua", async () => (++calls === 1 ? berlin : kyiv), [0], 0);
  await tick();
  await tick();
  assert.equal(calls, 2);
  assert.equal(exitSnapshot().location.countryCode, "UA");
  clearExitLocation();
});
test("exit location: stale result discarded, failure settles to globe", async () => {
  const tick = () => new Promise((r) => setTimeout(r, 15));
  const de = { ip: "", country: "Germany", countryCode: "DE", city: "", region: "" };
  const nl = { ip: "", country: "Netherlands", countryCode: "NL", city: "", region: "" };
  let release;
  const slow = () => new Promise((r) => { release = () => r(de); });
  clearExitLocation();
  ensureExitLocation("1:a", slow, [0]);
  await tick();
  // Switch server while the first lookup is in flight.
  ensureExitLocation("2:b", async () => nl, [0]);
  await tick();
  assert.equal(exitSnapshot().location.countryCode, "NL");
  release();
  await tick();
  assert.equal(exitSnapshot().location.countryCode, "NL");
  // All tries fail: settles (globe) and does not refetch for the
  // same connection, however often the UI re-ensures.
  let calls = 0;
  const fail = async () => { calls++; return null; };
  ensureExitLocation("3:c", fail, [0, 0, 0]);
  // Windows timer granularity (~15.6ms) makes three chained
  // zero-delay retries take longer than one tick; wait for settle.
  for (let i = 0; i < 100 && !exitSnapshot()?.settled; i++) await tick();
  assert.equal(calls, 3);
  assert.equal(exitSnapshot().settled, true);
  assert.equal(exitSnapshot().location, null);
  ensureExitLocation("3:c", fail, [0, 0, 0]);
  await tick();
  assert.equal(calls, 3);
  clearExitLocation();
});
test("proxy mode defaults and reset keeps language only", () => {
  assert.equal(defaults.mode, "tun");
  assert.equal(proxyPortError(defaults), "");
  assert.match(proxyPortError({ proxyPort: 80 }), /Proxy port/);
  const reset = resetSettings({ ...defaults, lang: "fa", mode: "proxy", proxyPort: 9999, customRules: [{ id: "1" }], share: true });
  assert.equal(reset.lang, "fa");
  assert.equal(reset.mode, "tun");
  assert.equal(reset.proxyPort, defaults.proxyPort);
  assert.deepEqual(reset.customRules, []);
  assert.equal(reset.share, false);
});

test("delay-test URL default matches Android and migrates legacy", () => {
  assert.equal(
    DEFAULT_TEST_URL,
    "http://captive.apple.com/hotspot-detect.html",
  );
  assert.equal(defaults.target, DEFAULT_TEST_URL);
  // Stored old default migrates; custom URL and other settings stay.
  const migrated = normalizeSettings({
    target: "https://www.gstatic.com/generate_204",
    mode: "proxy",
  });
  assert.equal(migrated.target, DEFAULT_TEST_URL);
  assert.equal(migrated.mode, "proxy");
  assert.equal(
    normalizeSettings({ target: "https://example.org/ping" }).target,
    "https://example.org/ping",
  );
  assert.equal(normalizeSettings(undefined).target, DEFAULT_TEST_URL);
  assert.equal(normalizeSettings({}).target, DEFAULT_TEST_URL);
  assert.equal(
    resetSettings({ lang: "fa" }).target,
    DEFAULT_TEST_URL,
  );
});

test("Warm delay is the default and migrates like Android", () => {
  assert.equal(defaults.warm, true);
  assert.equal(normalizeSettings(undefined).warm, true);
  assert.equal(normalizeSettings({}).warm, true);
  // Settings saved before Warm was the default migrate once.
  assert.equal(normalizeSettings({ warm: false }).warm, true);
  // An explicit Cold choice after migration is kept.
  assert.equal(
    normalizeSettings({ warm: false, warmV2: true }).warm,
    false,
  );
  assert.equal(resetSettings({ lang: "fa" }).warm, true);
});

test("WebRTC route defaults to proxy and persists", () => {
  assert.equal(defaults.webrtc, "proxy");
  // Stored settings from before the option existed get the default.
  assert.equal(normalizeSettings({}).webrtc, "proxy");
  assert.equal(normalizeSettings(undefined).webrtc, "proxy");
  assert.equal(normalizeSettings({ webrtc: "bogus" }).webrtc, "proxy");
  // A chosen value survives load and is not reset by other keys.
  for (const mode of ["proxy", "direct", "block"]) {
    assert.equal(normalizeSettings({ webrtc: mode }).webrtc, mode);
  }
  assert.equal(resetSettings({ lang: "fa" }).webrtc, "proxy");
});

test("status icon follows connection state and service mode", () => {
  assert.equal(statusIconMode(false, false, "tun"), "off");
  assert.equal(statusIconMode(true, false, "tun"), "tun");
  assert.equal(statusIconMode(true, false, "system"), "system");
  assert.equal(statusIconMode(true, false, "proxy"), "proxy");
  // Held system proxy after a core failure still shows as connected.
  assert.equal(statusIconMode(false, true, "system"), "system");
});

test("automatic Tor bridges: url, validation, dedupe merge", () => {
  assert.equal(
    torBridgeUrl("obfs4", false),
    "https://bridges.torproject.org/bridges?transport=obfs4",
  );
  assert.equal(
    torBridgeUrl("webtunnel", true),
    "https://bridges.torproject.org/bridges?transport=webtunnel&ipv6=yes",
  );
  assert.match(torBridgeUrl("snowflake", false), /transport=obfs4/);
  const fp = "0123456789ABCDEF0123456789ABCDEF01234567";
  assert.equal(validBridgeLine(`obfs4 203.0.113.1:443 ${fp} cert=x iat-mode=0`), true);
  assert.equal(validBridgeLine(`webtunnel [2001:db8::1]:443 ${fp} url=https://example.com/`), true);
  assert.equal(validBridgeLine(`198.51.100.2:9001 ${fp}`), true);
  assert.equal(validBridgeLine("obfs4 not-an-address"), false);
  assert.equal(validBridgeLine("obfs4 203.0.113.1:99999 " + fp), false);
  assert.equal(validBridgeLine("hello world"), false);
  const pasted = extractBridges(
    `Here are your bridges:\nBridge obfs4 203.0.113.1:443 ${fp} cert=x\nnoise\nobfs4 203.0.113.1:443 ${fp} cert=x`,
  );
  assert.equal(pasted.length, 1);
  const merged = mergeBridges(`198.51.100.2:9001 ${fp}`, [
    ...pasted,
    `198.51.100.2:9001 ${fp}`,
    "garbage",
  ]);
  assert.equal(merged.added, 1);
  assert.equal(merged.bridges.split("\n").length, 2);
  assert.equal(torError({ ...torSettings({}), bridges: merged.bridges }), "");
});
test("Hiddify protocols: manual validation and import round-trip", async () => {
  const { profileError, supported, endpoints, chainable, protocol } =
    await import("../src/model.ts");
  const good = [
    { type: "awg", private_key: "k", address: ["10.8.0.2/32"], peers: [{ public_key: "p", address: "203.0.113.10", port: 51820 }] },
    { type: "juicity", server: "j.example.com", server_port: 443, uuid: "11111111-2222-3333-4444-555555555555" },
    { type: "trusttunnel", server: "t.example.com", server_port: 443, username: "u", password: "p" },
    { type: "sudoku", server: "s.example.com", server_port: 443, key: "k" },
    { type: "mieru", server: "m.example.com", portBindings: [{ protocol: "TCP", port: 443 }], username: "u", password: "p" },
    { type: "shadowquic", server: "q.example.com", server_port: 443, username: "u", password: "p" },
    { type: "dnstt", domain: "t.example.com", pubkey: "ab", resolvers: ["8.8.8.8"] },
    { type: "masterdns", domains: ["t.example.com"], key: "k", resolvers: ["8.8.8.8"] },
    { type: "gooserelay", script_keys: ["x"], tunnel_key: "ab" },
    { type: "soar", domain: "t.example.com", public_key: "ab" },
    { type: "call", platform: "vk", join_link: "https://vk.com/call/join/x" },
    { type: "bond", outbounds: [
      { outbound: { type: "socks", server: "127.0.0.1", server_port: 1080 }, download_ratio: 50, upload_ratio: 50 },
      { outbound: { type: "socks", server: "127.0.0.1", server_port: 1081 }, download_ratio: 50, upload_ratio: 50 },
    ] },
  ];
  for (const raw of good) {
    assert.equal(profileError(raw), "", raw.type);
    assert.ok(supported.includes(raw.type), raw.type);
    const cfg = endpoints.includes(raw.type)
      ? { endpoints: [{ ...raw, tag: raw.type }] }
      : { outbounds: [{ ...raw, tag: raw.type }] };
    const nodes = unpack(cfg, "src");
    assert.equal(nodes.length, 1, raw.type);
    assert.deepEqual(nodes[0].raw, cfg.endpoints?.[0] || cfg.outbounds[0]);
  }
  assert.equal(protocol("awg"), "AmneziaWG");
  assert.equal(chainable("bond"), false);
  assert.equal(chainable("juicity"), true);
  assert.match(profileError({ type: "dnstt", domain: "t.example.com" }), /DNSTT/);
  assert.match(profileError({ type: "call", platform: "bogus", join_link: "x" }), /Call/);
  assert.match(
    profileError({ type: "bond", outbounds: [
      { outbound: { type: "socks" }, download_ratio: 10, upload_ratio: 10 },
      { outbound: { type: "socks" }, download_ratio: 10, upload_ratio: 10 },
    ] }),
    /Bond/,
  );
  // XHTTP transport config imports untouched.
  const xhttp = { type: "vless", tag: "X", server: "x.example.com", server_port: 443,
    uuid: "11111111-2222-3333-4444-555555555555",
    transport: { type: "xhttp", mode: "auto", host: "x.example.com", path: "/x",
      xmux: { max_concurrency: "16-32" } },
    finalmask: { tcp: [{ type: "fragment", settings: { packets: "tlshello" } }] } };
  assert.deepEqual(unpack({ outbounds: [xhttp] }, "src")[0].raw, xhttp);
});

import { runSlidingWindow } from "../src/model.ts";
test("bulk delay window holds concurrency in flight and refills at once", async () => {
  const started = [];
  const finished = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const gates = new Map();
  const worker = (n) => {
    started.push(n);
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    return new Promise((resolve) =>
      gates.set(n, () => {
        inFlight--;
        finished.push(n);
        resolve();
      }),
    );
  };
  const done = runSlidingWindow([1, 2, 3, 4, 5, 6, 7, 8], 5, worker);
  await new Promise((r) => setTimeout(r, 10));
  // Five at once, not one by one.
  assert.deepEqual(started, [1, 2, 3, 4, 5]);
  assert.equal(maxInFlight, 5);
  // Three finish while two are still pending: the next three
  // start immediately, without waiting for the pending two.
  gates.get(1)();
  gates.get(3)();
  gates.get(5)();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(started, [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(finished, [1, 3, 5]);
  for (const n of [2, 4, 6, 7, 8]) gates.get(n)();
  await done;
  assert.equal(maxInFlight, 5);
});
test("bulk delay window clamps concurrency to 1-32", async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const worker = async () => {
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise((r) => setTimeout(r, 5));
    inFlight--;
  };
  await runSlidingWindow([1, 2, 3], 1, worker);
  assert.equal(maxInFlight, 1);
  maxInFlight = 0;
  await runSlidingWindow(
    Array.from({ length: 47 }, (_, i) => i),
    99,
    worker,
  );
  assert.equal(maxInFlight, 32);
});


test("old default upgrades once and custom concurrency stays selected", () => {
  assert.equal(normalizeSettings(undefined).testConcurrency, 32);
  assert.equal(normalizeSettings({ testConcurrency: 5 }).testConcurrency, 32);
  assert.equal(normalizeSettings({ testConcurrency: 3 }).testConcurrency, 3);
  assert.equal(normalizeSettings({ testConcurrency: 5, testConcurrencyV2: true }).testConcurrency, 5);
  assert.equal(normalizeSettings({ testConcurrency: 100 }).testConcurrency, 32);
});

test("stopping a 47-server run prevents any further probes from starting", async () => {
  let current = true;
  const started = [];
  const gates = [];
  const done = runSlidingWindow(
    Array.from({ length: 47 }, (_, i) => i),
    32,
    (n) => new Promise((resolve) => { started.push(n); gates.push(resolve); }),
    () => current,
  );
  assert.equal(started.length, 32);
  current = false;
  gates.forEach((resolve) => resolve());
  await done;
  assert.equal(started.length, 32);
});

import {
  chainOf,
  chainError,
  chainPartnerOk,
  partnerAloneHop,
  alonePartner,
  psiphonModes,
  torModes,
  isAlone,
  withChainNode,
  chainRequest,
  isTunnelSetting,
  aetherRaw,
  aetherDefaults,
  psiphonRaw as psiphonRaw2,
} from "../src/model.ts";
const nodeOf = (id, raw, chain) => ({
  id,
  name: id,
  raw,
  endpoint: false,
  deps: { outbounds: [], endpoints: [], dns: [] },
  ...(chain ? { chain } : {}),
});
test("universal chain: alone default, after/before resolve partner by id", () => {
  const generic = nodeOf("g1", { type: "vless", tag: "G", server: "g.example.com", server_port: 443 });
  const wg = nodeOf("w1", { type: "wireguard", tag: "W" });
  const aether = nodeOf("a1", aetherRaw("A", { ...aetherDefaults }, "a1"));
  const psiphon = nodeOf("p1", psiphonRaw2("P", { mode: "alone", region: "", serverLink: "", server: null, aether: aetherDefaults }, "p1"));
  const tor = nodeOf("t1", torRaw("T", { mode: "alone", exitCountry: "", bridges: "", serverLink: "", server: null, aether: aetherDefaults }, "t1"));
  // Absent chain is alone, and alone sends no partner.
  assert.equal(chainOf(generic).mode, "alone");
  assert.equal(withChainNode(generic, [generic]).chainNode, undefined);
  // Request shape: chainNode beside node, never inside it
  // (0.3.23/0.3.24 sent it inside and chains never connected).
  const aloneReq = chainRequest(generic, [generic], { mode: "tun" });
  assert.equal(aloneReq.chainNode, undefined);
  assert.equal(aloneReq.node.chainNode, undefined);
  const all = [generic, wg, aether, psiphon, tor];
  for (const partner of [wg, aether, psiphon, tor]) {
    assert.equal(chainPartnerOk(partner), true, partner.raw.type);
    for (const mode of ["after", "before"]) {
      const chained = { ...generic, chain: { mode, partnerId: partner.id, partnerName: partner.name } };
      assert.equal(chainError(chained, chained.chain, partner), "", mode + " " + partner.raw.type);
      assert.equal(withChainNode(chained, all).chainNode.id, partner.id);
    }
  }
  // Aether/Psiphon/Tor as the profile carrying the chain.
  for (const self of [aether, psiphon, tor]) {
    const chained = { ...self, chain: { mode: "after", partnerId: "g1", partnerName: "G" } };
    assert.equal(chainError(chained, chained.chain, generic), "", self.raw.type);
  }
});
test("universal chain: chained partner is an alone hop, honest limits", () => {
  const generic = nodeOf("g1", { type: "vless", tag: "G", server: "g.example.com", server_port: 443 });
  const chainedPartner = { ...nodeOf("g2", { type: "trojan", tag: "H", server: "h.example.com", server_port: 443 }),
    chain: { mode: "after", partnerId: "g1", partnerName: "G" } };
  const chain = { mode: "after", partnerId: "g2", partnerName: "H" };
  assert.equal(isAlone(chainedPartner), false);
  // Every partner is offered, Psiphon/Tor included; a chained one
  // is labeled and used as a single alone hop.
  assert.equal(chainPartnerOk(chainedPartner), true);
  assert.equal(partnerAloneHop(chainedPartner), true);
  assert.equal(chainError(generic, chain, chainedPartner), "");
  const sent = withChainNode({ ...generic, chain }, [generic, chainedPartner]);
  assert.equal(sent.chainNode.id, "g2");
  const req = chainRequest({ ...generic, chain }, [generic, chainedPartner], {});
  assert.equal(req.chainNode.id, "g2");
  assert.equal(req.node.chainNode, undefined);
  assert.equal(req.node.chain.mode, "after");
  assert.equal(sent.chainNode.chain.mode, "alone");
  // The saved partner keeps its own chain untouched.
  assert.equal(chainedPartner.chain.mode, "after");
  // Deleted partner and self-chain fail clearly, never silently alone.
  assert.match(chainError(generic, chain, null), /no longer exists/);
  assert.throws(() => withChainNode({ ...generic, chain }, [generic]), /no longer exists/);
  assert.match(chainError(generic, { mode: "after", partnerId: "g1", partnerName: "G" }, generic), /itself/);
  // Bond, same child kind, built-in + universal, Aether WireGuard exit.
  const bond = nodeOf("b1", { type: "bond", tag: "B", outbounds: [] });
  assert.match(chainError(generic, { mode: "after", partnerId: "b1", partnerName: "B" }, bond), /Bond/);
  const aether = nodeOf("a1", aetherRaw("A", { ...aetherDefaults }, "a1"));
  const aether2 = nodeOf("a2", aetherRaw("A2", { ...aetherDefaults }, "a2"));
  assert.match(chainError(aether, { mode: "before", partnerId: "a2", partnerName: "A2" }, aether2), /Two Aether/);
  const wgAether = nodeOf("a3", aetherRaw("A3", { ...aetherDefaults, protocol: "wg" }, "a3"));
  assert.match(chainError(generic, { mode: "before", partnerId: "a3", partnerName: "A3" }, wgAether), /MASQUE/);
  assert.equal(chainError(generic, { mode: "after", partnerId: "a3", partnerName: "A3" }, wgAether), "");
  const psiphonBusy = nodeOf("p1", psiphonRaw2("P", { mode: "after-aether", region: "", serverLink: "", server: null, aether: aetherDefaults }, "p1"));
  assert.match(chainError(psiphonBusy, { mode: "after", partnerId: "g1", partnerName: "G" }, generic), /not both/);
  // As a partner, a busy Psiphon is listed and used alone (region
  // kept, saved mode untouched) — never silently hidden/overwritten.
  assert.equal(chainPartnerOk(psiphonBusy), true);
  assert.equal(partnerAloneHop(psiphonBusy), true);
  const alone = alonePartner(psiphonBusy);
  assert.equal(alone.raw.psiphon.mode, "alone");
  assert.equal(psiphonBusy.raw.psiphon.mode, "after-aether");
  // Built-in Tor/Psiphon mode lists cover each other both ways.
  assert.ok(psiphonModes.includes("tor-after") && psiphonModes.includes("after-tor"));
  assert.ok(
    torModes.includes("psiphon-after") &&
      torModes.includes("tor-after-psiphon") &&
      torModes.includes("aether-after"),
  );
  // v2ray-style generic profile chaining with busy Psiphon/Tor.
  const torBusy = nodeOf("t9", torRaw("TB", { mode: "psiphon-after", exitCountry: "DE", bridges: "", serverLink: "", server: null, aether: aetherDefaults, psiphonRegion: "NL" }, "t9"));
  for (const partner of [psiphonBusy, torBusy]) {
    assert.equal(chainPartnerOk(partner), true, partner.raw.type);
    for (const mode of ["after", "before"]) {
      const chained = { ...generic, chain: { mode, partnerId: partner.id, partnerName: partner.name } };
      assert.equal(chainError(chained, chained.chain, partner), "", mode);
      const node = withChainNode(chained, [generic, partner]).chainNode;
      assert.equal(node.raw[partner.raw.type].mode, "alone");
    }
  }
});
test("routing settings reconnect set and reset clones customRules", () => {
  for (const key of ["regional", "region", "customRules", "bypassLan", "apps", "processes", "dns", "mode", "webrtc", "geoIp", "geoSite"])
    assert.equal(isTunnelSetting(key), true, key);
  for (const key of ["lang", "theme", "accent", "motion", "test", "timeout", "warm", "share"])
    assert.equal(isTunnelSetting(key), false, key);
  const reset = resetSettings({ lang: "fa", customRules: [{ id: "1" }] });
  assert.deepEqual(reset.customRules, []);
  reset.customRules.push({ id: "2" });
  assert.deepEqual(defaults.customRules, []);
  assert.deepEqual(resetSettings({ lang: "fa" }).customRules, []);
});

import {
  parseSubscriptionInfo,
  subscriptionDaysLeft,
  formatSubBytes,
} from "../src/model.ts";
test("subscription info from headers and body comments", () => {
  const info = parseSubscriptionInfo(
    {
      "Subscription-Userinfo":
        "upload=1073741824; download=9663676416; total=150323855360; expire=1893456000",
      "support-url": "https://t.me/example",
      "profile-web-page-url": "https://example.org/account",
      "profile-title": "base64:" + Buffer.from("all-84654").toString("base64"),
    },
    "#announce: هر روز بروزرسانی کنید\nvless://x",
  );
  assert.equal(info.title, "all-84654");
  assert.equal(formatSubBytes(info.upload + info.download), "10.00 GB");
  assert.equal(formatSubBytes(info.total), "140.00 GB");
  assert.equal(info.supportUrl, "https://t.me/example");
  assert.equal(info.announce, "هر روز بروزرسانی کنید");
  assert.equal(
    subscriptionDaysLeft(info, (1893456000 - 23 * 86400) * 1000),
    23,
  );
  // Body comments work alone; unsafe URLs are dropped; empty is undefined.
  const bodyOnly = parseSubscriptionInfo(
    {},
    "#subscription-userinfo: upload=0; download=5; total=10; expire=0\n#support-url: javascript:alert(1)",
  );
  assert.equal(bodyOnly.total, 10);
  assert.equal(bodyOnly.supportUrl, "");
  assert.equal(parseSubscriptionInfo({}, "vless://x"), undefined);
  assert.equal(subscriptionDaysLeft({ expire: 0 }), null);
});
