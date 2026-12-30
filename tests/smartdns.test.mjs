import test from "node:test";
import assert from "node:assert/strict";
import {
  parseDnsUri,
  extractSmartDns,
  nativeSmartDns,
  stripSmartDnsSecrets,
  smartDnsFields,
  smartDnsManual,
  isSmartDns,
  smartDnsLabel,
  unpack,
  chainPartnerOk,
  chainError,
  chainable,
  profileError,
} from "../src/model.ts";

test("parseDnsUri handles all supported transports and rules", () => {
  const doh = parseDnsUri(
    "dns://dns.example.com:8443?type=https&path=%2Fq%2Ftest-id%2Ftest-token#%F0%9F%94%92%20DNS%20(AI%20%2B%20Gaming)",
  );
  assert.deepEqual(doh, {
    type: "smartdns",
    tag: "🔒 DNS (AI + Gaming)",
    server: "dns.example.com",
    server_port: 8443,
    transport: "https",
    path: "/q/test-id/test-token",
  });

  const udp = parseDnsUri("dns://81.12.80.6?type=udp&path=%2Fignored#DNS%20UDP");
  assert.deepEqual(udp, {
    type: "smartdns",
    tag: "DNS UDP",
    server: "81.12.80.6",
    transport: "udp",
  });

  for (const [t, keepPath] of [
    ["https", true],
    ["h3", true],
    ["tls", false],
    ["quic", false],
    ["tcp", false],
    ["udp", false],
  ]) {
    const parsed = parseDnsUri(`dns://dns.example.com?type=${t}&path=%2Fq%2Fa%2Fb`);
    assert.equal(parsed?.transport, t);
    assert.equal(Boolean(parsed?.path), keepPath);
  }

  for (const bad of [
    "https://dns.example.com?type=https",
    "dns://dns.example.com",
    "dns://dns.example.com?type=ftp",
    "dns://user:pass@dns.example.com?type=https",
    "dns://dns.example.com:0?type=udp",
    "dns://?type=udp",
  ]) {
    assert.equal(parseDnsUri(bad), null, `Expected null for ${bad}`);
  }
});

test("extractSmartDns decodes base64 and prefers https over udp", () => {
  const raw = [
    "vless://uuid@example.com:443?encryption=none#Proxy",
    "dns://81.12.80.6?type=udp#DNS%20UDP",
    "dns://dns.example.com:8443?type=https&path=%2Fq%2Fid%2Ftok#DNS%20DoH",
  ].join("\n");
  const { rest, entries } = extractSmartDns(btoa(raw));
  assert.equal(rest, "vless://uuid@example.com:443?encryption=none#Proxy");
  assert.equal(entries.length, 2);
  assert.equal(entries[0].transport, "https");
  assert.equal(entries[1].transport, "udp");

  const nodes = unpack({ outbounds: entries, endpoints: [] }, "sub1");
  assert.equal(nodes.length, 2);
  assert.equal(nodes[0].isDnsOnly, true);
  assert.equal(nodes[1].isDnsOnly, true);
  assert.equal(isSmartDns(nodes[0]), true);
  assert.equal(smartDnsLabel(nodes[0].raw.transport), "DoH");
  assert.equal(smartDnsLabel(nodes[1].raw.transport), "UDP");
});

test("smartdns is excluded from chaining, bond legs, and share secrets", () => {
  const [dnsNode] = unpack(
    {
      outbounds: [
        {
          type: "smartdns",
          tag: "Smart DoH",
          server: "dns.example.com",
          server_port: 8443,
          transport: "https",
          path: "/q/id/super-secret",
        },
      ],
      endpoints: [],
    },
    "s",
  );
  const [proxyNode] = unpack(
    { outbounds: [{ type: "vless", tag: "Proxy", server: "p.example.com", server_port: 443 }], endpoints: [] },
    "s",
  );
  assert.equal(chainable("smartdns"), false);
  assert.equal(chainPartnerOk(dnsNode), false);
  assert.equal(
    chainError(proxyNode, { mode: "after", partnerId: dnsNode.id, partnerName: dnsNode.name }, dnsNode),
    "Smart DNS cannot be chained",
  );
  assert.equal(
    chainError(dnsNode, { mode: "after", partnerId: proxyNode.id, partnerName: proxyNode.name }, proxyNode),
    "Smart DNS cannot be chained",
  );
  assert.notEqual(
    profileError({
      type: "bond",
      outbounds: [
        { outbound: { type: "smartdns" }, download_ratio: 50, upload_ratio: 50 },
        { outbound: { type: "socks" }, download_ratio: 50, upload_ratio: 50 },
      ],
    }),
    "",
  );
  assert.equal(
    profileError({ type: "smartdns", server: "dns.example.com", transport: "udp", path: "/q/x" }),
    "Smart DNS path is only allowed for https and h3",
  );

  const stripped = stripSmartDnsSecrets([dnsNode, proxyNode]);
  assert.equal(stripped.stripped, true);
  assert.equal(stripped.nodes[0].raw.path, undefined);
  assert.equal(stripped.nodes[1].raw.type, "vless");

  assert.ok(nativeSmartDns(JSON.stringify(dnsNode.raw)));
});

test("smartDnsFields and smartDnsManual build normal and DoH profiles", () => {
  const doh = smartDnsManual({
    tag: "My DoH",
    transport: "https",
    server: "dns.example.com",
    port: "8443",
    path: "q/id/tok",
  });
  assert.equal(doh.error, "");
  assert.deepEqual(doh.raw, {
    type: "smartdns",
    tag: "My DoH",
    server: "dns.example.com",
    server_port: 8443,
    transport: "https",
    path: "/q/id/tok",
  });
  assert.deepEqual(smartDnsFields(doh.raw), {
    tag: "My DoH",
    transport: "https",
    server: "dns.example.com",
    port: "8443",
    path: "/q/id/tok",
  });

  // Switching to UDP omits `path` and optional port.
  const udp = smartDnsManual({
    tag: "",
    transport: "udp",
    server: "81.12.80.6",
    port: "",
    path: "/q/ignored",
  });
  assert.equal(udp.error, "");
  assert.deepEqual(udp.raw, {
    type: "smartdns",
    tag: "81.12.80.6",
    server: "81.12.80.6",
    transport: "udp",
  });

  assert.equal(
    smartDnsManual({ tag: "", transport: "udp", server: "", port: "", path: "" }).error,
    "Missing Smart DNS server",
  );
  assert.equal(
    smartDnsManual({ tag: "", transport: "udp", server: "81.12.80.6", port: "70000", path: "" }).error,
    "Invalid server port",
  );
});
