// Domain model: servers, sources, settings store and share-link parsing.
export type Obj = Record<string, any>;
export interface Server {
  id: string;
  name: string;
  raw: Obj;
  endpoint: boolean;
  deps: Obj;
}
export interface Source {
  id: string;
  name: string;
  url: string;
  updated: number;
  nodes: Server[];
}
export type Store = {
  sources: Source[];
  settings: Obj;
  selected: string;
  stars: string[];
};
export const defaults: Obj = {
  mode: "system",
  lang: "en",
  accent: "iris",
  motion: true,
  theme: "dark",
  port: 12334,
  dns: "tcp://8.8.8.8",
  bootstrap: "1.1.1.1",
  strategy: "prefer_ipv6",
  mtu: 9000,
  stack: "mixed",
  bypassLan: false,
  regional: "off",
  region: "ir",
  geoSite: true,
  geoIp: true,
  apps: "all",
  processes: "",
  dnsDirect: false,
  noCache: false,
  fakeDns: false,
  mux: "off",
  streams: 8,
  padding: false,
  fragment: "off",
  fragmentDelay: 500,
  log: "warn",
  test: "url",
  target: "https://www.gstatic.com/generate_204",
  timeout: 8,
  warm: false,
  share: false,
  lanPort: 2080,
  password: "",
  refresh: false,
  auto: false,
  updates: false,
  hold: false,
};
export const endpoints = [
  "wireguard",
  "tailscale",
  "openconnect",
  "openvpn-client",
  "ikev2-client",
  "sstp-client",
  "masque-client",
];
export const supported = [
  "vless",
  "vmess",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "hysteria",
  "tuic",
  "anytls",
  "shadowtls",
  "socks",
  "http",
  "ssh",
  "snell",
  "naive",
  "tailcat",
  "sudoku",
  "mieru",
  "shadowquic",
  // Aether is not a sing-box outbound: the desktop app runs the bundled
  // Aether core (Cloudflare WARP) itself and points sing-box at its local
  // SOCKS5 listener. It rides along in profiles like any other node.
  "aether",
  ...endpoints,
];
export const protocols: Record<string, string> = {
  vmess: "VMess",
  shadowsocks: "Shadowsocks",
  hysteria2: "Hysteria 2",
  wireguard: "WireGuard",
  anytls: "AnyTLS",
  trojan: "Trojan",
  shadowtls: "ShadowTLS",
  aether: "Aether",
};
export const protocol = (type: string) =>
  protocols[type] || type.replace("-client", "").toUpperCase();
export function incoming(input: string) {
  let url = input.trim(),
    name = "";
  if (/^veloce:\/\//i.test(url)) {
    const tail = url.slice(9);
    if (/^https?(?:%3a|:)/i.test(tail))
      url = tail.includes("://") ? tail : decodeURIComponent(tail);
    else {
      const link = new URL(url);
      if (
        !["add", "import", "sub", "subscribe"].includes(link.hostname) ||
        link.hash ||
        link.username ||
        link.port
      )
        throw Error("Invalid Veloce link");
      const links = [
        ...link.searchParams.getAll("url"),
        ...link.searchParams.getAll("subscription"),
      ];
      const p = decodeURIComponent(link.pathname.replace(/^\//, ""));
      if (links.length + Number(!!p) !== 1) throw Error("Invalid Veloce link");
      name = link.searchParams.get("name")?.slice(0, 60) || "";
      url = links[0] || p;
    }
  }
  const u = new URL(url);
  if (
    !["http:", "https:"].includes(u.protocol) ||
    u.username ||
    u.password ||
    u.hash ||
    url.length > 8192 ||
    url.includes("\\")
  )
    throw Error("Invalid subscription URL");
  return { url, name: name || u.hostname, http: u.protocol === "http:" };
}
export const isWireGuard = (text: string) =>
  /^[ \t]*\[(?:interface|peer)\][ \t]*$/im.test(text);
// WireGuard .conf (wg-quick INI) -> sing-box wireguard endpoint. Returns
// null when the text is not a WireGuard config; throws a message key
// (translated by the UI) when it looks like one but is incomplete or
// invalid. Script hooks (PostUp/PostDown/Table/...) are never carried
// over or executed. The Interface DNS list rides along as `dns` on the
// endpoint; the Rust config builder consumes it (see config.rs) and
// strips it before the config reaches the core.
export function wireguard(raw: string, name = ""): Obj | null {
  const text = raw.replace(/^\uFEFF/, "");
  if (!isWireGuard(text)) return null;
  const bad = (key: string): never => {
    throw Error(key);
  };
  const iface: Record<string, string[]> = {};
  const peerSections: Record<string, string[]>[] = [];
  let current: Record<string, string[]> | null = null;
  let sawInterface = false;
  for (const line of text.split(/\r?\n/)) {
    const clean = line.replace(/(^|\s)[#;].*$/, "").trim();
    if (!clean) continue;
    const section = clean.match(/^\[([^\]]+)\]$/);
    if (section) {
      const kind = section[1].trim().toLowerCase();
      if (kind === "interface") {
        sawInterface = true;
        current = iface;
      } else if (kind === "peer") {
        current = {};
        peerSections.push(current);
      } else current = null; // unknown sections are ignored
      continue;
    }
    if (!current) continue;
    const eq = clean.indexOf("=");
    if (eq < 1) bad("Invalid WireGuard configuration");
    const key = clean.slice(0, eq).trim().toLowerCase();
    (current[key] ??= []).push(clean.slice(eq + 1).trim());
  }
  if (!sawInterface) bad("WireGuard configuration is missing [Interface]");
  if (!peerSections.length) bad("WireGuard configuration is missing [Peer]");
  const one = (o: Record<string, string[]>, k: string) =>
    o[k]?.filter(Boolean).at(-1) || "";
  const list = (o: Record<string, string[]>, k: string) =>
    (o[k] || [])
      .flatMap((v) => v.split(","))
      .map((v) => v.trim())
      .filter(Boolean);
  const key32 = (value: string, message: string) => {
    if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) bad(message);
    try {
      if (atob(value).length !== 32) bad(message);
    } catch (e) {
      if (e instanceof Error && e.message === message) throw e;
      bad(message);
    }
    return value;
  };
  const ipv4 = (s: string) =>
    /^\d{1,3}(\.\d{1,3}){3}$/.test(s) &&
    s.split(".").every((p) => Number(p) <= 255);
  const ipv6 = (s: string) => {
    if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(":")) return false;
    const halves = s.split("::");
    if (halves.length > 2) return false;
    const groups = halves.flatMap((h) => (h ? h.split(":") : []));
    if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g) && !ipv4(g)))
      return false;
    const count = groups.length + (groups.some(ipv4) ? 1 : 0);
    return halves.length === 2 ? count < 8 : count === 8;
  };
  const ip = (s: string) => ipv4(s) || ipv6(s);
  const cidr = (value: string, message: string) => {
    const [addr, prefix, ...rest] = value.split("/");
    if (rest.length || !ip(addr)) bad(message);
    const max = addr.includes(":") ? 128 : 32;
    if (prefix !== undefined && !/^\d+$/.test(prefix)) bad(message);
    const bits = prefix === undefined ? max : Number(prefix);
    if (bits > max) bad(message);
    return `${addr}/${bits}`;
  };
  const integer = (
    value: string,
    min: number,
    max: number,
    message: string,
  ) => {
    if (!/^\d+$/.test(value)) bad(message);
    const n = Number(value);
    if (n < min || n > max) bad(message);
    return n;
  };
  const privateKey = one(iface, "privatekey");
  if (!privateKey) bad("WireGuard configuration is missing PrivateKey");
  const address = list(iface, "address").map((v) =>
    cidr(v, "Invalid WireGuard address"),
  );
  if (!address.length) bad("WireGuard configuration is missing Address");
  // wg-quick DNS may mix resolver IPs with search domains; keep the IPs.
  const dnsValues = list(iface, "dns");
  const dns = dnsValues.filter(ip);
  if (dnsValues.length && !dns.length) bad("Invalid WireGuard DNS");
  const peers = peerSections.map((peer) => {
    const publicKey = one(peer, "publickey");
    if (!publicKey) bad("WireGuard configuration is missing PublicKey");
    const target = one(peer, "endpoint");
    if (!target) bad("WireGuard configuration is missing Endpoint");
    let host = "",
      portText = "";
    if (target.startsWith("[")) {
      const m = target.match(/^\[([^\]]+)\]:(\d+)$/);
      if (!m || !ipv6(m[1])) bad("Invalid WireGuard endpoint");
      host = m![1];
      portText = m![2];
    } else {
      const at = target.lastIndexOf(":");
      host = target.slice(0, at);
      portText = target.slice(at + 1);
      if (at < 1 || host.includes(":") || !/^[A-Za-z0-9._-]+$/.test(host))
        bad("Invalid WireGuard endpoint");
    }
    const allowed = list(peer, "allowedips");
    const keepalive = one(peer, "persistentkeepalive");
    const preshared = one(peer, "presharedkey");
    return {
      address: host,
      port: integer(portText, 1, 65535, "Invalid WireGuard endpoint"),
      public_key: key32(publicKey, "Invalid WireGuard public key"),
      ...(preshared
        ? {
            pre_shared_key: key32(preshared, "Invalid WireGuard preshared key"),
          }
        : {}),
      allowed_ips: allowed.length
        ? allowed.map((v) => cidr(v, "Invalid WireGuard AllowedIPs"))
        : ["0.0.0.0/0", "::/0"],
      ...(keepalive && keepalive.toLowerCase() !== "off"
        ? {
            persistent_keepalive_interval: integer(
              keepalive,
              0,
              65535,
              "Invalid WireGuard PersistentKeepalive",
            ),
          }
        : {}),
    };
  });
  const tag =
    name
      .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
      .trim()
      .slice(0, 60) || peers[0].address;
  const mtu = one(iface, "mtu");
  const listenPort = one(iface, "listenport");
  return {
    type: "wireguard",
    tag,
    address,
    private_key: key32(privateKey, "Invalid WireGuard private key"),
    ...(mtu ? { mtu: integer(mtu, 576, 9000, "Invalid WireGuard MTU") } : {}),
    ...(listenPort
      ? {
          listen_port: integer(
            listenPort,
            1,
            65535,
            "Invalid WireGuard ListenPort",
          ),
        }
      : {}),
    peers,
    ...(dns.length ? { dns } : {}),
  };
}
// Native sing-box JSON holding only WireGuard endpoints (e.g. an edited
// or shared .conf import, whose endpoint carries the Interface `dns`
// list) is kept local too, so the core never sees that extra field and
// the DNS list survives the round trip. Anything else returns null and
// keeps going through the core parser.
export function nativeWireGuard(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "wireguard"
      ? [parsed]
      : Array.isArray(parsed?.endpoints) && !(parsed.outbounds?.length > 0)
        ? parsed.endpoints
        : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        e?.type === "wireguard" &&
        typeof e.private_key === "string" &&
        Array.isArray(e.address) &&
        e.address.length &&
        Array.isArray(e.peers) &&
        e.peers.length &&
        e.peers.every(
          (p: Obj) =>
            typeof p?.public_key === "string" &&
            typeof p?.address === "string" &&
            Number.isInteger(p?.port),
        ),
    )
  )
    return null;
  return { endpoints: entries };
}
export function normalize(raw: string, name = "") {
  let text = raw.trim();
  const wg = wireguard(text, name);
  if (wg) return JSON.stringify({ endpoints: [wg] });
  for (let n = 0; n < 3 && /^[a-z0-9+/_=\s-]+$/i.test(text); n++) {
    try {
      const b = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
      const x = new TextDecoder("utf-8", { fatal: true })
        .decode(Uint8Array.from(b, (c) => c.charCodeAt(0)))
        .trim();
      if (!x) break;
      text = x;
    } catch {
      break;
    }
  }
  if (text.startsWith("{") || text.startsWith("[")) {
    try {
      const a = JSON.parse(text);
      const entries = Array.isArray(a) ? a : [a];
      if (
        entries.length &&
        entries.every((x) => x.type && supported.includes(x.type))
      )
        return JSON.stringify({
          outbounds: entries.filter((x) => !endpoints.includes(x.type)),
          endpoints: entries.filter((x) => endpoints.includes(x.type)),
        });
    } catch {}
  }
  return text;
}
export function unpack(cfg: Obj, sourceId: string): Server[] {
  const out: Obj[] = cfg.outbounds || [],
    ep: Obj[] = cfg.endpoints || [],
    dns: Obj[] = cfg.dns?.servers || [];
  const all = [...out, ...ep];
  const seen = new Set<string>();
  const nodes: Server[] = [];
  for (const raw of all) {
    if (!supported.includes(raw.type)) continue;
    const name = String(raw.tag || raw.server || raw.type)
      .replace(/\s*§\s*\d+$/, "")
      .replace(/[\u202a-\u202e\u2066-\u2069]/g, "")
      .trim();
    const unique = JSON.stringify({ ...raw, tag: undefined });
    if (seen.has(unique)) continue;
    seen.add(unique);
    const deps: Record<string, Obj[]> = {
        outbounds: [],
        endpoints: [],
        dns: [],
      },
      visited = new Set([raw.tag]);
    function visit(x: Obj) {
      for (let key of [
        x.detour,
        x.domain_resolver,
        ...(Array.isArray(x.outbounds) ? x.outbounds : []),
      ]) {
        if (key && typeof key === "object") key = key.server;
        if (!key || visited.has(key)) continue;
        visited.add(key);
        for (const [type, items] of Object.entries({
          outbounds: out,
          endpoints: ep,
          dns,
        })) {
          const dep = items.find((y: Obj) => y.tag === key);
          if (dep) {
            deps[type].push(dep);
            visit(dep);
          }
        }
      }
    }
    visit(raw);
    const identity = JSON.stringify([
      raw.type,
      raw.server,
      raw.server_port,
      // Aether profiles carry a stable id so renaming or editing the
      // settings keeps the node (and the selection) instead of
      // silently becoming a different server.
      raw.type === "aether" ? raw.aether_id || name : name,
      raw.peers?.[0]?.address,
    ]);
    let hash = 2166136261;
    for (const c of identity)
      hash = Math.imul(hash ^ c.charCodeAt(0), 16777619);
    const id = sourceId + "-" + (hash >>> 0).toString(36);
    let suffix = 0;
    while (nodes.some((x) => x.id === id + "-" + suffix)) suffix++;
    nodes.push({
      id: id + "-" + suffix,
      name,
      raw,
      endpoint: ep.includes(raw),
      deps,
    });
    if (nodes.length > 1500) throw Error("Maximum 1,500 servers per source");
  }
  if (!nodes.length) throw Error("No supported servers");
  return nodes;
}
export function replaceSource(data: Store, source: Source): Store {
  const sources = data.sources.some((x) => x.id === source.id)
    ? data.sources.map((x) => (x.id === source.id ? source : x))
    : [...data.sources, source];
  const list = sources.flatMap((x) => x.nodes);
  if (list.length > 3000) throw Error("Maximum 3,000 servers");
  const ids = new Set(list.map((x) => x.id));
  return {
    ...data,
    sources,
    stars: data.stars.filter((x) => ids.has(x)),
    selected: ids.has(data.selected)
      ? data.selected
      : data.sources.length
        ? ""
        : list[0]?.id || "",
  };
}
export function flag(name: string) {
  const emoji = name.match(/[🇦-🇿]{2}/u)?.[0];
  if (emoji)
    return Array.from(emoji, (c) =>
      String.fromCharCode(c.codePointAt(0)! - 127365),
    )
      .join("")
      .toLowerCase();
  const city: Record<string, string> = {
    amsterdam: "nl",
    netherlands: "nl",
    frankfurt: "de",
    berlin: "de",
    germany: "de",
    london: "gb",
    england: "gb",
    paris: "fr",
    france: "fr",
    stockholm: "se",
    sweden: "se",
    finland: "fi",
    helsinki: "fi",
    toronto: "ca",
    canada: "ca",
    "new york": "us",
    usa: "us",
    singapore: "sg",
    tokyo: "jp",
    japan: "jp",
    istanbul: "tr",
    turkey: "tr",
    dubai: "ae",
    zurich: "ch",
    iran: "ir",
    tehran: "ir",
    russia: "ru",
    moscow: "ru",
    poland: "pl",
    warsaw: "pl",
    madrid: "es",
    spain: "es",
    milan: "it",
    sydney: "au",
    seoul: "kr",
    "hong kong": "hk",
  };
  for (const key in city)
    if (name.toLowerCase().includes(key)) return city[key];
  return name.match(/(?:^|\W)([A-Z]{2})(?:\W|$)/)?.[1]?.toLowerCase() || "";
}
export function bytes(n: number) {
  let i = 0;
  while (n >= 1024 && i < 4) {
    i++;
    n /= 1024;
  }
  return [n.toFixed(i && n < 100 ? 1 : 0), ["B", "KB", "MB", "GB", "TB"][i]];
}
export const clock = (num: number) =>
  [Math.floor(num / 3600), Math.floor(num / 60) % 60, num % 60]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");

// ---- Aether (bundled Cloudflare WARP core) ----
// A named profile with no server or config file: Aether registers a free
// WARP identity itself, scans for a reachable Cloudflare gateway and
// serves SOCKS5 on loopback; the Rust side spawns it and rewrites the
// node to a plain socks outbound. Settings mirror the upstream CLI
// (CluvexStudio/Aether v2.5.0, aether/src/cli.rs) and are re-validated
// in Rust before any of them reaches the command line.
export interface AetherSettings {
  protocol: string; // masque | wg | gool | gool-classic | mim
  scan: string; // turbo | balanced | thorough | verified | ironclad
  ip: string; // v4 | v6 | both
  transport: string; // h3 | h2 (MASQUE-family protocols)
  noize: string; // "" (upstream default) | off | light | firewall | balanced | gfw | aggressive
  ech: boolean;
  fragment: boolean;
  peer: string; // "" = auto scan; ip:port (outer,inner for gool-classic/mim)
  exitLoc: string; // "" | DE,SE | !IR,AZ
  nat64: string; // gool only: auto | off | NL,GB | /96 prefix
  dns: string; // resolvers inside the tunnel, comma separated IPs
  keepalive: number; // WireGuard persistent keepalive seconds
}
export const aetherDefaults: AetherSettings = {
  protocol: "masque",
  scan: "balanced",
  ip: "v4",
  transport: "h3",
  noize: "",
  ech: false,
  fragment: false,
  peer: "",
  exitLoc: "",
  nat64: "auto",
  dns: "",
  keepalive: 5,
};
const aetherIp = (v: string) =>
  (/^\d{1,3}(\.\d{1,3}){3}$/.test(v) &&
    v.split(".").every((x) => Number(x) <= 255)) ||
  (/^[0-9a-f:]+$/i.test(v) && v.includes(":"));
// Returns a translated-message key, or "" when the settings are valid.
export function aetherError(a: AetherSettings): string {
  if (!["masque", "wg", "gool", "gool-classic", "mim"].includes(a.protocol))
    return "Invalid Aether protocol";
  if (
    !["turbo", "balanced", "thorough", "verified", "ironclad"].includes(a.scan)
  )
    return "Invalid Aether scan mode";
  if (!["v4", "v6", "both"].includes(a.ip)) return "Invalid Aether IP version";
  if (!["h3", "h2"].includes(a.transport)) return "Invalid Aether transport";
  if (
    !["", "off", "light", "firewall", "balanced", "gfw", "aggressive"].includes(
      a.noize,
    )
  )
    return "Invalid Aether obfuscation";
  const peer = a.peer.trim();
  if (peer) {
    const hops = peer.split(",").map((x) => x.trim());
    const pair = ["gool-classic", "mim"].includes(a.protocol);
    if (hops.length > (pair ? 2 : 1)) return "Invalid Aether peer";
    for (const hop of hops) {
      const m = hop.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})$/);
      if (
        !m ||
        !aetherIp(m[1] || m[2]) ||
        Number(m[3]) < 1 ||
        Number(m[3]) > 65535
      )
        return "Invalid Aether peer";
    }
    if (hops.length === 2 && hops[0] === hops[1]) return "Invalid Aether peer";
  }
  const exit = a.exitLoc.trim().toUpperCase();
  if (exit && !/^!?[A-Z]{2}(,[A-Z]{2})*$/.test(exit))
    return "Invalid Aether exit location";
  const nat = a.nat64.trim();
  if (
    nat &&
    !/^(auto|off)$/i.test(nat) &&
    !/^[A-Za-z]{2}(,[A-Za-z]{2})*$/.test(nat) &&
    !/^[0-9a-f:]+\/96$/i.test(nat)
  )
    return "Invalid Aether NAT64";
  const dns = a.dns.trim();
  if (
    dns &&
    !dns
      .split(",")
      .map((x) => x.trim())
      .every((x) => x && aetherIp(x))
  )
    return "Invalid Aether DNS";
  if (!Number.isInteger(a.keepalive) || a.keepalive < 0 || a.keepalive > 3600)
    return "Invalid Aether keepalive";
  return "";
}
export function aetherSettings(raw: Obj): AetherSettings {
  const a = raw?.aether || {};
  return {
    ...aetherDefaults,
    ...Object.fromEntries(
      Object.entries(a).filter(([k]) => k in aetherDefaults),
    ),
  };
}
export function aetherRaw(
  name: string,
  settings: AetherSettings,
  id = "",
): Obj {
  const clean = (v: string) => v.trim();
  return {
    type: "aether",
    tag:
      name
        .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
        .trim()
        .slice(0, 60) || "Aether",
    ...(id ? { aether_id: id } : {}),
    aether: {
      ...settings,
      peer: clean(settings.peer),
      exitLoc: clean(settings.exitLoc).toUpperCase(),
      nat64: clean(settings.nat64) || "auto",
      dns: clean(settings.dns),
    },
  };
}
// Native Aether JSON (an exported/shared Aether profile) is kept local,
// like native WireGuard JSON: the core parser knows nothing about it.
export function nativeAether(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "aether"
      ? [parsed]
      : Array.isArray(parsed?.outbounds) && !(parsed.endpoints?.length > 0)
        ? parsed.outbounds
        : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        e?.type === "aether" &&
        e.aether &&
        typeof e.aether === "object" &&
        !aetherError(aetherSettings(e)),
    )
  )
    return null;
  return { outbounds: entries };
}
