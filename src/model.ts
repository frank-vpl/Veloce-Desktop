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
export function normalize(raw: string) {
  let text = raw.trim();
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
      name,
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
