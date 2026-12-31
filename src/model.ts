/*
 * Domain model: servers, sources, settings store and share-link parsing.
 *
 * Pure, UI-free logic shared by the screens and the unit tests: store
 * defaults, import format detection and conversion (share links,
 * WireGuard/AmneziaWG, OpenVPN, SIP008, native Aether/Psiphon/Tor
 * profiles),
 * per-protocol settings validation, custom routing rules, LAN sharing
 * links and the exit-location session. Nothing here talks to Tauri;
 * the Rust side re-validates everything before it reaches a core.
 */
export type Obj = Record<string, any>;
/*
 * Universal two-hop chain, stored on the Server (never inside raw,
 * so share links and core configs stay clean): absent or "alone"
 * is the default direct connection, "after" dials this profile
 * through the partner (partner -> this, this is the exit) and
 * "before" dials the partner through this profile (this ->
 * partner, the partner is the exit). The partner is resolved by
 * id at connect time, so editing the partner updates the chain;
 * partnerName is only a display fallback if it is deleted.
 */
export interface ChainSettings {
  mode: string; // alone | after | before
  partnerId: string;
  partnerName: string;
}
export interface Server {
  id: string;
  name: string;
  raw: Obj;
  endpoint: boolean;
  isDnsOnly?: boolean;
  deps: Obj;
  chain?: ChainSettings;
}
export interface Source {
  id: string;
  name: string;
  url: string;
  updated: number;
  nodes: Server[];
  /*
   * A local subscription is a named group with no URL: configs are
   * added into it one by one or as a list and it is never refreshed
   * from the network. Sources saved before this flag existed simply
   * have it undefined and keep working as standalone profiles.
   */
  local?: boolean;
  /* Subscription account info from the provider, when present. */
  info?: SubscriptionInfo;
}
/*
 * Subscription account info (Hiddify-style, same as Android): usage,
 * expiry and provider links from `subscription-userinfo`,
 * `profile-title`, `support-url` and `profile-web-page-url` response
 * headers, or the same keys as `#key: value` body comment lines.
 */
export interface SubscriptionInfo {
  upload: number;
  download: number;
  total: number;
  /** Unix seconds; 0 = no expiry given. */
  expire: number;
  title: string;
  supportUrl: string;
  webPageUrl: string;
  announce: string;
}
const subKeys = [
  "subscription-userinfo",
  "profile-title",
  "support-url",
  "profile-web-page-url",
  "announce",
];
function cleanSubUrl(value: string): string {
  const v = value.trim();
  return /^(https?:\/\/|tg:\/\/|t\.me\/)/i.test(v) ? v : "";
}
function decodeSubTitle(value: string): string {
  let v = value.trim();
  if (/^base64:/i.test(v)) {
    try {
      const bin = atob(v.slice(7).trim());
      v = new TextDecoder().decode(
        Uint8Array.from(bin, (c) => c.charCodeAt(0)),
      );
    } catch {
      v = "";
    }
  }
  return v.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 80);
}
export function parseSubscriptionInfo(
  headers: Record<string, string> = {},
  body = "",
): SubscriptionInfo | undefined {
  const map: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers))
    if (subKeys.includes(k.toLowerCase())) map[k.toLowerCase()] = v;
  for (const line of body.split(/\r?\n/).slice(0, 40)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("#")) continue;
    const kv = trimmed.slice(1).trim();
    const key = kv.split(":")[0].trim().toLowerCase();
    const value = kv.slice(kv.indexOf(":") + 1).trim();
    if (subKeys.includes(key) && value && !(key in map)) map[key] = value;
  }
  const info: SubscriptionInfo = {
    upload: 0,
    download: 0,
    total: 0,
    expire: 0,
    title: decodeSubTitle(map["profile-title"] || ""),
    supportUrl: cleanSubUrl(map["support-url"] || ""),
    webPageUrl: cleanSubUrl(map["profile-web-page-url"] || ""),
    announce: decodeSubTitle(map["announce"] || ""),
  };
  for (const part of (map["subscription-userinfo"] || "").split(";")) {
    const key = part.split("=")[0].trim().toLowerCase();
    const value = Math.max(0, parseInt(part.split("=")[1]) || 0);
    if (key === "upload") info.upload = value;
    else if (key === "download") info.download = value;
    else if (key === "total") info.total = value;
    else if (key === "expire") info.expire = value;
  }
  const empty =
    info.total <= 0 &&
    info.expire <= 0 &&
    !info.supportUrl &&
    !info.webPageUrl &&
    !info.announce &&
    !info.title;
  return empty ? undefined : info;
}
/** Whole days left, or null when no expiry is known. */
export function subscriptionDaysLeft(
  info: SubscriptionInfo,
  now = Date.now(),
): number | null {
  if (info.expire <= 0) return null;
  const millis = info.expire * 1000 - now;
  return millis <= 0 ? 0 : Math.ceil(millis / 86400000);
}
/** "9.42 GB" style, binary units like Hiddify/Android. */
export function formatSubBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  let value = bytes;
  let unit = "B";
  for (const u of ["KB", "MB", "GB", "TB", "PB"]) {
    value /= 1024;
    unit = u;
    if (value < 1024) break;
  }
  return `${value.toFixed(2)} ${unit}`;
}
export type Store = {
  sources: Source[];
  settings: Obj;
  selected: string;
  stars: string[];
};
/*
 * Default delay-test (URL test) target, identical to the Android
 * app. It answers HTTP 200 with a tiny "Success" page; the probe
 * accepts any success status. The previous default
 * (https://www.gstatic.com/generate_204) is migrated on load when
 * it is still stored verbatim; a custom URL the user typed is kept.
 */
export const DEFAULT_TEST_URL =
  "http://captive.apple.com/hotspot-detect.html";
export const LEGACY_TEST_URL = "https://www.gstatic.com/generate_204";
export const defaults: Obj = {
  /*
   * Service mode: "tun" is VPN (default), "system" sets the OS
   * system proxy, "proxy" only serves a local SOCKS5/HTTP mixed
   * inbound on proxyPort for apps pointed at it by hand.
   */
  mode: "tun",
  proxyPort: 10808,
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
  directResolver: "",
  noCache: false,
  fakeDns: false,
  mux: "off",
  streams: 8,
  padding: false,
  fragment: "off",
  fragmentDelay: 500,
  log: "warn",
  test: "url",
  /*
   * WebRTC route: "proxy" (default) sends WebRTC/STUN through the
   * selected server/chain, "direct" bypasses the tunnel, "block"
   * rejects it. Persisted with the other settings.
   */
  webrtc: "proxy",
  blockWebQuic: false,
  target: DEFAULT_TEST_URL,
  timeout: 8,
  /*
   * Warm (unified) delay by default, like Android: the test
   * request runs twice on the same connection and only the
   * second is reported, so the number is one round trip
   * through the server instead of the whole cold connect.
   * warmV2 marks settings already migrated to this default,
   * so a later explicit Cold choice is kept.
   */
  warm: true,
  warmV2: true,
  /*
   * How many servers a delay test measures at the same time
   * (Settings -> Real Delay, 1-32, default 32).
   * The shared probe core does not spawn a process for each server.
   */
  testConcurrency: 32,
  testConcurrencyV2: true,
  share: false,
  lanPort: 2080,
  lanProtocol: "mixed",
  lanBind: "all",
  lanAuth: true,
  lanUsername: "veloce",
  password: "",
  customRules: [],
  refresh: false,
  auto: false,
  updates: false,
  hold: false,
};
export const endpoints = [
  "wireguard",
  "awg",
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
  "juicity",
  "trusttunnel",
  "dnstt",
  "masterdns",
  "gooserelay",
  "soar",
  "call",
  "bond",
  /*
   * Aether is not a sing-box outbound: the desktop app runs the bundled
   * Aether core (Cloudflare WARP) itself and points sing-box at its local
   * SOCKS5 listener. It rides along in profiles like any other node.
   */
  "aether",
  /*
   * Psiphon likewise runs outside sing-box: the bundled Aether core
   * drives the official Psiphon tunnel core (psiphon-labs/
   * psiphon-tunnel-core, GPL-3.0) and serves loopback SOCKS5.
   */
  "psiphon",
  /*
   * Tor runs as a sing-box `tor` outbound driving the bundled
   * Tor daemon; a Tor profile carries
   * its chain settings under `tor` like Aether/Psiphon profiles.
   */
  "tor",
  /*
   * Smart DNS (`dns://`) is a DNS-only TUN profile with no proxy
   * outbound; it auto-registers the caller's IP on authenticated DoH.
   */
  "smartdns",
  ...endpoints,
];
export const protocols: Record<string, string> = {
  vmess: "VMess",
  shadowsocks: "Shadowsocks",
  hysteria2: "Hysteria 2",
  wireguard: "WireGuard",
  awg: "AmneziaWG",
  juicity: "Juicity",
  trusttunnel: "TrustTunnel",
  sudoku: "Sudoku",
  mieru: "Mieru",
  shadowquic: "ShadowQUIC",
  dnstt: "DNSTT",
  masterdns: "MasterDNS",
  gooserelay: "GooseRelay",
  soar: "Soar",
  call: "Call",
  bond: "Bond",
  anytls: "AnyTLS",
  trojan: "Trojan",
  shadowtls: "ShadowTLS",
  aether: "Aether",
  psiphon: "Psiphon",
  openconnect: "OpenConnect",
  "openvpn-client": "OpenVPN",
  "ikev2-client": "IKEv2",
  "sstp-client": "SSTP",
  "masque-client": "MASQUE",
  tailscale: "Tailscale",
  tor: "Tor",
  smartdns: "Smart DNS",
};
export const protocol = (type: string) =>
  protocols[type] || type.replace("-client", "").toUpperCase();
/** Unwrap a veloce:// deep link into the subscription it carries. */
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
  /*
   * Providers often append a label after '#', as in
   * ".../sub.txt#(Provider.t.me)" or a bare trailing '#'. A
   * fragment is client-side only and is never sent to the
   * server, so accept the link and store and fetch it without
   * the fragment instead of rejecting it. The cut is textual
   * so the rest of the URL (query encoding and all) is kept
   * exactly as pasted.
   */
  const clean = url.split("#", 1)[0];
  if (
    !["http:", "https:"].includes(u.protocol) ||
    u.username ||
    u.password ||
    url.length > 8192 ||
    clean.includes("\\")
  )
    throw Error("Invalid subscription URL");
  return { url: clean, name: name || u.hostname, http: u.protocol === "http:" };
}
export const isWireGuard = (text: string) =>
  /^[ \t]*\[(?:interface|peer)\][ \t]*$/im.test(text);
/*
 * AmneziaWG .conf keys (normalized: lowercase, no spaces, "_" or "-")
 * mapped to the core's awg endpoint fields. Jc/Jmin/Jmax, S1-S4,
 * H1-H4 and I1-I5 are AmneziaWG 1.x/2.0; HeaderProtectionKey,
 * ContentPaddingAddition and the timers are 3.0; RandomTrailers and
 * DisableCookies are 3.1. Ip/Id/Ib are the masquerade fields.
 */
const awgInts: Record<string, string> = {
  jc: "jc",
  jmin: "jmin",
  jmax: "jmax",
  s1: "s1",
  s2: "s2",
  s3: "s3",
  s4: "s4",
};
const awgRanges: Record<string, string> = {
  h1: "h1",
  h2: "h2",
  h3: "h3",
  h4: "h4",
  contentpaddingaddition: "content_padding_addition",
  rekeyaftertime: "rekey_after_time",
  rekeytimeout: "rekey_timeout",
  rejectaftertime: "reject_after_time",
  keepalivetimeout: "keepalive_timeout",
  maxhandshakeattempts: "max_handshake_attempts",
};
const awgStrings: Record<string, string> = {
  i1: "i1",
  i2: "i2",
  i3: "i3",
  i4: "i4",
  i5: "i5",
  ip: "ip",
  id: "id",
  ib: "ib",
};
const awgBools: Record<string, string> = {
  randomtrailers: "random_trailers",
  disablecookies: "disable_cookies",
};
const awgKeys = new Set([
  ...Object.keys(awgInts),
  ...Object.keys(awgRanges),
  ...Object.keys(awgStrings),
  ...Object.keys(awgBools),
  "headerprotectionkey",
]);
const normConfKey = (key: string) =>
  key.trim().toLowerCase().replace(/[ _-]/g, "");
/** True when the .conf carries any AmneziaWG obfuscation key. */
export function isAmneziaWG(text: string): boolean {
  let inIface = false;
  for (const raw of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = raw.trim();
    const section = line.match(/^\[([^\]]+)\]$/);
    if (section) {
      inIface = ["interface", "device"].includes(
        section[1].trim().toLowerCase(),
      );
      continue;
    }
    if (!inIface) continue;
    const eq = line.indexOf("=");
    if (eq > 0 && awgKeys.has(normConfKey(line.slice(0, eq)))) return true;
  }
  return false;
}
/*
 * WireGuard / AmneziaWG .conf (wg-quick INI) -> sing-box wireguard or
 * awg endpoint. A file carrying any AmneziaWG obfuscation key (Jc, S1,
 * H1, I1, HeaderProtectionKey, RandomTrailers, ...) imports as
 * AmneziaWG with every value kept; a plain file stays WireGuard.
 * AmneziaWG 3.x may put its keys in a [Device] section instead of
 * [Interface]; both are read. Returns null when the text is not a
 * WireGuard config; throws a message key (translated by the UI) when
 * it looks like one but is incomplete or invalid. Script hooks
 * (PostUp/PostDown/Table/...) are never carried over or executed. The
 * Interface DNS list rides along as `dns` on the endpoint; the Rust
 * config builder consumes it (see config.rs) and strips it before the
 * config reaches the core.
 */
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
  let commentName = "";
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
      // Providers name the server in a "# Name = ..." comment.
      const named = trimmed.match(/^[#;]\s*name\s*=\s*(.+)$/i);
      if (named && !commentName) commentName = named[1].trim();
      continue;
    }
    const clean = line.replace(/(^|\s)[#;].*$/, "").trim();
    if (!clean) continue;
    const section = clean.match(/^\[([^\]]+)\]$/);
    if (section) {
      const kind = section[1].trim().toLowerCase();
      if (kind === "interface" || kind === "device") {
        // AmneziaWG 3.x moves obfuscation into [Device]; it describes
        // the same device as [Interface], which stays mandatory.
        if (kind === "interface") sawInterface = true;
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
    const key = normConfKey(clean.slice(0, eq));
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
  /*
   * The awg obfuscation block from the [Interface]/[Device] keys, or
   * null when the file is plain WireGuard. Values are validated here
   * so a bad file fails at import with a clear message instead of at
   * connect time inside the core.
   */
  const range = (value: string) => {
    const parts = value.split("-").map((x) => x.trim());
    if (
      parts.length < 1 ||
      parts.length > 2 ||
      parts.some((x) => !/^\d+$/.test(x) || Number(x) > 4294967295)
    )
      bad("Invalid WireGuard configuration");
    if (parts.length === 2 && Number(parts[1]) < Number(parts[0]))
      bad("Invalid WireGuard configuration");
    return parts.map((x) => String(Number(x))).join("-");
  };
  const awg: Obj = {};
  for (const [conf, field] of Object.entries(awgInts)) {
    const value = one(iface, conf);
    if (value) awg[field] = integer(value, 0, 65535, "Invalid WireGuard configuration");
  }
  if (awg.jmin !== undefined && awg.jmax !== undefined && awg.jmax < awg.jmin)
    bad("Invalid WireGuard configuration");
  for (const [conf, field] of Object.entries(awgRanges)) {
    const value = one(iface, conf);
    if (value) awg[field] = range(value);
  }
  // The four header values must not overlap each other.
  const headers = ["h1", "h2", "h3", "h4"]
    .filter((f) => awg[f])
    .map((f) => {
      const parts = String(awg[f]).split("-").map(Number);
      return [parts[0], parts[parts.length - 1]];
    });
  for (let i = 0; i < headers.length; i++)
    for (let j = i + 1; j < headers.length; j++)
      if (headers[i][0] <= headers[j][1] && headers[j][0] <= headers[i][1])
        bad("Invalid WireGuard configuration");
  for (const [conf, field] of Object.entries(awgStrings)) {
    const value = one(iface, conf);
    if (value) awg[field] = value;
  }
  for (const [conf, field] of Object.entries(awgBools)) {
    const value = one(iface, conf).toLowerCase();
    if (!value) continue;
    if (["true", "on", "yes", "1", "enabled"].includes(value)) awg[field] = true;
    else if (["false", "off", "no", "0", "disabled"].includes(value))
      awg[field] = false;
    else bad("Invalid WireGuard configuration");
  }
  const headerKey = one(iface, "headerprotectionkey");
  if (headerKey) {
    /*
     * The core wants the header protection key as 64 hex digits;
     * .conf files carry it base64 (what awg genkey emits) or hex.
     */
    if (/^[0-9a-f]{64}$/i.test(headerKey))
      awg.header_protection_key = headerKey.toLowerCase();
    else {
      let hex = "";
      try {
        const bytes = atob(headerKey);
        if (bytes.length !== 32) bad("Invalid WireGuard configuration");
        hex = [...bytes]
          .map((c) => c.charCodeAt(0).toString(16).padStart(2, "0"))
          .join("");
      } catch (e) {
        if (e instanceof Error && e.message === "Invalid WireGuard configuration")
          throw e;
        bad("Invalid WireGuard configuration");
      }
      awg.header_protection_key = hex;
    }
  }
  const amnezia = Object.keys(awg).length > 0;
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
            // The awg endpoint spells it preshared_key, wireguard
            // pre_shared_key.
            [amnezia ? "preshared_key" : "pre_shared_key"]: key32(
              preshared,
              "Invalid WireGuard preshared key",
            ),
          }
        : {}),
      allowed_ips: allowed.length
        ? allowed.map((v) => cidr(v, "Invalid WireGuard AllowedIPs"))
        : ["0.0.0.0/0", "::/0"],
      ...(keepalive && keepalive.toLowerCase() !== "off"
        ? {
            /*
             * AmneziaWG 3.x writes a range ("25-35"); the core takes
             * a fixed interval, so the lower bound is used and the
             * NAT mapping stays alive either way.
             */
            persistent_keepalive_interval: integer(
              range(keepalive).split("-")[0],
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
      .slice(0, 60) ||
    commentName
      .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
      .trim()
      .slice(0, 60) ||
    peers[0].address;
  const mtu = one(iface, "mtu");
  const listenPort = one(iface, "listenport");
  return {
    type: amnezia ? "awg" : "wireguard",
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
    ...(amnezia ? { awg } : {}),
    ...(dns.length ? { dns } : {}),
  };
}
/*
 * Native sing-box JSON holding only WireGuard/AmneziaWG endpoints
 * (e.g. an edited or shared .conf import, whose endpoint carries the
 * Interface `dns` list) is kept local too, so the core never sees
 * that extra field and the DNS list survives the round trip. Anything
 * else returns null and keeps going through the core parser.
 */
export function nativeWireGuard(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "wireguard" || parsed?.type === "awg"
      ? [parsed]
      : Array.isArray(parsed?.endpoints) && !(parsed.outbounds?.length > 0)
        ? parsed.endpoints
        : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        (e?.type === "wireguard" || e?.type === "awg") &&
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
/*
 * ---- Smart DNS (`dns://`) ----
 * DNS-only profiles with no proxy outbound. Authenticated DoH (`type=https`)
 * embeds a per-subscription credential in `path` (e.g. `/q/<id>/<token>`),
 * so the server auto-registers the caller's IP on DNS queries without any
 * client-side IP-registration API call. Treat `path` as a secret credential:
 * never log it or include it in shared JSON.
 */
export const smartDnsTransports = [
  "https",
  "h3",
  "tls",
  "quic",
  "tcp",
  "udp",
] as const;
const smartDnsRank: Record<string, number> = {
  https: 0,
  h3: 1,
  tls: 2,
  quic: 3,
  tcp: 4,
  udp: 5,
};
export const isSmartDns = (
  node?: Pick<Server, "raw" | "isDnsOnly"> | null,
): boolean =>
  !!node && (node.isDnsOnly === true || node.raw?.type === "smartdns");
export function smartDnsLabel(transport: unknown): string {
  switch (String(transport || "").toLowerCase()) {
    case "https":
      return "DoH";
    case "h3":
      return "DoH3";
    case "tls":
      return "DoT";
    case "quic":
      return "DoQ";
    case "tcp":
      return "TCP";
    case "udp":
      return "UDP";
    default:
      return "";
  }
}
function percentDecodeStrict(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input;
  }
}
/** Parse one `dns://` URI into a `smartdns` node object, or null if invalid. */
export function parseDnsUri(line: string): Obj | null {
  const trimmed = line.trim();
  if (!/^dns:\/\//i.test(trimmed) || /[\u0000-\u001f]/.test(trimmed)) return null;
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  if (u.protocol !== "dns:" || u.username || u.password) return null;
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (!host || /\s/.test(host)) return null;
  let port: number | undefined;
  if (u.port) {
    const parsed = Number(u.port);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) return null;
    port = parsed;
  }
  let transport = "";
  let path = "";
  if (u.search) {
    for (const pair of u.search.slice(1).split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const k = (eq === -1 ? pair : pair.slice(0, eq)).toLowerCase();
      const v = eq === -1 ? "" : pair.slice(eq + 1);
      if (k === "type") {
        const t = percentDecodeStrict(v).trim().toLowerCase();
        if (!(smartDnsTransports as readonly string[]).includes(t)) return null;
        transport = t;
      } else if (k === "path") {
        path = percentDecodeStrict(v);
      }
    }
  }
  if (!transport) return null;
  const frag = u.hash
    ? percentDecodeStrict(u.hash.slice(1))
        .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
        .trim()
        .slice(0, 60)
    : "";
  const out: Obj = {
    type: "smartdns",
    tag: frag || host,
    server: host,
    transport,
  };
  if (port !== undefined) out.server_port = port;
  // `path` is allowed ONLY for `https` and `h3`.
  if (path && (transport === "https" || transport === "h3")) {
    const normalized = path.startsWith("/") ? path : "/" + path;
    if (/[\u0000-\u001f]/.test(normalized)) return null;
    out.path = normalized;
  }
  return out;
}
/**
 * Separate `dns://` lines from a (possibly Base64-encoded) subscription body.
 * Returns `entries` sorted with `https` (DoH) first so auto-IP registration
 * resolvers are preferred over plain UDP.
 */
export function extractSmartDns(raw: string): { rest: string; entries: Obj[] } {
  const text = decodeLayers(raw);
  const entries: Obj[] = [];
  const other: string[] = [];
  let sawDns = false;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (/^dns:\/\//i.test(trimmed)) {
      sawDns = true;
      const parsed = parseDnsUri(trimmed);
      if (parsed) entries.push(parsed);
      continue;
    }
    if (trimmed) other.push(line);
  }
  if (!sawDns) return { rest: raw, entries: [] };
  entries.sort(
    (a, b) => (smartDnsRank[a.transport] ?? 9) - (smartDnsRank[b.transport] ?? 9),
  );
  return { rest: other.join("\n"), entries };
}
/** Recognize a native Smart DNS JSON export, or return null. */
export function nativeSmartDns(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "smartdns"
      ? [parsed]
      : Array.isArray(parsed?.outbounds) && !(parsed.endpoints?.length > 0)
        ? parsed.outbounds
        : null;
  if (
    !entries?.length ||
    !entries.every((e: Obj) => e?.type === "smartdns" && !profileError(e))
  )
    return null;
  return { outbounds: entries };
}
/** Strip secret DoH/DoH3 `path` credentials before exporting/sharing JSON. */
export function stripSmartDnsSecrets(nodes: Server[]): {
  nodes: Server[];
  stripped: boolean;
} {
  let stripped = false;
  const cleaned = nodes.map((n) => {
    if (!isSmartDns(n) || !n.raw?.path) return n;
    stripped = true;
    const { path: _secret, ...rest } = n.raw;
    return { ...n, raw: rest };
  });
  return { nodes: cleaned, stripped };
}
/*
 * Manual Smart DNS form fields -> `smartdns` node object (same shape as
 * `parseDnsUri`). Accepts both plain DNS (UDP/TCP/DoT/DoQ) and DoH/DoH3.
 */
export interface SmartDnsFields {
  tag: string;
  transport: string; // udp | https | h3 | tls | quic | tcp
  server: string;
  port: string;
  path: string;
}
export function smartDnsFields(raw: Obj): SmartDnsFields {
  const transport = String(raw?.transport || "").toLowerCase();
  return {
    tag: String(raw?.tag || ""),
    transport: (smartDnsTransports as readonly string[]).includes(transport)
      ? transport
      : "udp",
    server: String(raw?.server || ""),
    port: raw?.server_port ? String(raw.server_port) : "",
    path: String(raw?.path || ""),
  };
}
export function smartDnsManual(f: SmartDnsFields): {
  raw?: Obj;
  error: string;
} {
  const server = f.server.trim().replace(/^\[|\]$/g, "");
  if (!server || /\s/.test(server))
    return { error: "Missing Smart DNS server" };
  const transport = f.transport.trim().toLowerCase();
  if (!(smartDnsTransports as readonly string[]).includes(transport))
    return { error: "Invalid Smart DNS transport" };
  let port: number | undefined;
  const portText = f.port.trim();
  if (portText) {
    if (!/^\d+$/.test(portText)) return { error: "Invalid server port" };
    const n = Number(portText);
    if (!Number.isInteger(n) || n < 1 || n > 65535)
      return { error: "Invalid server port" };
    port = n;
  }
  const raw: Obj = {
    type: "smartdns",
    tag:
      f.tag
        .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
        .trim()
        .slice(0, 60) || server,
    server,
    transport,
  };
  if (port !== undefined) raw.server_port = port;
  const rawPath = f.path.trim();
  if (rawPath && (transport === "https" || transport === "h3")) {
    const normalized = rawPath.startsWith("/") ? rawPath : "/" + rawPath;
    if (/[\u0000-\u001f]/.test(normalized))
      return { error: "Invalid Smart DNS path" };
    raw.path = normalized;
  }
  return { raw, error: "" };
}

/*
 * Peel up to three Base64 layers (a subscription body, or a Base64
 * wrapped WireGuard/OpenVPN/SIP008 file) so content sniffing below
 * sees the real format, whatever the file name claimed.
 */
export function decodeLayers(raw: string) {
  let text = raw.trim();
  for (let n = 0; n < 3 && /^[a-z0-9+/_=\s-]+$/i.test(text); n++) {
    try {
      const b = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
      const x = new TextDecoder("utf-8", { fatal: true })
        .decode(Uint8Array.from(b, (c) => c.charCodeAt(0)))
        .trim();
      if (!x || x === text) break;
      text = x;
    } catch {
      break;
    }
  }
  return text;
}
/*
 * Normalize imported text into sing-box JSON when it is a locally
 * understood format (WireGuard, OpenVPN, SIP008, plain outbound JSON);
 * anything else is returned untouched for the core parser.
 */
export function normalize(raw: string, name = "") {
  let text = raw.trim();
  const wg = wireguard(text, name);
  if (wg) return JSON.stringify({ endpoints: [wg] });
  const ovpn = openvpn(text, name);
  if (ovpn) return JSON.stringify({ endpoints: [ovpn] });
  const sip = sip008(text);
  if (sip) return JSON.stringify(sip);
  text = decodeLayers(text);
  const wg2 = wireguard(text, name);
  if (wg2) return JSON.stringify({ endpoints: [wg2] });
  const ovpn2 = openvpn(text, name);
  if (ovpn2) return JSON.stringify({ endpoints: [ovpn2] });
  const sip2 = sip008(text);
  if (sip2) return JSON.stringify(sip2);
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
/*
 * Server names are shown exactly as the config carries them: the
 * Hiddify (x-ray, sing-box) core appends its own " § N" suffix to
 * make tags unique, and that suffix is stripped, but no number is
 * ever added back. Two servers with the same name therefore show
 * the identical original name, on import, refresh, merge and load
 * alike. The one exception is a trailing " (N)" left by a build
 * that numbered duplicates: it is removed only when the same
 * source also holds the plain base name (Name next to Name (2)),
 * so a genuinely unique config named "Name (2)" keeps its name.
 * Ids are never touched, so the selection and favorites survive.
 */
function normalizeNames(nodes: Server[]): Server[] {
  const stripped = nodes.map((node) => {
    const name = String(node.name || "")
      .replace(/\s*§\s*\d+$/, "")
      .trim();
    return name === node.name ? node : { ...node, name };
  });
  const present = new Set(stripped.map((n) => n.name));
  return stripped.map((node) => {
    const match = node.name.match(/^(.*?)\s*\((\d+)\)$/);
    if (!match || Number(match[2]) < 2) return node;
    const base = match[1].trim();
    return base && present.has(base) ? { ...node, name: base } : node;
  });
}
/*
 * Stored data from older builds can still carry a trailing core
 * " § N" suffix (or a duplicate-generated " (N)"): normalize the
 * names per source on load. Ids, the selection, stars and
 * settings are left untouched; the normalized names persist with
 * the next save.
 */
export function normalizeStoredNames(data: Store): Store {
  return {
    ...data,
    sources: data.sources.map((x) => ({ ...x, nodes: normalizeNames(x.nodes) })),
  };
}
/*
 * The source (subscription, local subscription or standalone
 * profile/group) that owns the selected config, for opening the
 * server list filtered to it. "" means "all profiles": no
 * selection, or a stale selection that no source owns anymore.
 */
export function selectedSourceId(data: Store): string {
  if (!data.selected) return "";
  return (
    data.sources.find((x) => x.nodes.some((n) => n.id === data.selected))
      ?.id || ""
  );
}
/*
 * The name an edit form starts with: always the config's own saved
 * name, never the subscription/local-group name that holds it.
 * The source name is only for editing a whole subscription/profile
 * (no single config); opening an edit form must not rename the
 * config by itself. Regression: Aether/Psiphon/Tor edits used to
 * start from source.name, so the Name field showed the group name
 * and saving renamed the config to it.
 */
export function initialEditName(
  node: Server | undefined,
  source: Source | undefined,
): string {
  return node?.name ?? source?.name ?? "";
}
/*
 * The source name after saving one edited config: a local
 * subscription (even with a single config) and any multi-config
 * source keep their own name; only a standalone single-config
 * profile mirrors its config's name.
 */
export function editedSourceName(source: Source, configName: string): string {
  return source.local || source.nodes.length > 1
    ? source.name
    : configName;
}
/** Flatten a parsed config's outbounds/endpoints into server rows. */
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
      raw.type === "smartdns" ? raw.transport : undefined,
      /*
       * Aether profiles carry a stable id so renaming or editing the
       * settings keeps the node (and the selection) instead of
       * silently becoming a different server.
       */
      raw.type === "aether"
        ? raw.aether_id || name
        : raw.type === "psiphon"
          ? raw.psiphon_id || name
          : raw.type === "tor"
            ? raw.tor_id || name
            : name,
      raw.peers?.[0]?.address,
    ]);
    let hash = 2166136261;
    for (const c of identity)
      hash = Math.imul(hash ^ c.charCodeAt(0), 16777619);
    const id = sourceId + "-" + (hash >>> 0).toString(36);
    let suffix = 0;
    while (nodes.some((x) => x.id === id + "-" + suffix)) suffix++;
    const dnsOnly = raw.type === "smartdns";
    nodes.push({
      id: id + "-" + suffix,
      name,
      raw,
      endpoint: ep.includes(raw),
      ...(dnsOnly ? { isDnsOnly: true } : {}),
      deps,
    });
    if (nodes.length > 1500) throw Error("Maximum 1,500 servers per source");
  }
  if (!nodes.length) throw Error("No supported servers");
  return nodes;
}
/** Insert or replace one source, keeping stars and selection valid. */
export function replaceSource(data: Store, source: Source): Store {
  /*
   * Normalize names in the incoming source here as well, so a
   * merge into an existing local subscription (or a pencil edit)
   * cannot reintroduce a core " § N" suffix or a leftover
   * duplicate-generated " (N)".
   */
  const normalized = { ...source, nodes: normalizeNames(source.nodes) };
  const sources = data.sources.some((x) => x.id === source.id)
    ? data.sources.map((x) => (x.id === source.id ? normalized : x))
    : [...data.sources, normalized];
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
/** ISO country code guessed from a server name's flag emoji, if any. */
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
/** Human-readable byte count for the traffic figures. */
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

/*
 * ---- Aether (bundled Cloudflare WARP core) ----
 * A named profile with no server or config file: Aether registers a free
 * WARP identity itself, scans for a reachable Cloudflare gateway and
 * serves SOCKS5 on loopback; the Rust side spawns it and rewrites the
 * node to a plain socks outbound. Settings mirror the upstream CLI
 * (CluvexStudio/Aether v2.5.0, aether/src/cli.rs) and are re-validated
 * in Rust before any of them reaches the command line.
 */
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
/** Coerce a stored raw node into complete Aether settings. */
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

/*
 * ---- OpenVPN (.ovpn), OpenConnect and IKEv2 ----
 * All three run inside the bundled sing-box (Hiddify) core as
 * endpoints (openconnect, openvpn-client, ikev2-client): no extra
 * binary, no subprocess, so TUN mode needs no process loop guard for
 * them — the core dials their servers through the physical interface
 * exactly like a WireGuard endpoint. Credentials and certificates
 * stay in the app vault with the rest of the profile and are never
 * logged. The .ovpn converter below maps the client directives a
 * provider file normally carries onto the core's endpoint options;
 * script hooks (up/down/plugin/...) and external file references are
 * never executed or read — inline <ca>/<cert>/<key> blocks are used.
 */
export const isOpenVPN = (text: string) =>
  !isWireGuard(text) &&
  /^[ \t]*remote[ \t]+\S+/im.test(text) &&
  /^[ \t]*(client|dev[ \t]+tun|proto[ \t]+(udp|tcp)|auth-user-pass|tls-(auth|crypt)|<ca>|<cert>|<key>|cipher[ \t]|data-ciphers[ \t])/im.test(
    text,
  );
export function openvpn(raw: string, name = ""): Obj | null {
  const text = raw.replace(/^\uFEFF/, "");
  if (!isOpenVPN(text)) return null;
  const bad = (key: string): never => {
    throw Error(key);
  };
  const blocks: Record<string, string> = {};
  const body = text.replace(
    /<([a-z0-9-]+)>([\s\S]*?)<\/\1>/gi,
    (_m, tag: string, inner: string) => {
      blocks[tag.toLowerCase()] = inner.trim();
      return "";
    },
  );
  const remotes: { server: string; server_port: number; network?: string }[] =
    [];
  const out: Obj = { type: "openvpn-client" };
  const tls: Obj = {};
  let defaultPort = 1194,
    network = "",
    keyDirection = "",
    wrapType = "",
    wrapKey = "",
    username = "",
    password = "",
    authUserPass = false;
  const dns: string[] = [];
  const int = (v: string, min: number, max: number, key: string) => {
    if (!/^\d+$/.test(v) || Number(v) < min || Number(v) > max) bad(key);
    return Number(v);
  };
  for (const line of body.split(/\r?\n/)) {
    const clean = line.replace(/^\s*[#;].*$/, "").trim();
    if (!clean) continue;
    const parts = clean.match(/"([^"]*)"|'([^']*)'|\S+/g) || [];
    const args = parts.map((x) => x.replace(/^["']|["']$/g, ""));
    const [directive, ...rest] = args;
    const key = directive.toLowerCase().replace(/^--/, "");
    const value = rest[0] || "";
    switch (key) {
      case "dev":
        if (/^tap/i.test(value))
          bad("OpenVPN TAP mode is not supported; use a TUN (dev tun) profile");
        break;
      case "proto":
        network = value.toLowerCase();
        break;
      case "port":
        defaultPort = int(value, 1, 65535, "Invalid OpenVPN port");
        break;
      case "remote": {
        if (!value) bad("OpenVPN configuration is missing remote");
        const port = rest[1]
          ? int(rest[1], 1, 65535, "Invalid OpenVPN port")
          : defaultPort;
        remotes.push({
          server: value,
          server_port: port,
          ...(rest[2] ? { network: rest[2].toLowerCase() } : {}),
        });
        break;
      }
      case "remote-random":
        out.remote_random = true;
        break;
      case "auth-user-pass": {
        /*
         * Bare `auth-user-pass` (or a credentials file name, which is
         * never read from disk) means the server expects a username
         * and password the file itself does not carry. Remember that
         * as auth_user_pass so the import still succeeds and the app
         * can ask for the credentials when connecting instead of
         * handing the core a profile it cannot authenticate. The
         * flag is stripped in Rust before the core sees the endpoint.
         */
        authUserPass = true;
        // Only the inline <auth-user-pass> block carries credentials;
        const lines = (blocks["auth-user-pass"] || "")
          .split(/\r?\n/)
          .map((x) => x.trim())
          .filter(Boolean);
        if (lines.length) [username, password] = [lines[0], lines[1] || ""];
        break;
      }
      case "cipher":
        /*
         * In TLS mode the core rejects `cipher` (it is the static-key
         * cipher there); a provider file's cipher is the negotiated
         * fallback, which is data_ciphers_fallback. Static-key mode
         * is detected below and restores it.
         */
        out.data_ciphers_fallback = value;
        out.cipher = value;
        break;
      case "data-ciphers":
      // ncp-ciphers is the pre-2.5 name providers (e.g. Windscribe)
      // still ship; it is the same negotiated cipher list.
      case "ncp-ciphers":
        if (key === "data-ciphers" || !out.data_ciphers)
          out.data_ciphers = value.split(":").filter(Boolean);
        break;
      case "data-ciphers-fallback":
        out.data_ciphers_fallback = value;
        break;
      case "auth":
        out.auth = value;
        break;
      case "compress":
        if (value) out.compression = value === "lz4" ? "lz4" : value;
        break;
      case "comp-lzo":
        out.compression_lzo = value || "yes";
        break;
      case "key-direction":
        keyDirection = value === "0" ? "server" : "client";
        break;
      case "tls-auth":
        wrapType = "tls_auth";
        if (rest[1] === "0" || rest[1] === "1")
          keyDirection = rest[1] === "0" ? "server" : "client";
        break;
      case "tls-crypt":
        wrapType = "tls_crypt";
        break;
      case "tls-crypt-v2":
        wrapType = "tls_crypt_v2";
        break;
      case "secret":
        out.mode = "static_key";
        if (rest[1] === "0" || rest[1] === "1")
          out.key_direction = rest[1] === "0" ? "server" : "client";
        break;
      case "ifconfig":
        if (value) out.address = [`${value}/32`];
        if (rest[1]) out.peer_address = rest[1];
        break;
      case "tun-mtu":
        out.mtu = int(value, 576, 9000, "Invalid OpenVPN MTU");
        break;
      case "fragment":
        out.fragment = int(value, 0, 65535, "Invalid OpenVPN fragment");
        break;
      case "mssfix":
        if (value) out.mss_fix = int(value, 0, 65535, "Invalid OpenVPN MSS");
        break;
      case "ping":
        out.ping_interval = `${int(value, 1, 3600, "Invalid OpenVPN ping")}s`;
        break;
      case "ping-restart":
        out.ping_restart = `${int(value, 0, 3600, "Invalid OpenVPN ping")}s`;
        break;
      case "reneg-sec": {
        // Providers ship values far past a day (Windscribe: 432000,
        // five days); 0 disables renegotiation, as on Android.
        const reneg = int(value, 0, 31536000, "Invalid OpenVPN renegotiation");
        if (reneg === 0) out.renegotiate_disabled = true;
        else out.renegotiate_interval = `${reneg}s`;
        break;
      }
      case "explicit-exit-notify":
        out.explicit_exit_notify = int(
          value || "1",
          0,
          255,
          "Invalid OpenVPN exit notify",
        );
        break;
      case "route-nopull":
        out.route_no_pull = true;
        break;
      case "redirect-gateway":
        out.redirect_gateway = true;
        if (rest.length) out.redirect_gateway_flags = rest;
        break;
      case "verify-x509-name":
        if (value) tls.server_name = value;
        if (rest[1]) tls.server_name_type = rest[1];
        break;
      case "remote-cert-tls":
        if (value) tls.remote_certificate_tls = value;
        break;
      case "remote-cert-eku":
        if (value) tls.remote_certificate_eku = value;
        break;
      case "ns-cert-type":
        if (value) tls.ns_certificate_type = value;
        break;
      case "tls-version-min":
        if (value) tls.version_min = value;
        break;
      case "tls-version-max":
        if (value) tls.version_max = value;
        break;
      case "tls-cipher":
        if (value) tls.cipher = value;
        break;
      case "tls-groups":
        if (value) tls.groups = value;
        break;
      case "dhcp-option":
        if (value.toUpperCase() === "DNS" && rest[1]) dns.push(rest[1]);
        break;
      default:
        /*
         * Everything else (resolv-retry, nobind, persist-*, verb,
         * script hooks, management, setenv, ...) is either handled by
         * the core itself or deliberately never carried over.
         */
        break;
    }
  }
  if (!remotes.length) bad("OpenVPN configuration is missing remote");
  if (blocks["auth-user-pass"]) authUserPass = true;
  if (blocks.ca) tls.certificate = blocks.ca;
  if (blocks.cert) tls.client_certificate = blocks.cert;
  if (blocks.key) tls.client_key = blocks.key;
  wrapKey =
    blocks["tls-auth"] || blocks["tls-crypt"] || blocks["tls-crypt-v2"] || "";
  if (wrapKey) {
    if (!wrapType)
      wrapType = blocks["tls-crypt-v2"]
        ? "tls_crypt_v2"
        : blocks["tls-crypt"]
          ? "tls_crypt"
          : "tls_auth";
    tls.control_wrap = {
      type: wrapType,
      key: wrapKey,
      ...(keyDirection ? { direction: keyDirection } : {}),
    };
  }
  if (blocks.secret) {
    out.mode = "static_key";
    out.static_key = blocks.secret;
    delete out.data_ciphers_fallback;
  } else {
    delete out.cipher;
  }
  const first = remotes[0];
  const tag =
    name
      .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
      .trim()
      .slice(0, 60) || first.server;
  return {
    ...out,
    tag,
    server: first.server,
    server_port: first.server_port,
    ...(network ? { network } : {}),
    ...(remotes.length > 1 ? { servers: remotes } : {}),
    ...(username ? { username } : {}),
    ...(password ? { password } : {}),
    ...(authUserPass ? { auth_user_pass: true } : {}),
    ...(Object.keys(tls).length ? { tls } : {}),
    /*
     * Like the WireGuard Interface DNS list: consumed by the Rust
     * config builder as the tunnel resolver, stripped before the
     * core sees the endpoint.
     */
    ...(dns.length ? { dns } : {}),
  };
}

/*
 * An OpenVPN profile still needs its username/password when it was
 * imported from an `auth-user-pass` .ovpn without inline credentials
 * (auth_user_pass) and either field is empty. Profiles imported
 * before that flag existed carry no marker; those are recognised by
 * having neither credentials nor a client certificate (a
 * certificate-only profile never prompts). A missing username or
 * password is not an import/edit error: the profile imports fine,
 * the credentials are asked for at connect time, and they stay
 * editable from the pencil (Edit) form.
 */
export function openvpnNeedsCredentials(raw: Obj): boolean {
  if (!raw || raw.type !== "openvpn-client") return false;
  if (String(raw.username || "").trim() && String(raw.password || ""))
    return false;
  if (raw.auth_user_pass) return true;
  return !raw.tls?.client_certificate && !raw.tls?.client_key;
}
// The raw config inside a node that needs OpenVPN credentials: the
// node itself, or the server embedded in a Psiphon chain profile.
export function openvpnCredentialTarget(raw: Obj): Obj | null {
  if (openvpnNeedsCredentials(raw)) return raw;
  const server = raw?.psiphon?.server;
  return server && openvpnNeedsCredentials(server) ? server : null;
}
export function withOpenVPNCredentials(
  raw: Obj,
  username: string,
  password: string,
): Obj {
  if (raw?.type === "openvpn-client")
    return { ...raw, username, password, auth_user_pass: true };
  const server = raw?.psiphon?.server;
  if (server?.type === "openvpn-client")
    return {
      ...raw,
      psiphon: {
        ...raw.psiphon,
        server: { ...server, username, password, auth_user_pass: true },
      },
    };
  return raw;
}
/*
 * Native sing-box JSON holding only OpenVPN endpoints (an edited,
 * shared or re-imported .ovpn profile) is kept local, like native
 * WireGuard/Aether JSON: the endpoint carries app-only fields the
 * core parser knows nothing about (auth_user_pass, the imported
 * `dns` list), and sending it through the parser could reject the
 * edit or silently drop the flag that makes the app ask for
 * credentials at connect time.
 */
export function nativeOpenVPN(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "openvpn-client"
      ? [parsed]
      : Array.isArray(parsed?.endpoints) && !(parsed.outbounds?.length > 0)
        ? parsed.endpoints
        : null;
  if (
    !entries?.length ||
    !entries.every((e: Obj) => e?.type === "openvpn-client" && !profileError(e))
  )
    return null;
  return { endpoints: entries };
}

/*
 * SIP008 (Shadowsocks online config): {"servers":[{...}]} or a single
 * server object. The core parser does not read it, so it is converted
 * locally like WireGuard/OpenVPN.
 */
export function sip008(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed?.servers)
    ? parsed.servers
    : parsed?.server && parsed?.method
      ? [parsed]
      : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        typeof e?.server === "string" &&
        Number.isInteger(e?.server_port) &&
        typeof e?.method === "string" &&
        typeof e?.password === "string",
    )
  )
    return null;
  return {
    outbounds: entries.map((e: Obj) => ({
      type: "shadowsocks",
      tag: String(e.remarks || e.tag || e.server).slice(0, 60),
      server: e.server,
      server_port: e.server_port,
      method: e.method,
      password: e.password,
      ...(e.plugin ? { plugin: e.plugin } : {}),
      ...(e.plugin_opts || e.plugin_options
        ? { plugin_opts: e.plugin_opts || e.plugin_options }
        : {}),
    })),
  };
}

/*
 * Content sniffing for File/Text import: the format is decided by
 * what is inside the file, never by its extension alone, so a
 * WireGuard/AmneziaWG .conf renamed to .txt (or an .ovpn named
 * .json) still
 * imports correctly.
 */
export function detectFormat(raw: string): string {
  const text = decodeLayers(raw);
  if (isAmneziaWG(text)) return "amneziawg";
  if (isWireGuard(text)) return "wireguard";
  if (isOpenVPN(text)) return "openvpn";
  if (sip008(text)) return "sip008";
  if (/^[ \t]*(proxies|proxy-groups)[ \t]*:/m.test(text)) return "clash";
  if (/^\s*[{[]/.test(text)) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed?.proxies)) return "clash";
      return "json";
    } catch {
      return "text";
    }
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//im.test(text)) return "links";
  return "text";
}

/*
 * Manual WireGuard form fields -> sing-box wireguard endpoint, the
 * same shape the .conf importer produces (including the Interface
 * DNS list the Rust builder consumes). Returns a message key in
 * `error` instead of throwing so the form can show it inline.
 */
export interface WireGuardFields {
  tag: string;
  privateKey: string;
  address: string;
  dns: string;
  mtu: string;
  publicKey: string;
  presharedKey: string;
  endpointHost: string;
  endpointPort: string;
  allowedIps: string;
  keepalive: string;
}
export function wireguardFields(raw: Obj): WireGuardFields {
  const peer = raw?.peers?.[0] || {};
  const list = (v: any) => (Array.isArray(v) ? v.join(", ") : v || "");
  return {
    tag: raw?.tag || "",
    privateKey: raw?.private_key || "",
    address: list(raw?.address),
    dns: list(raw?.dns),
    mtu: raw?.mtu ? String(raw.mtu) : "",
    publicKey: peer.public_key || "",
    presharedKey: peer.pre_shared_key || peer.preshared_key || "",
    endpointHost: peer.address || "",
    endpointPort: peer.port ? String(peer.port) : "",
    allowedIps: list(peer.allowed_ips),
    keepalive: peer.persistent_keepalive_interval
      ? String(peer.persistent_keepalive_interval)
      : "",
  };
}
export function wireguardManual(f: WireGuardFields): {
  raw?: Obj;
  error: string;
} {
  const split = (v: string) =>
    v
      .split(/[,\n]/)
      .map((x) => x.trim())
      .filter(Boolean);
  const key32 = (v: string) => /^[A-Za-z0-9+/]{43}=$/.test(v.trim());
  if (!key32(f.privateKey)) return { error: "Invalid WireGuard private key" };
  const address = split(f.address);
  if (!address.length)
    return { error: "WireGuard configuration is missing Address" };
  if (!key32(f.publicKey)) return { error: "Invalid WireGuard public key" };
  if (f.presharedKey.trim() && !key32(f.presharedKey))
    return { error: "Invalid WireGuard preshared key" };
  const port = Number(f.endpointPort);
  if (
    !f.endpointHost.trim() ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    return { error: "Invalid WireGuard endpoint" };
  const mtu = f.mtu.trim() ? Number(f.mtu) : 0;
  if (f.mtu.trim() && (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000))
    return { error: "Invalid WireGuard MTU" };
  const keepalive = f.keepalive.trim() ? Number(f.keepalive) : 0;
  if (
    f.keepalive.trim() &&
    (!Number.isInteger(keepalive) || keepalive < 0 || keepalive > 65535)
  )
    return { error: "Invalid WireGuard PersistentKeepalive" };
  const dns = split(f.dns);
  return {
    error: "",
    raw: {
      type: "wireguard",
      tag: f.tag.trim() || f.endpointHost.trim(),
      address,
      private_key: f.privateKey.trim(),
      ...(mtu ? { mtu } : {}),
      peers: [
        {
          address: f.endpointHost.trim(),
          port,
          public_key: f.publicKey.trim(),
          ...(f.presharedKey.trim()
            ? { pre_shared_key: f.presharedKey.trim() }
            : {}),
          allowed_ips: split(f.allowedIps).length
            ? split(f.allowedIps)
            : ["0.0.0.0/0", "::/0"],
          ...(keepalive ? { persistent_keepalive_interval: keepalive } : {}),
        },
      ],
      ...(dns.length ? { dns } : {}),
    },
  };
}

// IP or CIDR check shared by the VPN form validation and the
// custom routing rules (a bare IP is a /32 or /128 host route).
export function isCidr(value: string): boolean {
  const [ip, prefix, ...rest] = value.trim().split("/");
  if (rest.length || !ip) return false;
  const v6 = ip.includes(":");
  const ipOk = v6
    ? /^[0-9a-f:.]+$/i.test(ip) && !ip.includes(":::")
    : ip.split(".").length === 4 &&
      ip
        .split(".")
        .every((x) => /^\d+$/.test(x) && Number(x) <= 255);
  if (!ipOk) return false;
  if (prefix === undefined) return true;
  return /^\d+$/.test(prefix) && Number(prefix) <= (v6 ? 128 : 32);
}
export const cidrOf = (value: string) => {
  const v = value.trim();
  return v.includes("/") ? v : v + (v.includes(":") ? "/128" : "/32");
};
export const csvList = (value: string) =>
  String(value || "")
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);

/*
 * Required-field check for manually created/edited profiles, so a
 * missing server or key is reported in the form instead of as a
 * core startup failure at connect time. Returns a message key.
 */
export function profileError(raw: Obj): string {
  if (!raw?.type) return "Invalid configuration";
  if (raw.type === "wireguard" || raw.type === "awg") {
    if (!raw.private_key)
      return "WireGuard configuration is missing PrivateKey";
    if (!Array.isArray(raw.address) || !raw.address.length)
      return "WireGuard configuration is missing Address";
    const peer = raw.peers?.[0];
    if (!peer?.public_key)
      return "WireGuard configuration is missing PublicKey";
    if (!peer?.address || !peer?.port) return "Invalid WireGuard endpoint";
    return "";
  }
  if (
    [
      "openconnect",
      "openvpn-client",
      "ikev2-client",
      "sstp-client",
      "masque-client",
    ].includes(raw.type) &&
    !String(raw.server || "").trim() &&
    !(Array.isArray(raw.servers) && raw.servers.length)
  )
    return "Missing server";
  if (
    ["sstp-client", "masque-client"].includes(raw.type) &&
    /\s/.test(String(raw.server || ""))
  )
    return "Missing server";
  if (raw.type === "sstp-client") {
    const methods = Array.isArray(raw.auth_methods)
      ? raw.auth_methods
      : raw.auth_methods
        ? [raw.auth_methods]
        : [];
    if (
      methods.some(
        (m: any) =>
          ![
            "mschapv2",
            "mschap",
            "chap",
            "pap",
            "eap-mschapv2",
            "eap-md5",
            "eap-tls",
            "peap",
          ].includes(String(m).toLowerCase()),
      )
    )
      return "Invalid SSTP authentication method";
    if (
      raw.mtu !== undefined &&
      (!Number.isInteger(raw.mtu) || raw.mtu < 576 || raw.mtu > 9000)
    )
      return "Invalid MTU";
  }
  if (raw.type === "masque-client") {
    if (
      raw.version !== undefined &&
      ![1, 2, 3].includes(Number(raw.version))
    )
      return "Invalid MASQUE HTTP version";
    if (raw.path && !String(raw.path).trim().startsWith("/"))
      return "Invalid MASQUE path";
    for (const key of ["address", "advertise_routes"]) {
      const list = Array.isArray(raw[key]) ? raw[key] : raw[key] ? [raw[key]] : [];
      if (list.some((v: any) => !isCidr(String(v))))
        return "Invalid MASQUE address or route";
    }
    if (
      raw.mtu !== undefined &&
      (!Number.isInteger(raw.mtu) || raw.mtu < 576 || raw.mtu > 9000)
    )
      return "Invalid MTU";
  }
  if (raw.type === "tailscale") {
    if (raw.auth_key && /\s/.test(String(raw.auth_key)))
      return "Invalid Tailscale auth key";
    const control = String(raw.control_url || "").trim();
    if (
      control &&
      (!/^https?:\/\//.test(control) || /\s/.test(control))
    )
      return "Invalid Tailscale control URL";
    if (
      (raw.hostname && /\s/.test(String(raw.hostname))) ||
      (raw.exit_node && /\s/.test(String(raw.exit_node)))
    )
      return "Invalid Tailscale hostname or exit node";
    const routes = Array.isArray(raw.advertise_routes)
      ? raw.advertise_routes
      : raw.advertise_routes
        ? [raw.advertise_routes]
        : [];
    if (routes.some((v: any) => !isCidr(String(v))))
      return "Invalid Tailscale advertised route";
  }
  if (
    raw.type === "openvpn-client" &&
    raw.mode !== "static_key" &&
    !raw.tls?.certificate &&
    !raw.tls?.peer_fingerprint
  )
    return "OpenVPN needs a CA certificate; import the .ovpn file or paste the CA under TLS";
  if (raw.type === "awg") {
    if (!raw.private_key)
      return "WireGuard configuration is missing PrivateKey";
    const address = Array.isArray(raw.address) ? raw.address : [raw.address];
    if (!address.filter(Boolean).length)
      return "WireGuard configuration is missing Address";
    const peer = raw.peers?.[0];
    if (!peer?.public_key)
      return "WireGuard configuration is missing PublicKey";
    if (!peer?.address || !peer?.port) return "Invalid WireGuard endpoint";
  }
  if (
    ["juicity", "trusttunnel", "sudoku", "mieru", "shadowquic"].includes(
      raw.type,
    ) &&
    !String(raw.server || "").trim()
  )
    return "Missing server";
  if (raw.type === "juicity" && !raw.uuid) return "Missing UUID";
  if (raw.type === "sudoku" && !raw.key) return "Missing key";
  if (
    raw.type === "mieru" &&
    (!Array.isArray(raw.portBindings) || !raw.portBindings.length)
  )
    return "Mieru needs port bindings";
  if (raw.type === "dnstt") {
    if (!raw.domain || !raw.pubkey) return "DNSTT needs a domain and public key";
    if (!Array.isArray(raw.resolvers) || !raw.resolvers.length)
      return "DNSTT needs at least one resolver";
  }
  if (raw.type === "masterdns") {
    const domains = Array.isArray(raw.domains) ? raw.domains : [raw.domains];
    if (!domains.filter(Boolean).length || !raw.key)
      return "MasterDNS needs a domain and key";
    const resolvers = Array.isArray(raw.resolvers)
      ? raw.resolvers
      : [raw.resolvers];
    if (!resolvers.filter(Boolean).length)
      return "MasterDNS needs at least one resolver";
  }
  if (raw.type === "gooserelay") {
    if (!Array.isArray(raw.script_keys) || !raw.script_keys.length || !raw.tunnel_key)
      return "GooseRelay needs script keys and a tunnel key";
  }
  if (raw.type === "soar" && (!raw.domain || !raw.public_key))
    return "Soar needs a domain and public key";
  if (raw.type === "call") {
    if (
      !["vk", "telemost", "dion", "wbstream", "bitrix"].includes(raw.platform)
    )
      return "Call needs a platform";
    if (!String(raw.join_link || "").trim()) return "Call needs a join link";
  }
  if (raw.type === "bond") {
    const legs = Array.isArray(raw.outbounds) ? raw.outbounds : [];
    if (legs.length < 2) return "Bond needs at least two legs";
    for (const key of ["download_ratio", "upload_ratio"]) {
      const total = legs.reduce(
        (sum: number, leg: Obj) =>
          sum + Number(leg?.[key] || 0) * Number(leg?.count || 1),
        0,
      );
      if (total !== 100) return "Bond ratios must add up to 100";
    }
    if (
      legs.some(
        (leg: Obj) =>
          !leg?.outbound?.type ||
          !supported.includes(leg.outbound.type) ||
          ["bond", "aether", "psiphon", "tor", "smartdns"].includes(leg.outbound.type),
      )
    )
      return "Bond legs must be supported server outbounds";
  }
  if (raw.type === "smartdns") {
    const server = String(raw.server || "").trim();
    if (!server || /\s/.test(server)) return "Missing Smart DNS server";
    if (
      !(smartDnsTransports as readonly string[]).includes(
        String(raw.transport || "").toLowerCase(),
      )
    )
      return "Invalid Smart DNS transport";
    if (raw.path !== undefined && raw.path !== "") {
      const t = String(raw.transport || "").toLowerCase();
      if (t !== "https" && t !== "h3")
        return "Smart DNS path is only allowed for https and h3";
      if (!String(raw.path).startsWith("/") || /[\u0000-\u001f]/.test(String(raw.path)))
        return "Invalid Smart DNS path";
    }
  }
  if (
    raw.server_port !== undefined &&
    (!Number.isInteger(raw.server_port) ||
      raw.server_port < 1 ||
      raw.server_port > 65535)
  )
    return "Invalid server port";
  return "";
}

/*
 * ---- Psiphon (official psiphon-tunnel-core via the Aether core) ----
 * Free Psiphon with optional chaining. The bundled Aether core runs
 * the official Psiphon tunnel core (github.com/psiphon-labs/
 * psiphon-tunnel-core, GPL-3.0) as its pluggable transport and
 * exposes loopback SOCKS5; sing-box dials that, or chains it with
 * any sing-box server (every protocol, not only VLESS) through
 * detour/upstream. Modes:
 *   alone        Psiphon only
 *   server-after traffic -> Psiphon -> selected server -> internet
 *                (server dialed through Psiphon: use when the
 *                server itself is filtered; Psiphon carries TCP,
 *                so UDP-based servers may not work in this mode)
 *   after-server traffic -> selected server -> Psiphon -> internet
 *                (Psiphon dialed through the server: use when
 *                Psiphon itself is filtered)
 *   aether-after traffic -> Psiphon -> Aether WARP -> internet
 *                (WARP dialed through Psiphon, MASQUE over HTTP/2;
 *                WireGuard/gool-classic cannot ride Psiphon's TCP)
 *   after-aether traffic -> Aether WARP -> Psiphon -> internet
 *   tor-after    traffic -> Psiphon -> Tor -> internet
 *                (Tor dialed through the Psiphon SOCKS listener)
 *   after-tor    traffic -> Tor -> Psiphon -> internet
 *                (Psiphon dialed through Tor via --upstream)
 */
export interface PsiphonSettings {
  mode: string;
  region: string; // "" = Psiphon chooses; else ISO country, e.g. DE
  /*
   * The chained sing-box server: either picked from existing
   * profiles or parsed from a pasted link/config (serverLink keeps
   * the pasted text for editing). Any protocol except Aether and
   * Psiphon themselves.
   */
  serverLink: string;
  server: Obj | null;
  aether: AetherSettings;
  // Tor hop settings for the tor-after / after-tor modes.
  torExitCountry: string;
  torBridges: string;
}
/*
 * Exit countries Psiphon servers have been available in, as
 * [ISO code, English name]; the code is the stored region value
 * ("" = Automatic, Psiphon chooses) and the name is translated
 * through the locale table. Availability rotates, so a saved
 * region outside this list still validates and is shown as-is.
 */
export const psiphonRegions: [string, string][] = [
  ["AT", "Austria"],
  ["AU", "Australia"],
  ["BE", "Belgium"],
  ["BG", "Bulgaria"],
  ["BR", "Brazil"],
  ["CA", "Canada"],
  ["CH", "Switzerland"],
  ["CZ", "Czechia"],
  ["DE", "Germany"],
  ["DK", "Denmark"],
  ["EE", "Estonia"],
  ["ES", "Spain"],
  ["FI", "Finland"],
  ["FR", "France"],
  ["GB", "United Kingdom"],
  ["HU", "Hungary"],
  ["ID", "Indonesia"],
  ["IE", "Ireland"],
  ["IN", "India"],
  ["IT", "Italy"],
  ["JP", "Japan"],
  ["LT", "Lithuania"],
  ["LV", "Latvia"],
  ["NL", "Netherlands"],
  ["NO", "Norway"],
  ["PL", "Poland"],
  ["RO", "Romania"],
  ["RS", "Serbia"],
  ["SE", "Sweden"],
  ["SG", "Singapore"],
  ["SK", "Slovakia"],
  ["US", "United States"],
];
export const psiphonModes = [
  "alone",
  "server-after",
  "after-server",
  "aether-after",
  "after-aether",
  "tor-after",
  "after-tor",
];
// Profiles saved by early builds used VLESS-specific names.
const legacyPsiphonModes: Record<string, string> = {
  "vless-after": "server-after",
  "after-vless": "after-server",
};
export const psiphonMode = (mode: unknown): string =>
  legacyPsiphonModes[String(mode)] ||
  (psiphonModes.includes(String(mode)) ? String(mode) : "alone");
export const chainable = (type: unknown): boolean =>
  supported.includes(String(type)) &&
  /*
   * Bond has no detour field, so it cannot be dialed through
   * Psiphon/Tor; Smart DNS is DNS-only with no proxy outbound.
   */
  !["aether", "psiphon", "tor", "bond", "smartdns"].includes(String(type));
export function psiphonError(p: PsiphonSettings): string {
  if (!psiphonModes.includes(psiphonMode(p.mode)))
    return "Invalid Psiphon mode";
  if (p.region && !/^[A-Z]{2}$/.test(p.region.trim().toUpperCase()))
    return "Invalid Psiphon region";
  if (
    ["server-after", "after-server"].includes(psiphonMode(p.mode)) &&
    !chainable(p.server?.type)
  )
    return "Choose a server or paste its link or config for this Psiphon chain mode";
  if (
    psiphonMode(p.mode) === "aether-after" &&
    ["wg", "gool-classic"].includes(p.aether.protocol)
  )
    return "Aether after Psiphon needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride Psiphon";
  if (["aether-after", "after-aether"].includes(psiphonMode(p.mode))) {
    const problem = aetherError(p.aether);
    if (problem) return problem;
  }
  if (["tor-after", "after-tor"].includes(psiphonMode(p.mode))) {
    const country = String(p.torExitCountry || "").trim().toUpperCase();
    if (country && !/^[A-Z]{2}$/.test(country))
      return "Invalid Tor exit country";
    for (const line of String(p.torBridges || "").split(/\r?\n/)) {
      const bridge = line.trim();
      if (!bridge) continue;
      if (/[\u0000-\u001f]/.test(bridge) || !/\S+:\d{1,5}(\s|$)/.test(bridge))
        return "Invalid Tor bridge line";
    }
  }
  return "";
}
/** Coerce a stored raw node into complete Psiphon settings. */
export function psiphonSettings(raw: Obj): PsiphonSettings {
  const p = raw?.psiphon || {};
  const server = p.server || p.vless;
  return {
    mode: psiphonMode(p.mode),
    region: String(p.region || "").toUpperCase(),
    serverLink: String(p.serverLink || p.vlessLink || ""),
    server: server && typeof server === "object" ? server : null,
    aether: aetherSettings({ aether: p.aether || {} }),
    torExitCountry: String(p.torExitCountry || "").toUpperCase(),
    torBridges: String(p.torBridges || ""),
  };
}
export function psiphonRaw(
  name: string,
  settings: PsiphonSettings,
  id = "",
): Obj {
  return {
    type: "psiphon",
    tag:
      name
        .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
        .trim()
        .slice(0, 60) || "Psiphon",
    ...(id ? { psiphon_id: id } : {}),
    psiphon: {
      mode: psiphonMode(settings.mode),
      region: settings.region.trim().toUpperCase(),
      serverLink: settings.serverLink.trim(),
      server: settings.server,
      aether: settings.aether,
      torExitCountry: String(settings.torExitCountry || "")
        .trim()
        .toUpperCase(),
      torBridges: settings.torBridges || "",
    },
  };
}
/** Recognize a native Psiphon profile JSON, or return null. */
export function nativePsiphon(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "psiphon"
      ? [parsed]
      : Array.isArray(parsed?.outbounds) && !(parsed.endpoints?.length > 0)
        ? parsed.outbounds
        : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        e?.type === "psiphon" &&
        e.psiphon &&
        typeof e.psiphon === "object" &&
        !psiphonError(psiphonSettings(e)),
    )
  )
    return null;
  return { outbounds: entries };
}

/*
 * ---- Tor (bundled Tor daemon via the sing-box tor outbound) ----
 * The desktop core library execs a tor binary despite the
 * with_embedded_tor tag, so Veloce bundles the official Tor
 * daemon (expert bundle) plus lyrebird for pluggable transports.
 * Modes (traffic
 * order, exit last):
 *   alone        -> Tor
 *   server-after -> Tor -> chosen sing-box server (any protocol)
 *   tor-after    -> chosen sing-box server -> Tor
 *   tor-aether   -> Aether (WARP) -> Tor
 *   aether-after -> Tor -> Aether (WARP) (child dials through
 *                   Tor with --upstream; MASQUE-family only)
 *   psiphon-after     -> Tor -> Psiphon (child dials through
 *                        Tor with --upstream)
 *   tor-after-psiphon -> Psiphon -> Tor (Tor dialed through
 *                        the Psiphon SOCKS listener)
 * Bridge lines may be
 * plain, obfs4, snowflake, meek_lite or webtunnel; the pluggable
 * transports run through the bundled lyrebird binary.
 */
export interface TorSettings {
  mode: string;
  exitCountry: string; // "" = Tor chooses; else ISO country
  bridges: string; // bridge lines, one per line (optional)
  serverLink: string;
  server: Obj | null;
  aether: AetherSettings;
  // Psiphon hop exit region for the Psiphon chain modes.
  psiphonRegion: string;
}
export const torModes = [
  "alone",
  "server-after",
  "tor-after",
  "tor-aether",
  "aether-after",
  "psiphon-after",
  "tor-after-psiphon",
];
export const torMode = (mode: unknown): string =>
  torModes.includes(String(mode)) ? String(mode) : "alone";
export function torError(t: TorSettings): string {
  if (!torModes.includes(torMode(t.mode))) return "Invalid Tor mode";
  const country = t.exitCountry.trim().toUpperCase();
  if (country && !/^[A-Z]{2}$/.test(country))
    return "Invalid Tor exit country";
  if (
    ["server-after", "tor-after"].includes(torMode(t.mode)) &&
    !chainable(t.server?.type)
  )
    return "Choose the other hop for this Tor chain";
  if (["tor-aether", "aether-after"].includes(torMode(t.mode))) {
    if (
      torMode(t.mode) === "aether-after" &&
      ["wg", "gool-classic"].includes(t.aether.protocol)
    )
      return "Aether after another hop needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride an upstream proxy";
    const problem = aetherError(t.aether);
    if (problem) return problem;
  }
  if (
    ["psiphon-after", "tor-after-psiphon"].includes(torMode(t.mode)) &&
    t.psiphonRegion &&
    !/^[A-Z]{2}$/.test(t.psiphonRegion.trim().toUpperCase())
  )
    return "Invalid Psiphon region";
  for (const line of t.bridges.split(/\r?\n/)) {
    const bridge = line.trim();
    if (!bridge) continue;
    /*
     * A bridge line is "[transport] address:port [fingerprint]
     * [options]"; reject control characters and lines with no
     * address:port so a paste mistake fails here, not in Tor.
     */
    if (
      /[\u0000-\u001f]/.test(bridge) ||
      !/\S+:\d{1,5}(\s|$)/.test(bridge)
    )
      return "Invalid Tor bridge line";
  }
  return "";
}
/*
 * BridgeDB (bridges.torproject.org/options) hands out plain
 * (vanilla), obfs4 and webtunnel bridges; snowflake/meek_lite
 * lines are manual-paste only (e.g. from @GetBridgesBot).
 */
export const bridgeTransports = ["vanilla", "obfs4", "webtunnel"];
export function torBridgeUrl(transport: string, ipv6: boolean): string {
  const type = bridgeTransports.includes(transport) ? transport : "obfs4";
  return (
    "https://bridges.torproject.org/bridges?transport=" +
    type +
    (ipv6 ? "&ipv6=yes" : "")
  );
}
const bridgeLineTransports = ["obfs4", "snowflake", "meek_lite", "webtunnel"];
export function validBridgeLine(line: string): boolean {
  const bridge = line.trim();
  if (!bridge || bridge.length > 1024 || /[\u0000-\u001f\u007f]/.test(bridge))
    return false;
  const parts = bridge.split(/\s+/);
  const at = bridgeLineTransports.includes(parts[0].toLowerCase()) ? 1 : 0;
  const address = parts[at] || "";
  const match = address.match(
    /^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):(\d{1,5})$/,
  );
  if (!match) return false;
  const port = Number(match[1]);
  if (port < 1 || port > 65535) return false;
  // A fingerprint, when present right after the address, is 40 hex.
  const next = parts[at + 1];
  if (next && /^[0-9a-fA-F]+$/.test(next) && next.length !== 40) return false;
  return parts.slice(at + 1).every((p) => !/[<>"']/.test(p));
}
/** Pull valid Tor bridge lines out of pasted text. */
export function extractBridges(text: string): string[] {
  const out: string[] = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim().replace(/^bridge\s+/i, "");
    if (validBridgeLine(line) && !out.includes(line)) out.push(line);
  }
  return out;
}
/** Merge newly fetched bridges into the stored list without duplicates. */
export function mergeBridges(
  existing: string,
  incoming: string[],
): { bridges: string; added: number } {
  const lines = existing
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const seen = new Set(lines.map((l) => l.toLowerCase()));
  let added = 0;
  for (const line of incoming) {
    const bridge = line.trim();
    if (!validBridgeLine(bridge) || seen.has(bridge.toLowerCase())) continue;
    seen.add(bridge.toLowerCase());
    lines.push(bridge);
    added++;
  }
  return { bridges: lines.join("\n"), added };
}
/** Coerce a stored raw node into complete Tor settings. */
export function torSettings(raw: Obj): TorSettings {
  const t = raw?.tor || {};
  return {
    mode: torMode(t.mode),
    exitCountry: String(t.exitCountry || "").toUpperCase(),
    bridges: String(t.bridges || ""),
    serverLink: String(t.serverLink || ""),
    server: t.server && typeof t.server === "object" ? t.server : null,
    aether: aetherSettings({ aether: t.aether || {} }),
    psiphonRegion: String(t.psiphonRegion || "").toUpperCase(),
  };
}
export function torRaw(name: string, settings: TorSettings, id = ""): Obj {
  return {
    type: "tor",
    tag:
      name
        .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, "")
        .trim()
        .slice(0, 60) || "Tor",
    ...(id ? { tor_id: id } : {}),
    tor: {
      mode: torMode(settings.mode),
      exitCountry: settings.exitCountry.trim().toUpperCase(),
      bridges: settings.bridges,
      serverLink: settings.serverLink.trim(),
      server: settings.server,
      aether: settings.aether,
      psiphonRegion: String(settings.psiphonRegion || "")
        .trim()
        .toUpperCase(),
    },
  };
}
export function nativeTor(raw: string): Obj | null {
  let parsed: any;
  try {
    parsed = JSON.parse(raw.trim());
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed)
    ? parsed
    : parsed?.type === "tor"
      ? [parsed]
      : Array.isArray(parsed?.outbounds) && !(parsed.endpoints?.length > 0)
        ? parsed.outbounds
        : null;
  if (
    !entries?.length ||
    !entries.every(
      (e: Obj) =>
        e?.type === "tor" &&
        e.tor &&
        typeof e.tor === "object" &&
        !torError(torSettings(e)),
    )
  )
    return null;
  return { outbounds: entries };
}


/*
 * ---- Universal chain (every protocol, two hops) ----
 * Any profile can chain with any other single profile: generic
 * outbounds and endpoints of every protocol, Aether, Psiphon and
 * Tor. Every partner is listed in the picker, including Psiphon
 * and Tor profiles that carry their own chain: such a partner is
 * used as a single alone hop (its core alone, labeled as such in
 * the picker), its saved chain is neither used nor changed, and
 * the chain stays exactly two hops with no cycles. The
 * legacy embedded Psiphon/Tor chain modes keep working unchanged;
 * a profile uses either its built-in mode or the universal chain,
 * never both at once.
 *
 * Honest limits, enforced here and again in Rust: Bond has no
 * detour field, so it cannot chain in either direction; two
 * Aether or two Psiphon profiles cannot chain together (one
 * bundled child core with one identity); Aether as the exit hop
 * dials out through the first hop with the core's --upstream
 * SOCKS5 support, which carries TCP only, so its protocol must
 * be MASQUE, Gool or MASQUE-in-MASQUE (forced to HTTP/2), never
 * WireGuard or Gool classic. Psiphon <-> Aether runs inside the
 * single bundled core (the legacy internal modes), so it works
 * in both directions. A partner carrying selector/urltest
 * dependencies or its own detour is not offered, because its
 * dependencies are not part of the chain.
 */
export const chainModes = ["alone", "after", "before"];
export const chainOf = (node?: Server | null): ChainSettings => {
  const chain = node?.chain;
  return {
    mode: chainModes.includes(String(chain?.mode)) ? String(chain!.mode) : "alone",
    partnerId: String(chain?.partnerId || ""),
    partnerName: String(chain?.partnerName || ""),
  };
};
export const hasDeps = (node: Server): boolean =>
  !!node.deps &&
  Object.values(node.deps).some(
    (items: any) => Array.isArray(items) && items.length > 0,
  );
/** Whether a profile is alone: no universal or built-in chain. */
export function isAlone(node: Server): boolean {
  if (chainOf(node).mode !== "alone") return false;
  if (node.raw.type === "psiphon")
    return psiphonSettings(node.raw).mode === "alone";
  if (node.raw.type === "tor" && node.raw.tor)
    return torSettings(node.raw).mode === "alone";
  return true;
}
/*
 * Whether a profile can be picked as a chain partner. A partner
 * that carries its own chain (universal, or a Psiphon/Tor built-in
 * mode) is still offered: it is used as a single alone hop, see
 * alonePartner, and the picker labels it so nothing is silently
 * overwritten or silently chained further.
 */
export function chainPartnerOk(node: Server): boolean {
  return (
    supported.includes(node.raw.type) &&
    !isSmartDns(node) &&
    node.raw.type !== "bond" &&
    !node.raw.detour &&
    !hasDeps(node)
  );
}
/** True when the partner's own chain is set aside for this chain. */
export const partnerAloneHop = (node: Server): boolean => !isAlone(node);
/*
 * The partner as sent to Rust: the same profile with every chain
 * of its own removed (universal chain alone; a Psiphon/Tor
 * built-in mode alone, keeping its region/exit country/bridges),
 * so the partner contributes exactly one hop. The saved profile
 * itself is never modified.
 */
export function alonePartner(node: Server): Server {
  const raw = { ...node.raw };
  if (raw.type === "psiphon" && raw.psiphon)
    raw.psiphon = { ...raw.psiphon, mode: "alone" };
  if (raw.type === "tor" && raw.tor) raw.tor = { ...raw.tor, mode: "alone" };
  return {
    ...node,
    raw,
    chain: { mode: "alone", partnerId: "", partnerName: "" },
  };
}
const aetherProtocolOf = (node: Server): string =>
  aetherSettings(node.raw).protocol;
/*
 * Validate one universal chain. `self` is the profile carrying
 * the chain, `partner` the resolved partner (null when the id no
 * longer exists). Returns a message key or "".
 */
export function chainError(
  self: Server,
  chain: ChainSettings,
  partner: Server | null,
): string {
  if (!chainModes.includes(chain.mode)) return "Invalid chain mode";
  if (chain.mode === "alone") return "";
  if (!chain.partnerId || !partner)
    return "The chain partner no longer exists. Pick another partner or set the chain to Alone.";
  if (partner.id === self.id)
    return "A profile cannot chain with itself";
  if (isSmartDns(self) || isSmartDns(partner))
    return "Smart DNS cannot be chained";
  if (self.raw.type === "bond" || partner.raw.type === "bond")
    return "Bond cannot be chained: it has no detour field";
  if (!supported.includes(partner.raw.type) || partner.raw.detour || hasDeps(partner))
    return "This partner cannot be chained";
  if (
    (self.raw.type === "psiphon" &&
      psiphonSettings(self.raw).mode !== "alone") ||
    (self.raw.type === "tor" &&
      self.raw.tor &&
      torSettings(self.raw).mode !== "alone")
  )
    return "Use either the built-in chain mode or the universal chain, not both";
  if (self.raw.detour) return "This profile already has its own detour";
  if (self.raw.type === partner.raw.type && ["aether", "psiphon"].includes(self.raw.type))
    return self.raw.type === "aether"
      ? "Two Aether profiles cannot chain together"
      : "Two Psiphon profiles cannot chain together";
  /*
   * Aether as the exit hop dials through the first hop over the
   * core's --upstream SOCKS5 (TCP only): WireGuard-based Aether
   * protocols cannot ride it. The Psiphon -> Aether direction is
   * the legacy internal mode and has the same protocol rule.
   */
  const exit = chain.mode === "after" ? self : partner;
  if (
    exit.raw.type === "aether" &&
    ["wg", "gool-classic"].includes(aetherProtocolOf(exit))
  )
    return "Aether after another hop needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride an upstream proxy";
  return "";
}
/** Resolve a node's chain partner from the full profile list. */
export function chainPartner(
  node: Server,
  all: Server[],
): Server | null {
  const chain = chainOf(node);
  if (chain.mode === "alone") return null;
  return all.find((n) => n.id === chain.partnerId) || null;
}
/*
 * The node as sent to Rust for connect/probe: the profile itself
 * plus its resolved partner as chainNode (absent when alone).
 * Throws a message key when the chain is broken, so a deleted or
 * newly-chained partner fails clearly instead of silently
 * connecting alone.
 */
export function withChainNode(node: Server, all: Server[]): Obj {
  const chain = chainOf(node);
  if (chain.mode === "alone") return { ...node, chain };
  const partner = chainPartner(node, all);
  const problem = chainError(node, chain, partner);
  if (problem) throw Error(problem);
  // A chained partner contributes its core alone (see alonePartner).
  return { ...node, chain, chainNode: alonePartner(partner!) };
}
/*
 * The connect/probe request shape Rust expects: chainNode BESIDE
 * node, not inside it. 0.3.23/0.3.24 sent it inside node, so the
 * backend never saw the partner and every universal chain failed
 * with "partner no longer exists". Prepare-probes keeps the
 * inside-node form (its nodes are a plain list; chained profiles
 * never join the shared probe core anyway).
 */
export function chainRequest(
  node: Server,
  all: Server[],
  settings: Obj,
): Obj {
  const { chainNode, ...sent } = withChainNode(node, all);
  return chainNode
    ? { node: sent, chainNode, settings }
    : { node: sent, settings };
}

/*
 * ---- Custom routing rules ----
 * User rules are evaluated top to bottom; the first enabled rule
 * that matches decides proxy, direct or block. They are applied
 * before the region routing and split-tunneling rules.
 */
export interface CustomRule {
  id: string;
  name: string;
  enabled: boolean;
  action: string; // proxy | direct | block
  domainSuffixes: string;
  domainKeywords: string;
  ipCidrs: string;
  ports: string; // ports or ranges a:b, comma-separated
  processNames: string;
  network: string; // "" | tcp | udp
}
export const blankRule = (id: string): CustomRule => ({
  id,
  name: "",
  enabled: true,
  action: "proxy",
  domainSuffixes: "",
  domainKeywords: "",
  ipCidrs: "",
  ports: "",
  processNames: "",
  network: "",
});
/** Coerce stored custom routing rules into a bounded, valid list. */
export function readRules(value: any): CustomRule[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((r) => r && typeof r === "object")
    .slice(0, 200)
    .map((r: Obj, i: number) => ({
      ...blankRule(String(r.id || "rule-" + i)),
      name: String(r.name || ""),
      enabled: r.enabled !== false,
      action: ["proxy", "direct", "block"].includes(r.action)
        ? r.action
        : "proxy",
      domainSuffixes: String(r.domainSuffixes || ""),
      domainKeywords: String(r.domainKeywords || ""),
      ipCidrs: String(r.ipCidrs || ""),
      ports: String(r.ports || ""),
      processNames: String(r.processNames || ""),
      network: ["tcp", "udp"].includes(r.network) ? r.network : "",
    }));
}
/** Validate one custom routing rule; returns a message key or "". */
export function ruleError(rule: CustomRule): string {
  if (!["proxy", "direct", "block"].includes(rule.action))
    return "Invalid routing rule action";
  if (!["", "tcp", "udp"].includes(rule.network))
    return "Invalid routing rule network";
  const conditions = [
    rule.domainSuffixes,
    rule.domainKeywords,
    rule.ipCidrs,
    rule.ports,
    rule.processNames,
  ];
  if (!conditions.some((v) => v.trim()))
    return "Add at least one condition to the rule";
  for (const domain of [
    ...csvList(rule.domainSuffixes),
    ...csvList(rule.domainKeywords),
  ])
    if (/\s/.test(domain) || domain.includes("://"))
      return "Invalid domain in routing rule";
  for (const cidr of csvList(rule.ipCidrs))
    if (!isCidr(cidr)) return "Invalid IP or CIDR in routing rule";
  for (const port of csvList(rule.ports)) {
    const parts = port.split(/[:-]/).map((x) => x.trim());
    const ok =
      parts.length >= 1 &&
      parts.length <= 2 &&
      parts.every((x) => /^\d+$/.test(x) && Number(x) >= 1 && Number(x) <= 65535) &&
      (parts.length === 1 || Number(parts[0]) <= Number(parts[1]));
    if (!ok) return "Invalid port in routing rule";
  }
  return "";
}
// One rule in sing-box route-rule form (the Rust builder mirrors
// this and re-validates; kept here so the shape is unit-tested).
export function coreRule(rule: CustomRule): Obj {
  const out: Obj = {};
  const suffixes = csvList(rule.domainSuffixes).map((v) =>
    v.replace(/^\./, "").toLowerCase(),
  );
  if (suffixes.length) out.domain_suffix = suffixes;
  const keywords = csvList(rule.domainKeywords).map((v) => v.toLowerCase());
  if (keywords.length) out.domain_keyword = keywords;
  const cidrs = csvList(rule.ipCidrs).map(cidrOf);
  if (cidrs.length) out.ip_cidr = cidrs;
  const ports: number[] = [],
    ranges: string[] = [];
  for (const port of csvList(rule.ports)) {
    const parts = port.split(/[:-]/).map((x) => x.trim());
    if (parts.length === 2) ranges.push(parts[0] + ":" + parts[1]);
    else ports.push(Number(parts[0]));
  }
  if (ports.length) out.port = ports;
  if (ranges.length) out.port_range = ranges;
  const processes = csvList(rule.processNames);
  if (processes.length) out.process_name = processes;
  if (rule.network) out.network = [rule.network];
  if (rule.action === "block") out.action = "reject";
  else out.outbound = rule.action === "direct" ? "v-direct" : "v-selected";
  return out;
}

// ---- LAN/Wi-Fi sharing ----
/** Validate the LAN sharing settings; returns a message key or "". */
export function lanError(s: Obj): string {
  if (!["mixed", "socks", "http"].includes(s.lanProtocol))
    return "Invalid LAN protocol";
  if (!["lan", "all"].includes(s.lanBind)) return "Invalid LAN bind address";
  const port = Number(s.lanPort);
  if (!Number.isInteger(port) || port < 1024 || port > 65535)
    return "LAN port must be 1024–65535";
  if (s.lanAuth) {
    const user = String(s.lanUsername || "").trim();
    if (!user || /[\s:]/.test(user)) return "Invalid LAN username";
    const pass = String(s.password || "");
    if (pass.length < 8 || pass.length > 128)
      return "LAN password must contain 8–128 characters";
  }
  return "";
}
// socks5:// or http:// link for the QR code and copy button. The
// mixed protocol serves both, so its link uses socks5.
export function lanLink(s: Obj, lanIp: string): string {
  const scheme = s.lanProtocol === "http" ? "http" : "socks5";
  const auth =
    s.lanAuth && String(s.lanUsername || "").trim()
      ? encodeURIComponent(String(s.lanUsername).trim()) +
        ":" +
        encodeURIComponent(String(s.password || "")) +
        "@"
      : "";
  return `${scheme}://${auth}${lanIp}:${Number(s.lanPort)}`;
}

/*
 * ---- Exit location (Home server card) ----
 * Queried through the tunnel/proxy mixed inbound: ipwho.is first,
 * freeipapi.com as fallback. First try 2 seconds after connecting,
 * up to 5 tries total; if none answers, only the globe icon shows.
 */
export interface ExitLocation {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  region: string;
}
export const exitLabel = (x: ExitLocation) =>
  [x.city, x.country].filter(Boolean).join(", ");
export function parseIpWho(j: Obj): ExitLocation | null {
  if (!j || j.success !== true) return null;
  const code = String(j.country_code || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return null;
  return {
    ip: String(j.ip || ""),
    country: String(j.country || ""),
    countryCode: code,
    city: String(j.city || ""),
    region: String(j.region || ""),
  };
}
export function parseFreeIpApi(j: Obj): ExitLocation | null {
  if (!j) return null;
  const code = String(j.countryCode || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return null;
  return {
    ip: String(j.ipAddress || ""),
    country: String(j.countryName || ""),
    countryCode: code,
    city: String(j.cityName || ""),
    region: String(j.regionName || ""),
  };
}
// Retry schedule: attempt delays (ms) from connect. 2s first, then
// every 2s, 5 tries total.
export const exitRetryDelays = [2000, 2000, 2000, 2000, 2000];

/*
 * Session-level exit-location store, deliberately outside React:
 * once a connection's exit location is known (or all tries have
 * failed and only the globe shows) it stays for that connection.
 * Tab/page switches, opening the server list, window focus loss
 * and regain, and React remounts/re-renders only re-read this
 * store -- they never clear it and never refetch. It is reset
 * only when the connection identity changes: disconnect, or a
 * new connection (server/profile/chain/mode switch, reconnect).
 * The lookup itself also lives here, so unmounting a component
 * cannot cancel it or start a duplicate, and a result that
 * arrives after the identity changed is discarded as stale.
 */
export interface ExitSession {
  key: string;
  location: ExitLocation | null;
  settled: boolean;
}
let exitSession: (ExitSession & { timer: ReturnType<typeof setTimeout> | 0 }) | null =
  null;
const exitListeners = new Set<(s: ExitSession | null) => void>();
const notifyExit = () => {
  const snapshot = exitSession
    ? {
        key: exitSession.key,
        location: exitSession.location,
        settled: exitSession.settled,
      }
    : null;
  for (const listener of exitListeners) listener(snapshot);
};
/** Current exit-location session snapshot for the home card. */
export function exitSnapshot(): ExitSession | null {
  return exitSession
    ? {
        key: exitSession.key,
        location: exitSession.location,
        settled: exitSession.settled,
      }
    : null;
}
/** Subscribe to exit-location changes; returns the unsubscribe. */
export function subscribeExit(
  listener: (s: ExitSession | null) => void,
): () => void {
  exitListeners.add(listener);
  return () => exitListeners.delete(listener);
}
/*
 * Start the lookup for a connection identity unless it is already
 * running or settled for that exact identity. Calling this again
 * with the same key (remount, tab switch, refocus) is a no-op.
 */
export function ensureExitLocation(
  key: string,
  fetchExit: () => Promise<ExitLocation | null>,
  delays: number[] = exitRetryDelays,
  confirmDelay = 12000,
): void {
  if (!key || exitSession?.key === key) return;
  if (exitSession?.timer) clearTimeout(exitSession.timer);
  const session: NonNullable<typeof exitSession> = {
    key,
    location: null,
    settled: false,
    timer: 0,
  };
  exitSession = session;
  notifyExit();
  const attempt = (index: number) => {
    session.timer = setTimeout(async () => {
      if (exitSession !== session) return;
      let found: ExitLocation | null = null;
      try {
        found = await fetchExit();
      } catch {}
      // Stale: disconnected or switched while this try was in
      // flight -- never let it overwrite the new connection.
      if (exitSession !== session) return;
      if (found?.countryCode) {
        session.location = found;
        session.settled = true;
        notifyExit();
        /*
         * One confirmation re-lookup: a first answer can still
         * describe the previous exit if it raced the server
         * switch, and settling on it would pin the card to the
         * old city. If the confirmation disagrees, it replaces
         * the location.
         */
        session.timer = setTimeout(async () => {
          if (exitSession !== session) return;
          let again: ExitLocation | null = null;
          try {
            again = await fetchExit();
          } catch {}
          if (exitSession !== session || !again?.countryCode) return;
          const moved =
            again.countryCode !== found.countryCode ||
            again.city !== found.city ||
            again.ip !== found.ip;
          if (moved) {
            session.location = again;
            notifyExit();
          }
        }, confirmDelay);
        (session.timer as { unref?: () => void }).unref?.();
        return;
      }
      if (index + 1 < delays.length) attempt(index + 1);
      else {
        session.settled = true;
        notifyExit();
      }
    }, delays[index]);
  };
  attempt(0);
}
// Reset only on disconnect / connection-identity change. With a
// key, clears only if that identity is still the current one.
export function clearExitLocation(key?: string): void {
  if (!exitSession || (key && exitSession.key !== key)) return;
  if (exitSession.timer) clearTimeout(exitSession.timer);
  exitSession = null;
  notifyExit();
}

/*
 * Merge stored settings over the defaults, migrating the old
 * default delay-test URL to the current one. Only the exact legacy
 * default is replaced; any custom test URL is preserved.
 */
export function normalizeSettings(stored: Obj | undefined): Obj {
  const settings = { ...defaults, ...(stored || {}) };
  settings.blockWebQuic = stored?.blockWebQuic === true;
  if (!settings.target || settings.target === LEGACY_TEST_URL) {
    settings.target = DEFAULT_TEST_URL;
  }
  // Settings stored before the WebRTC route existed (or with an
  // unknown value) fall back to the proxy default.
  if (!["proxy", "direct", "block"].includes(settings.webrtc)) {
    settings.webrtc = "proxy";
  }
  // Settings saved before Warm became the default (no warmV2
  // marker) migrate to Warm once, like Android; an explicit
  // Cold choice after that carries the marker and is kept.
  if (!stored?.warmV2) {
    settings.warm = true;
    settings.warmV2 = true;
  }
  // Existing installations using the old default 5 get the faster
  // default once; other explicitly chosen limits are preserved.
  if (!stored?.testConcurrencyV2 && Number(stored?.testConcurrency) === 5)
    settings.testConcurrency = defaults.testConcurrency;
  settings.testConcurrencyV2 = true;
  settings.testConcurrency = Math.max(
    1,
    Math.min(
      32,
      Math.round(Number(settings.testConcurrency)) || defaults.testConcurrency,
    ),
  );
  return settings;
}
/*
 * Reset every setting to its default. Servers, profiles, favorites
 * and the vault password are not settings and are kept; the
 * interface language is kept so the UI does not switch language
 * under the user.
 */
/*
 * Which status icon the tray/taskbar should show: the service mode
 * while connected (or while the system proxy is held after a core
 * failure), "off" (the plain app icon) otherwise. The backend maps
 * tun/system/proxy to a green/sky/violet dot on the app icon.
 */
export function statusIconMode(
  online: boolean,
  held: boolean,
  mode: string,
): string {
  return online || held ? mode : "off";
}
export function resetSettings(current: Obj): Obj {
  /*
   * Clone the mutable defaults: sharing defaults.customRules by
   * reference would let later rule edits mutate the defaults
   * themselves, so the next reset would keep the edited rules.
   */
  return {
    ...defaults,
    customRules: [],
    lang: current.lang || defaults.lang,
  };
}
/*
 * Settings keys that change the running tunnel: editing one while
 * connected reconnects automatically (debounced in the UI) instead
 * of silently applying only on the next manual reconnect.
 * Appearance, delay-test and LAN-sharing keys are not here: they
 * apply live or only affect the next test.
 */
export const tunnelSettingKeys = [
  "mode",
  "proxyPort",
  "port",
  "dns",
  "bootstrap",
  "strategy",
  "mtu",
  "stack",
  "bypassLan",
  "regional",
  "region",
  "geoSite",
  "geoIp",
  "apps",
  "processes",
  "dnsDirect",
  "directResolver",
  "noCache",
  "fakeDns",
  "mux",
  "streams",
  "padding",
  "fragment",
  "fragmentDelay",
  "log",
  "webrtc",
  "blockWebQuic",
  "hold",
  "customRules",
];
export const isTunnelSetting = (key: string): boolean =>
  tunnelSettingKeys.includes(key);
/** Validate the system-proxy port; returns a message key or "". */
export function proxyPortError(s: Obj): string {
  const port = Number(s.proxyPort);
  return Number.isInteger(port) && port >= 1024 && port <= 65535
    ? ""
    : "Proxy port must be 1024–65535";
}

/*
 * Sliding-window runner for bulk delay tests: `concurrency`
 * workers pull from one shared queue, so that many probes are
 * in flight at once and the moment one finishes its worker
 * pulls the next server — no batch barrier, results land as
 * they finish. `current` lets a Stop cancel the batch: once
 * it returns false, workers take no new items. Kept pure and
 * UI-free so the unit tests can prove the window really
 * holds `concurrency` probes in flight and refills at once.
 */
export async function runSlidingWindow<T>(
  queue: T[],
  concurrency: number,
  worker: (item: T) => Promise<void>,
  current: () => boolean = () => true,
): Promise<void> {
  const items = queue.slice();
  const runners = Math.max(
    1,
    Math.min(
      32,
      Math.round(Number(concurrency)) || defaults.testConcurrency,
      items.length || 1,
    ),
  );
  const run = async () => {
    while (items.length && current()) {
      const item = items.shift()!;
      await worker(item);
    }
  };
  await Promise.all(Array.from({ length: runners }, () => run()));
}
