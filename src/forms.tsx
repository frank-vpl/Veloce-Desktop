/*
 * Form components: modals, tabs, protocol editors and settings controls.
 *
 * Everything the user fills in lives here: manual server forms for every
 * protocol (including the bundled Aether, Psiphon and Tor profiles),
 * subscription import, sharing, custom routing rules, LAN sharing and
 * the settings screen. Parsing and validation rules themselves live in
 * model.ts; this file only renders and collects them.
 */
import { useState, useRef, useEffect, useId, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";
import { openUrl } from "@tauri-apps/plugin-opener";
import { enable, disable, isEnabled } from "@tauri-apps/plugin-autostart";
import {
  X,
  Clipboard,
  FileUp,
  Plus,
  LockKeyhole,
  LoaderCircle,
  Check,
  ArrowUpRight,
  Copy,
  Radar,
  KeyRound,
  Trash2,
} from "lucide-react";
import {
  type Obj,
  type Source,
  type Server,
  incoming,
  unpack,
  parseSubscriptionInfo,
  type SubscriptionInfo,
  normalize,
  decodeLayers,
  detectFormat,
  nativeWireGuard,
  nativeAether,
  extractSmartDns,
  nativeSmartDns,
  stripSmartDnsSecrets,
  smartDnsFields,
  smartDnsManual,
  type SmartDnsFields,
  wireguard,
  wireguardFields,
  wireguardManual,
  profileError,
  type WireGuardFields,
  openvpn,
  nativeOpenVPN,
  openvpnCredentialTarget,
  sip008,
  protocol,
  aetherDefaults,
  aetherError,
  aetherRaw,
  aetherSettings,
  type AetherSettings,
  psiphonError,
  psiphonRaw,
  psiphonSettings,
  nativePsiphon,
  chainable,
  chainOf,
  chainError,
  chainPartnerOk,
  partnerAloneHop,
  type ChainSettings,
  psiphonRegions,
  type PsiphonSettings,
  torError,
  torBridgeUrl,
  extractBridges,
  mergeBridges,
  torRaw,
  torSettings,
  nativeTor,
  type TorSettings,
  readRules,
  blankRule,
  ruleError,
  type CustomRule,
  lanError,
  lanLink,
  initialEditName,
  editedSourceName,
} from "./model";
import { alpnPresets, parseAlpn, headerNames, headerRows, headerObject, flattenManual, rebuildManual, type HeaderRow } from "./manual-fields";
import protocolData from "./protocols.json";
import extra from "./fields.json";
import { languages, type T } from "./i18n";
import { preview } from "./preview";
const schema: Record<string, Record<string, string[]>> = protocolData;
/** Modal shell shared by every editor and dialog. */
export function Modal({
  title,
  children,
  close,
  t,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
  t: T;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={ref}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <header>
        <h2>{t(title)}</h2>
        <button className="icon" aria-label={t("Close")} onClick={close}>
          <X size={20} />
        </button>
      </header>
      {children}
    </dialog>
  );
}
/** Tab strip used by the import and settings dialogs. */
export function Tabs({
  values,
  value,
  set,
  t,
}: {
  values: Record<string, string>;
  value: string;
  set: (v: string) => void;
  t: T;
}) {
  return (
    <div className="tabs">
      {Object.entries(values).map(([k, name]) => (
        <button
          key={k}
          aria-pressed={k === value}
          className={k === value ? "selected" : ""}
          onClick={() => set(k)}
        >
          {t(name)}
        </button>
      ))}
    </div>
  );
}
export function Label({
  title,
  children,
  desc,
}: {
  title: string;
  children: ReactNode;
  desc?: string;
}) {
  return (
    <label className="line">
      <span>
        {title}
        {desc && <small>{desc}</small>}
      </span>
      {children}
    </label>
  );
}
export function Switch({
  value,
  set,
}: {
  value: boolean;
  set: (b: boolean) => void;
}) {
  return (
    <input
      className="switch"
      type="checkbox"
      checked={!!value}
      onChange={(e) => set(e.target.checked)}
    />
  );
}
const describe = (s: string) =>
  s
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .split(/[_\- ]/)
    .map((x) =>
      [
        "id",
        "mtu",
        "tls",
        "uuid",
        "ip",
        "sni",
        "alpn",
        "dns",
        "udp",
        "tcp",
        "jc",
        "jmin",
        "jmax",
        "awg",
        "xmux",
        "s3",
        "h2",
      ].includes(x.toLowerCase())
        ? x.toUpperCase()
        : x[0].toUpperCase() + x.slice(1),
    )
    .join(" ");
/*
 * Manual WireGuard creation/editing: the same fields a .conf file
 * carries, as a form. Emits the endpoint JSON the .conf importer
 * produces, so both paths connect identically.
 */
function WireGuardForm({
  value,
  set,
  t,
}: {
  value: WireGuardFields;
  set: (v: WireGuardFields) => void;
  t: T;
}) {
  const put = (k: keyof WireGuardFields) => (e: any) =>
    set({ ...value, [k]: e.target.value });
  const field = (
    k: keyof WireGuardFields,
    label: string,
    opts: { password?: boolean; number?: boolean; placeholder?: string } = {},
  ) => (
    <Label key={k} title={t(label)}>
      <input
        dir="ltr"
        type={opts.password ? "password" : opts.number ? "number" : "text"}
        placeholder={opts.placeholder || ""}
        value={value[k]}
        onChange={put(k)}
      />
    </Label>
  );
  const error = wireguardManual(value).error;
  return (
    <>
      {field("tag", "Tag")}
      {field("privateKey", "Private key", { password: true })}
      {field("address", "Address", { placeholder: "10.2.0.2/32" })}
      {field("dns", "DNS", { placeholder: "10.2.0.1, 1.1.1.1" })}
      {field("mtu", "MTU", { number: true, placeholder: "1280" })}
      {field("publicKey", "Public key")}
      {field("presharedKey", "Preshared key", { password: true })}
      {field("endpointHost", "Endpoint host", {
        placeholder: "wg.example.com",
      })}
      {field("endpointPort", "Endpoint port", {
        number: true,
        placeholder: "51820",
      })}
      {field("allowedIps", "Allowed IPs", {
        placeholder: "0.0.0.0/0, ::/0",
      })}
      {field("keepalive", "Persistent keepalive", {
        number: true,
        placeholder: "25",
      })}
      {error && value.privateKey && <p className="error">{t(error)}</p>}
    </>
  );
}
/*
 * Manual Smart DNS creation/editing: supports plain DNS (UDP/TCP/DoT/DoQ)
 * and DoH/DoH3. Emits the same `smartdns` node shape as `parseDnsUri`.
 */
function SmartDnsForm({
  value,
  set,
  t,
}: {
  value: SmartDnsFields;
  set: (v: SmartDnsFields) => void;
  t: T;
}) {
  const [showPath, setShowPath] = useState(false);
  const put = (k: keyof SmartDnsFields) => (e: any) =>
    set({ ...value, [k]: e.target.value });
  const isDoh = value.transport === "https" || value.transport === "h3";
  const defaultPort =
    isDoh ? "443" : value.transport === "tls" || value.transport === "quic" ? "853" : "53";
  const error = smartDnsManual(value).error;
  return (
    <>
      <Label title={t("DNS type")}>
        <select dir="ltr" value={value.transport} onChange={put("transport")}>
          <option value="https">{t("DoH (HTTPS)")}</option>
          <option value="udp">{t("Normal DNS (UDP)")}</option>
          <option value="h3">{t("DoH3 (HTTP/3)")}</option>
          <option value="tls">{t("DoT (TLS)")}</option>
          <option value="quic">{t("DoQ (QUIC)")}</option>
          <option value="tcp">{t("TCP DNS")}</option>
        </select>
      </Label>
      <Label title={t("Server")}>
        <input
          dir="ltr"
          placeholder={isDoh ? "dns.example.com" : "203.0.113.10"}
          value={value.server}
          onChange={put("server")}
        />
      </Label>
      <Label title={t("Port")}>
        <input
          dir="ltr"
          type="number"
          min={1}
          max={65535}
          placeholder={defaultPort}
          value={value.port}
          onChange={put("port")}
        />
      </Label>
      {isDoh && (
        <Label
          title={t("Path")}
          desc={t("Keep this path private — it acts as a subscription credential.")}
        >
          <input
            dir="ltr"
            type={showPath ? "text" : "password"}
            autoComplete="off"
            placeholder="/q/<id>/<token>"
            value={value.path}
            onChange={put("path")}
          />
          <button
            type="button"
            className="link"
            onClick={() => setShowPath((v) => !v)}
          >
            {t(showPath ? "Hide path" : "Show path")}
          </button>
        </Label>
      )}
      <p className="hint">
        {t(
          isDoh
            ? "Authenticated DoH with a personal path usually registers your IP automatically on DNS queries. If your provider does not use a personal path, you may still need to verify your IP on their website."
            : "Normal DNS does not carry account credentials, so you may need to verify or register your current public IP on the provider's website (and update it again when your IP or network changes).",
        )}
      </p>
      {error && (value.server || value.port || value.path) && (
        <p className="error">{t(error)}</p>
      )}
    </>
  );
}

function AlpnEditor({ value, set, t }: { value: string; set: (s: string) => void; t: T }) {
  const decoded = (() => {
    try {
      const protocols = JSON.parse(value || "[]");
      return Array.isArray(protocols) ? protocols.join(",") : String(protocols);
    } catch { return value; }
  })();
  const [custom, changeCustom] = useState(!alpnPresets.some((p) => p === decoded) && !!decoded);
  const [draft, writeDraft] = useState(decoded);
  return (
    <div className="manual-field">
      <Label title="ALPN">
        <select dir="ltr" value={custom ? "custom" : decoded} onChange={(e) => {
          const selected = e.target.value;
          changeCustom(selected === "custom");
          if (selected === "custom") {
            writeDraft(decoded);
          } else {
            writeDraft(selected);
            set(selected ? JSON.stringify(parseAlpn(selected)) : "");
          }
        }}>
          <option value="">{t("Default")}</option>
          {alpnPresets.map((p) => <option key={p} value={p}>{p}</option>)}
          <option value="custom">{t("Custom")}</option>
        </select>
      </Label>
      {custom && <Label title={t("Custom ALPN")}>
        <input dir="ltr" value={draft} placeholder="h2,http/1.1" onChange={(e) => {
          writeDraft(e.target.value);
          const protocols = parseAlpn(e.target.value);
          set(protocols.length ? JSON.stringify(protocols) : "");
        }}/>
      </Label>}
    </div>
  );
}

function HeaderEditor({ value, set, t }: { value: string; set: (s: string) => void; t: T }) {
  const headerId = useId();
  const [rows, change] = useState<HeaderRow[]>(() => {
    try { return headerRows(value); } catch { return []; }
  });
  const [rawMode, raw] = useState(() => { try { headerRows(value); return false; } catch { return true; } });
  const [draft, writeDraft] = useState(value);
  const [invalid, error] = useState(false);
  function commit(next: HeaderRow[]) {
    change(next);
    try {
      const obj = headerObject(next);
      set(Object.keys(obj).length ? JSON.stringify(obj) : "");
      error(false);
    } catch { error(true); set("__invalid_headers__"); }
  }
  return <div className="manual-field header-editor">
    <div className="header-editor-title"><b>{t("Headers")}</b>
      <button type="button" className="link" onClick={() => {
        if (rawMode) {
          try { const next = headerRows(draft); commit(next); raw(false); } catch { error(true); }
        } else {
          try { writeDraft(JSON.stringify(headerObject(rows), null, 2)); raw(true); } catch { error(true); }
        }
      }}>{rawMode ? t("Form") : "JSON"}</button>
    </div>
    {rawMode ? <textarea aria-label={t("Headers") + " JSON"} dir="ltr" rows={4} value={draft} onChange={(e) => {
      const next = e.target.value;
      writeDraft(next);
      try {
        const parsed = headerRows(next);
        headerObject(parsed);
        change(parsed); error(false); set(next);
      } catch { error(true); set("__invalid_headers__"); }
    }}/> : <>
      {rows.map((row, i) => <div key={i} className="header-entry">
        <input dir="ltr" aria-label={t("Header name")} list={headerId + "-" + i}
          placeholder="Host" value={row.name} onChange={(e) => commit(rows.map((r,j) => j === i ? {...r, name:e.target.value} : r))}/>
        <datalist id={headerId + "-" + i}>{headerNames.map((name) => <option key={name} value={name}/>)}</datalist>
        {row.multiple ? <textarea dir="ltr" aria-label={t("Header value")} rows={2} value={row.value}
          onChange={(e) => commit(rows.map((r,j) => j === i ? {...r, value:e.target.value} : r))}/>
        : <input dir="ltr" aria-label={t("Header value")} placeholder={t("Header value")} value={row.value}
          onChange={(e) => commit(rows.map((r,j) => j === i ? {...r, value:e.target.value} : r))}/>}
        <button type="button" className="icon" title={t("Remove")} aria-label={t("Remove")} onClick={() => commit(rows.filter((_,j) => j !== i))}><Trash2 size={16}/></button>
        <label className="header-multiple"><input type="checkbox" checked={row.multiple} onChange={(e) => commit(rows.map((r,j) => j === i ? {...r, multiple:e.target.checked} : r))}/>{t("Multiple values (one per line)")}</label>
      </div>)}
      <button type="button" className="subtle" onClick={() => commit([...rows, {name:"", value:"", multiple:false}])}><Plus size={16}/>{t("Add header")}</button>
    </>}
    {invalid && <small role="alert">{t("Enter valid, unique header names and values")}</small>}
  </div>;
}

function Manual({
  value,
  set,
  t,
  types,
}: {
  value: string;
  set: (s: string) => void;
  t: T;
  types?: string[];
}) {
  const [view, change] = useState(() => {
    try {
      const parsed = JSON.parse(value || "{}");
      return (parsed?.type && !schema[parsed.type]) || parsed?.outbounds || parsed?.endpoints
        ? "json" : "form";
    } catch { return value ? "json" : "form"; }
  });
  /*
   * Editing an existing profile (the pencil on any server row)
   * prefills every field from its raw config; unknown fields are
   * carried through untouched so an edit never silently drops
   * options the form does not render.
   */
  const parse = (text: string): Obj => {
    const parsed = JSON.parse(text || "{}");
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid JSON");
    return parsed;
  };
  const flatten = (obj: Obj) => flattenManual(obj, extra);
  const [initial, setInitial] = useState<Obj>(() => {
    try { return parse(value); } catch { return {}; }
  });
  const [fields, edit] = useState<Record<string, string>>(() => flatten(initial));
  const [viewError, setViewError] = useState(false);
  const [editorRevision, bumpEditor] = useState(0);
  const [all, more] = useState(false);
  const [type, select] = useState(
    initial.type && (schema[initial.type] || initial.type === "smartdns")
      ? initial.type
      : types?.[0] || "vless",
  );
  const [wg, setWg] = useState<WireGuardFields>(() =>
    wireguardFields(initial.type === "wireguard" ? initial : {}),
  );
  const [dnsForm, setDnsForm] = useState<SmartDnsFields>(() =>
    smartDnsFields(initial.type === "smartdns" ? initial : { transport: "https" }),
  );
  const defs: Record<string, string[]> = {
    ...(schema[type] || {}),
    ...(all ? extra.dial : {}),
  };
  function form(items: Record<string, string[]>, prefix = ""): ReactNode {
    return Object.entries(items).map(([key, [kind, ...opts]]) => {
      const k = prefix + key,
        label = t(describe(key)),
        v = fields[k] || "";
      const update = (x: string) => {
        const data = { ...fields, [k]: x };
        edit(data);
        try {
          set(JSON.stringify(rebuildManual(initial, type, data, defs, extra), null, 2));
        } catch {
          set("");
        }
      };
      if (
        !prefix &&
        key === "tls" &&
        ["openconnect", "sstp-client", "masque-client"].includes(type)
      )
        return (
          <details key={k}>
            <summary>TLS</summary>
            {form(
              {
                insecure: ["boolean"],
                server_name: ["string"],
                certificate_authority: ["string"],
                client_certificate: ["string"],
                client_key: ["string"],
                client_key_password: ["string"],
              },
              "tls.",
            )}
          </details>
        );
      if (!prefix && key === "tls" && type === "openvpn-client")
        return (
          <details key={k}>
            <summary>TLS</summary>
            {form(
              {
                server_name: ["string"],
                certificate: ["string"],
                client_certificate: ["string"],
                client_key: ["string"],
              },
              "tls.",
            )}
          </details>
        );
      /*
       * Nested objects with known sub-fields (TLS/uTLS/REALITY,
       * transport incl. XHTTP/XDrive/mKCP and its xmux/download,
       * multiplex incl. RMUX and brutal, FinalMask, AmneziaWG
       * obfuscation, Sudoku HTTP mask, smart resolver pool) render
       * as a sub-form; unknown nested fields from an imported
       * config stay in the field state and round-trip untouched.
       */
      if (kind === "object" && (extra as any)[key])
        return (
          <details key={k}>
            <summary>
              {key === "tls"
                ? "TLS · uTLS · REALITY"
                : key === "finalmask"
                  ? "FinalMask"
                  : label}
            </summary>
            {form((extra as any)[key], k + ".")}
          </details>
        );
      if (key === "alpn" && kind === "array")
        return <AlpnEditor key={k + editorRevision} t={t} value={v} set={update}/>;
      if (key === "headers" && kind === "object")
        return <HeaderEditor key={k + editorRevision} t={t} value={v} set={update}/>;
      if (key === "insecure" && kind === "boolean")
        return <Label key={k} title="allowInsecure" desc={t("Disables TLS certificate verification. Keep off unless you trust the server.")}>
          <Switch value={v === "true"} set={(enabled) => update(String(enabled))}/>
        </Label>;
      return (
        <Label key={k} title={label}>
          {opts.length || kind === "boolean" ? (
            <select
              dir="ltr"
              value={v}
              onChange={(e) => update(e.target.value)}
            >
              <option value="">{t("Default")}</option>
              {(kind === "boolean"
                ? ["true", "false"]
                : opts.filter(Boolean)
              ).map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          ) : /certificate|client_key|^key$/.test(key) ||
            kind === "array" ||
            kind === "object" ? (
            <textarea
              dir="ltr"
              rows={kind === "array" || kind === "object" ? 3 : 4}
              placeholder={
                kind === "array"
                  ? "[ … ]"
                  : kind === "object"
                    ? "{ … }"
                    : "-----BEGIN CERTIFICATE-----"
              }
              value={v}
              onChange={(e) => update(e.target.value)}
            />
          ) : (
            <input
              dir="ltr"
              placeholder={
                kind === "array" ? "[ … ]" : kind === "object" ? "{ … }" : ""
              }
              type={
                kind === "integer"
                  ? "number"
                  : /password|private_key|auth_key|psk|pre_shared_key|cookie|tunnel_key|header_protection_key|secrets|join_link/.test(
                        key,
                      )
                    ? "password"
                    : "text"
              }
              value={v}
              onChange={(e) => update(e.target.value)}
            />
          )}
        </Label>
      );
    });
  }
  return (
    <>
      <Tabs
        t={t}
        value={view}
        set={(next) => {
          if (next === "form" && view === "json") {
            try {
              const parsed = parse(value);
              if (!value.trim()) parsed.type = type;
              if (
                (!schema[parsed.type] && parsed.type !== "smartdns") ||
                (types && !types.includes(parsed.type))
              )
                throw new Error("Unsupported form");
              setInitial(parsed); select(parsed.type); edit(flatten(parsed));
              setWg(wireguardFields(parsed.type === "wireguard" ? parsed : {}));
              setDnsForm(
                smartDnsFields(
                  parsed.type === "smartdns" ? parsed : { transport: "https" },
                ),
              );
              bumpEditor((n) => n + 1);
            } catch { setViewError(true); return; }
          }
          setViewError(false); change(next);
        }}
        values={{ form: "Form", json: "JSON" }}
      />
      {view === "json" ? (
        <>
          <Label title="JSON"><textarea
            dir="ltr" aria-label="JSON"
            value={value}
            onChange={(e) => { set(e.target.value); setViewError(false); }}
            rows={13}
          /></Label>
          {viewError && <small role="alert">{t("This JSON cannot be shown in the manual form. Edit it in JSON mode.")}</small>}
        </>
      ) : (
        <>
          <Label title={t("Protocol")}>
            <select
              dir="ltr"
              value={type}
              onChange={(e) => {
                select(e.target.value);
                setInitial({}); bumpEditor((n) => n + 1);
                edit({});
                setWg(wireguardFields({}));
                setDnsForm(smartDnsFields({ transport: "https" }));
                set(
                  JSON.stringify(
                    e.target.value === "smartdns"
                      ? { type: "smartdns", transport: "https" }
                      : { type: e.target.value },
                  ),
                );
              }}
            >
              {types ? (
                types.map((k) => (
                  <option value={k} key={k}>
                    {protocol(k)}
                  </option>
                ))
              ) : (
                <>
                  <optgroup label={t("VPN")}>
                    {[
                      "wireguard",
                      "awg",
                      "openconnect",
                      "openvpn-client",
                      "ikev2-client",
                      "tailscale",
                      "sstp-client",
                      "masque-client",
                    ].map((k) => (
                      <option value={k} key={k}>
                        {protocol(k)}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label={t("DNS")}>
                    <option value="smartdns">{protocol("smartdns")}</option>
                  </optgroup>
                  <optgroup label={t("Other")}>
                    {Object.keys(schema)
                      .filter(
                        (k) =>
                          ![
                            "wireguard",
                            "awg",
                            "openconnect",
                            "openvpn-client",
                            "ikev2-client",
                            "tailscale",
                            "sstp-client",
                            "masque-client",
                          ].includes(k),
                      )
                      .map((k) => (
                        <option value={k} key={k}>
                          {protocol(k)}
                        </option>
                      ))}
                  </optgroup>
                </>
              )}
            </select>
          </Label>
          {type === "wireguard" ? (
            <WireGuardForm
              t={t}
              value={wg}
              set={(next) => {
                setWg(next);
                const built = wireguardManual(next);
                set(built.raw ? JSON.stringify(built.raw, null, 2) : "");
              }}
            />
          ) : type === "smartdns" ? (
            <SmartDnsForm
              t={t}
              value={dnsForm}
              set={(next) => {
                setDnsForm(next);
                const built = smartDnsManual(next);
                set(built.raw ? JSON.stringify(built.raw, null, 2) : "");
              }}
            />
          ) : (
            form(defs)
          )}
          {type !== "wireguard" && type !== "bond" && type !== "smartdns" && (
            <details>
              <summary>FinalMask</summary>
              {form(extra.finalmask, "finalmask.")}
            </details>
          )}
          {type !== "wireguard" && type !== "smartdns" && (
            <button className="link" onClick={() => more(!all)}>
              {t(all ? "Hide optional fields" : "Show all optional fields")}
            </button>
          )}
        </>
      )}
    </>
  );
}

/*
 * Aether profile form: no server, link or config file — the bundled
 * Aether core registers a free Cloudflare WARP identity and scans for a
 * gateway itself. The same form adds a profile and edits an existing
 * one (the pencil on its server row), prefilled with every setting.
 */
function AetherForm({
  value,
  set,
  t,
}: {
  value: AetherSettings;
  set: (v: AetherSettings) => void;
  t: T;
}) {
  const put = (k: keyof AetherSettings, v: string | number | boolean) =>
    set({ ...value, [k]: v });
  const select = (
    k: keyof AetherSettings,
    title: string,
    options: Record<string, string>,
    desc?: string,
  ) => (
    <Label title={t(title)} desc={desc ? t(desc) : ""}>
      <select value={String(value[k])} onChange={(e) => put(k, e.target.value)}>
        {Object.entries(options).map(([v, label]) => (
          <option value={v} key={v}>
            {t(label)}
          </option>
        ))}
      </select>
    </Label>
  );
  const text = (
    k: keyof AetherSettings,
    title: string,
    placeholder: string,
    desc?: string,
  ) => (
    <Label title={t(title)} desc={desc ? t(desc) : ""}>
      <input
        dir="ltr"
        placeholder={placeholder}
        value={String(value[k])}
        onChange={(e) => put(k, e.target.value)}
      />
    </Label>
  );
  const masqueFamily = ["masque", "gool", "mim"].includes(value.protocol);
  const [op, setOp] = useState(""),
    [kind, setKind] = useState(""),
    [opNote, setOpNote] = useState(""),
    [opError, setOpError] = useState("");
  /*
   * Endpoint scan and WARP key generation, like PattNG's Aether
   * editor: scan runs the core with these settings and fills the
   * manual peer with the gateway it finds; key generation registers
   * fresh WireGuard/MASQUE identities. Both stay cancellable.
   */
  async function runOp(which: "scan" | "keys") {
    setOpNote("");
    setOpError("");
    if (preview) {
      setOpError(t("Download the desktop build for live network actions."));
      return;
    }
    if (which === "scan") {
      const problem = aetherError({ ...value, peer: "" });
      if (problem) {
        setOpError(t(problem));
        return;
      }
    }
    setOp(which);
    try {
      if (which === "scan") {
        const peer = await invoke<string>("aether_scan", {
          node: { raw: { type: "aether", tag: "Aether", aether: value } },
        });
        put("peer", peer);
        setOpNote(t("Endpoint found and filled in. Save to keep it."));
      } else {
        await invoke("aether_keys", {
          kind: kind || value.protocol,
          fragment: value.fragment,
          ech: value.ech,
        });
        setOpNote(t("WARP keys generated. They apply on the next connection."));
      }
    } catch (e) {
      const message = String(e).replace(/^Error:\s*/, "");
      if (message.includes("Connection cancelled"))
        setOpNote(t("Connection cancelled"));
      else setOpError(t(message));
    } finally {
      setOp("");
    }
  }
  return (
    <>
      <p>
        {t(
          "Aether connects through Cloudflare WARP with no server or config file. It registers a free identity and finds a working gateway automatically; the first connection can take a while.",
        )}
      </p>
      {select("protocol", "Aether protocol", {
        masque: "MASQUE (recommended)",
        wg: "WireGuard",
        gool: "Gool · WireGuard in MASQUE",
        "gool-classic": "Gool classic · WireGuard in WireGuard",
        mim: "MASQUE-in-MASQUE",
      })}
      {select(
        "scan",
        "Gateway scan",
        {
          turbo: "Turbo · first answer",
          balanced: "Balanced (default)",
          thorough: "Thorough · sweep ranges",
          verified: "Verified edges only",
          ironclad: "Ironclad · real traffic check",
        },
        "How Aether searches for a reachable Cloudflare gateway.",
      )}
      {select("ip", "IP version", {
        v4: "IPv4 only",
        v6: "IPv6 only",
        both: "IPv4 and IPv6",
      })}
      {masqueFamily &&
        select("transport", "MASQUE transport", {
          h3: "HTTP/3 · QUIC (default)",
          h2: "HTTP/2 · TCP",
        })}
      {select("noize", "Obfuscation (noize)", {
        "": "Default",
        off: "Off",
        light: "Light",
        firewall: "Firewall",
        balanced: "Balanced",
        gfw: "GFW",
        aggressive: "Aggressive",
      })}
      <Label
        title={t("Encrypted Client Hello (ECH)")}
        desc={t("Hide the MASQUE server name; the key is looked up over DNS.")}
      >
        <Switch value={value.ech} set={(v) => put("ech", v)} />
      </Label>
      <Label
        title={t("Fragment ClientHello")}
        desc={t(
          "Split the TLS ClientHello on HTTP/2 and WARP API calls, for networks that reset it.",
        )}
      >
        <Switch value={value.fragment} set={(v) => put("fragment", v)} />
      </Label>
      {text(
        "peer",
        "Manual peer (optional)",
        "162.159.198.1:443",
        ["gool-classic", "mim"].includes(value.protocol)
          ? "Empty scans automatically. One peer, or outer,inner for both hops."
          : "Empty scans automatically. A fixed ip:port skips scanning.",
      )}
      <div className="aetherTools">
        <button
          className="subtle"
          disabled={!!op}
          onClick={() => runOp("scan")}
        >
          {op === "scan" ? (
            <LoaderCircle size={16} className="spin" />
          ) : (
            <Radar size={16} />
          )}
          {t(op === "scan" ? "Scanning endpoint…" : "Scan endpoint")}
        </button>
        {!!op && (
          <button
            className="subtle"
            onClick={() => invoke("aether_cancel").catch(() => {})}
          >
            {t("Cancel")}
          </button>
        )}
      </div>
      <p>
        {t(
          "Scan runs Aether with your current settings and fills the manual peer with the gateway it finds.",
        )}
      </p>
      {text(
        "exitLoc",
        "Exit location (optional)",
        "!IR  ·  DE,SE",
        "Refuse exits outside these countries, or block listed ones with !.",
      )}
      {value.protocol === "gool" &&
        text(
          "nat64",
          "NAT64 (Gool)",
          "auto",
          "auto, off, a country list such as NL,GB, or your own /96 prefix.",
        )}
      {text(
        "dns",
        "Tunnel DNS (optional)",
        "1.1.1.1,1.0.0.1",
        "Resolvers Aether uses inside the tunnel.",
      )}
      <Label title={t("WireGuard keepalive (seconds)")}>
        <input
          dir="ltr"
          type="number"
          min={0}
          max={3600}
          value={value.keepalive}
          onChange={(e) => put("keepalive", Number(e.target.value))}
        />
      </Label>
      <Label
        title={t("WARP keys")}
        desc={t(
          "Register fresh WARP identities (WireGuard / MASQUE keys). Existing keys stay in place until the new ones are ready.",
        )}
      >
        <select
          value={kind || value.protocol}
          onChange={(e) => setKind(e.target.value)}
          disabled={!!op}
        >
          <option value="all">{t("All keys")}</option>
          <option value="masque">{t("MASQUE (recommended)")}</option>
          <option value="wg">{t("WireGuard")}</option>
          <option value="gool">{t("Gool · WireGuard in MASQUE")}</option>
          <option value="gool-classic">
            {t("Gool classic · WireGuard in WireGuard")}
          </option>
          <option value="mim">{t("MASQUE-in-MASQUE")}</option>
        </select>
      </Label>
      <div className="aetherTools">
        <button
          className="subtle"
          disabled={!!op}
          onClick={() => runOp("keys")}
        >
          {op === "keys" ? (
            <LoaderCircle size={16} className="spin" />
          ) : (
            <KeyRound size={16} />
          )}
          {t(op === "keys" ? "Generating WARP keys…" : "Generate WARP keys")}
        </button>
        {!!op && (
          <button
            className="subtle"
            onClick={() => invoke("aether_cancel").catch(() => {})}
          >
            {t("Cancel")}
          </button>
        )}
      </div>
      {opNote && <p>{opNote}</p>}
      {opError && <p className="error">{opError}</p>}
      <p>{t("Settings apply on reconnect.")}</p>
    </>
  );
}


/*
 * Universal chain picker, shown in the Manual, VPN, Aether,
 * Psiphon and Tor forms. Default is Alone (no chain); After
 * dials this profile through the partner (partner first, this
 * profile is the exit), Before dials the partner through this
 * profile (this first, partner is the exit). Partners are every
 * other profile of any protocol (generic, endpoint, Aether,
 * Psiphon, Tor), including chained ones: a chained partner is
 * labeled and used as a single alone hop, its own chain neither
 * used nor changed. Only Bond and profiles with selector
 * dependencies or their own detour are not offered.
 */
function ChainPicker({
  value,
  set,
  servers,
  selfId,
  selfType,
  t,
}: {
  value: ChainSettings;
  set: (v: ChainSettings) => void;
  servers: Server[];
  selfId?: string;
  selfType?: string;
  t: T;
}) {
  const partners = servers.filter(
    (n) =>
      n.id !== selfId &&
      chainPartnerOk(n) &&
      // One bundled child identity: no Aether+Aether/Psiphon+Psiphon.
      !(selfType && n.raw.type === selfType && ["aether", "psiphon"].includes(selfType)),
  );
  const picked = partners.find((n) => n.id === value.partnerId);
  return (
    <>
      <Label
        title={t("Chain")}
        desc={t(
          "Alone connects directly. After goes through the partner first and exits here; Before exits through the partner. Every profile is listed, including Psiphon and Tor; a chained partner is used as a single alone hop and its own chain is not used or changed.",
        )}
      >
        <select
          value={value.mode}
          onChange={(e) => set({ ...value, mode: e.target.value })}
        >
          <option value="alone">{t("Alone (no chain)")}</option>
          <option value="after">{t("After partner")}</option>
          <option value="before">{t("Before partner")}</option>
        </select>
      </Label>
      {value.mode !== "alone" && (
        <Label title={t("Chain partner")}>
          <select
            value={picked ? picked.id : ""}
            onChange={(e) => {
              const node = partners.find((n) => n.id === e.target.value);
              if (node)
                set({ ...value, partnerId: node.id, partnerName: node.name });
            }}
          >
            <option value="">{t("Choose a partner")}</option>
            {partners.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} · {protocol(n.raw.type)}
                {partnerAloneHop(n)
                  ? " · " + t("alone hop (its own chain is not used)")
                  : ""}
              </option>
            ))}
          </select>
        </Label>
      )}
      {value.mode !== "alone" && !partners.length && (
        <p>
          {t(
            "No partner available yet. Add another profile first, then chain with it.",
          )}
        </p>
      )}
      {value.mode !== "alone" && value.partnerId && !picked && (
        <p className="error">
          {t(
            "The chain partner no longer exists. Pick another partner or set the chain to Alone.",
          )}
          {value.partnerName ? " · " + value.partnerName : ""}
        </p>
      )}
    </>
  );
}

/*
 * Exit-country picker for the Psiphon profile form: a select box
 * (never a text input),
 * Automatic (empty, Psiphon chooses) plus every Psiphon egress
 * country with its localized name; the ISO code is the value.
 */
function PsiphonRegionSelect({
  value,
  set,
  t,
}: {
  value: string;
  set: (region: string) => void;
  t: T;
}) {
  const region = value.toUpperCase();
  return (
    <Label
      title={t("Exit region")}
      desc={t("Automatic lets Psiphon choose the exit country.")}
    >
      <select value={region} onChange={(e) => set(e.target.value)}>
        <option value="">{t("Automatic")}</option>
        {region && !psiphonRegions.some(([code]) => code === region) && (
          <option value={region}>{region}</option>
        )}
        {psiphonRegions.map(([code, name]) => (
          <option key={code} value={code}>
            {t(name)} ({code})
          </option>
        ))}
      </select>
    </Label>
  );
}

/*
 * Psiphon profile form: free Psiphon alone or chained with any
 * sing-box server (every protocol, not only VLESS), Aether WARP
 * or Tor in either direction, for networks that filter one of
 * them. The
 * official Psiphon tunnel core runs inside the bundled Aether core;
 * region is the requested exit country.
 */
function PsiphonForm({
  value,
  set,
  servers,
  t,
}: {
  value: PsiphonSettings;
  set: (v: PsiphonSettings) => void;
  // Existing chainable servers the user can pick from.
  servers: Server[];
  t: T;
}) {
  const modes: Record<string, string> = {
    alone: "Psiphon alone",
    "server-after": "Server after Psiphon",
    "after-server": "Psiphon after server",
    "aether-after": "Aether after Psiphon",
    "after-aether": "Psiphon after Aether",
    "tor-after": "Tor after Psiphon",
    "after-tor": "Psiphon after Tor",
  };
  const hints: Record<string, string> = {
    alone: "Free Psiphon with no server or config file.",
    "server-after":
      "Traffic goes through Psiphon first, then your selected server. Use this when the server itself is filtered. Psiphon carries TCP, so UDP-based servers (WireGuard, Hysteria, TUIC, IKEv2) may not work in this mode.",
    "after-server":
      "Traffic goes through your selected server first, then Psiphon. Use this when Psiphon itself is filtered.",
    "aether-after":
      "Traffic goes through Psiphon first, then Aether WARP (MASQUE over HTTP/2). WireGuard cannot ride Psiphon.",
    "after-aether":
      "Traffic goes through Aether WARP first, then Psiphon, so the exit is Psiphon's.",
    "tor-after":
      "Traffic goes through Psiphon first, then Tor, so the exit is Tor's. Use this when Tor itself is filtered.",
    "after-tor":
      "Traffic goes through Tor first, then Psiphon, so the exit is Psiphon's. Use this when Psiphon itself is filtered.",
  };
  const serverMode = ["server-after", "after-server"].includes(value.mode);
  const aetherMode = ["aether-after", "after-aether"].includes(value.mode);
  const torMode = ["tor-after", "after-tor"].includes(value.mode);
  const picked = servers.findIndex(
    (n) =>
      value.server && JSON.stringify(n.raw) === JSON.stringify(value.server),
  );
  return (
    <>
      <p>
        {t(
          "Free Psiphon, run by the official Psiphon tunnel core inside the bundled Aether core. Chain it with any of your servers, with Aether or with Tor, in either direction, when one of them is filtered.",
        )}
      </p>
      <Label title={t("Chain mode")}>
        <select
          value={value.mode}
          onChange={(e) => set({ ...value, mode: e.target.value })}
        >
          {Object.entries(modes).map(([k, label]) => (
            <option key={k} value={k}>
              {t(label)}
            </option>
          ))}
        </select>
      </Label>
      <p>{t(hints[value.mode])}</p>
      <PsiphonRegionSelect
        t={t}
        value={value.region}
        set={(region) => set({ ...value, region })}
      />
      {serverMode && (
        <>
          <Label title={t("Server")}>
            <select
              value={picked >= 0 ? String(picked) : ""}
              onChange={(e) => {
                const node = servers[Number(e.target.value)];
                if (node) set({ ...value, server: node.raw, serverLink: "" });
              }}
            >
              <option value="">{t("Paste a link or config below")}</option>
              {servers.map((n, i) => (
                <option key={n.id + i} value={i}>
                  {n.name} · {protocol(n.raw.type)}
                  {partnerAloneHop(n)
                    ? " · " + t("alone hop (its own chain is not used)")
                    : ""}
                </option>
              ))}
            </select>
          </Label>
          <textarea
            dir="ltr"
            rows={4}
            placeholder={t("Paste a server link or config (any protocol)")}
            value={value.serverLink}
            onChange={(e) =>
              set({ ...value, serverLink: e.target.value, server: null })
            }
          />
          {value.server && !value.serverLink && (
            <p>
              {t("Selected server")}: {value.server.tag || ""} ·{" "}
              {protocol(value.server.type)}
            </p>
          )}
        </>
      )}
      {aetherMode && (
        <Label title={t("Aether protocol")}>
          <select
            dir="ltr"
            value={value.aether.protocol}
            onChange={(e) =>
              set({
                ...value,
                aether: { ...value.aether, protocol: e.target.value },
              })
            }
          >
            <option value="masque">MASQUE</option>
            <option value="wg">WireGuard</option>
            <option value="gool">Gool</option>
            <option value="gool-classic">Gool classic</option>
            <option value="mim">MASQUE-in-MASQUE</option>
          </select>
        </Label>
      )}
      {torMode && (
        <>
          <PsiphonRegionSelect
            t={t}
            value={value.torExitCountry}
            set={(torExitCountry) => set({ ...value, torExitCountry })}
          />
          <Label
            title={t("Tor bridges (optional)")}
            desc={t(
              "One bridge line per line. Plain, obfs4, snowflake, meek_lite and webtunnel bridges work through the bundled lyrebird transport.",
            )}
          >
            <textarea
              dir="ltr"
              rows={3}
              placeholder="203.0.113.1:443 0123456789ABCDEF0123456789ABCDEF01234567"
              value={value.torBridges}
              onChange={(e) => set({ ...value, torBridges: e.target.value })}
            />
          </Label>
        </>
      )}
    </>
  );
}

/*
 * Tor profile form: Tor alone, Tor before/after a chosen server,
 * Aether (WARP) or Psiphon, in either direction. The bundled Tor
 * daemon is driven by the core tor outbound. obfs4, snowflake,
 * meek_lite and webtunnel bridges run through bundled lyrebird.
 */
function TorForm({
  value,
  set,
  servers,
  t,
}: {
  value: TorSettings;
  set: (v: TorSettings) => void;
  servers: Server[];
  t: T;
}) {
  const modes: Record<string, string> = {
    alone: "Tor alone",
    "server-after": "Server after Tor",
    "tor-after": "Tor after server",
    "tor-aether": "Tor after Aether",
    "aether-after": "Aether after Tor",
    "psiphon-after": "Psiphon after Tor",
    "tor-after-psiphon": "Tor after Psiphon",
  };
  const hints: Record<string, string> = {
    alone: "Free Tor with no server or config file. The first connection can take a while.",
    "server-after":
      "Traffic goes through Tor first, then your selected server. Use this when the server itself is filtered. Tor carries TCP, so UDP-based servers (WireGuard, Hysteria, TUIC, IKEv2) may not work in this mode.",
    "tor-after":
      "Traffic goes through your selected server first, then Tor. Use this when Tor itself is filtered.",
    "tor-aether":
      "Traffic goes through Aether WARP first, then Tor, so the exit is Tor's.",
    "aether-after":
      "Traffic goes through Tor first, then Aether WARP (MASQUE over HTTP/2), so the exit is WARP's. WireGuard cannot ride Tor.",
    "psiphon-after":
      "Traffic goes through Tor first, then Psiphon, so the exit is Psiphon's. Use this when Psiphon itself is filtered.",
    "tor-after-psiphon":
      "Traffic goes through Psiphon first, then Tor, so the exit is Tor's. Use this when Tor itself is filtered.",
  };
  const [bridgeType, setBridgeType] = useState("obfs4");
  const [bridgeIpv6, setBridgeIpv6] = useState(false);
  const [bridgeBusy, setBridgeBusy] = useState(false);
  const [bridgeNote, setBridgeNote] = useState("");
  const addBridges = (lines: string[]) => {
    const merged = mergeBridges(value.bridges, lines);
    if (merged.added) set({ ...value, bridges: merged.bridges });
    setBridgeNote(
      merged.added
        ? t("Bridges added") + ": " + merged.added
        : t("No new bridges were added."),
    );
  };
  const fetchBridges = async () => {
    setBridgeBusy(true);
    setBridgeNote("");
    try {
      const lines = await invoke<string[]>("tor_bridges", {
        transport: bridgeType,
        ipv6: bridgeIpv6,
      });
      addBridges(lines);
    } catch (e) {
      setBridgeNote(
        String(e).toLowerCase().includes("captcha")
          ? t(
              "BridgeDB did not return bridges. It may be asking for a captcha: open BridgeDB, solve it there, copy the lines and paste them here.",
            )
          : t(
              "Could not fetch bridges. Check your connection, or open BridgeDB and paste the lines manually.",
            ),
      );
    } finally {
      setBridgeBusy(false);
    }
  };
  const pasteBridges = async () => {
    try {
      const text = preview
        ? await navigator.clipboard.readText()
        : await readText();
      const lines = extractBridges(text || "");
      if (!lines.length)
        setBridgeNote(t("No bridge lines found in the clipboard."));
      else addBridges(lines);
    } catch {
      setBridgeNote(t("No bridge lines found in the clipboard."));
    }
  };
  const openBridgeDb = () => {
    const url = torBridgeUrl(bridgeType, bridgeIpv6);
    if (preview) window.open(url, "_blank", "noopener");
    else openUrl(url).catch((e) => setBridgeNote(String(e)));
  };
  const openGetBridgesBot = () => {
    const url = "https://t.me/GetBridgesBot";
    if (preview) window.open(url, "_blank", "noopener");
    else openUrl(url).catch((e) => setBridgeNote(String(e)));
  };
  const serverMode = ["server-after", "tor-after"].includes(value.mode);
  const psiphonMode = ["psiphon-after", "tor-after-psiphon"].includes(
    value.mode,
  );
  const picked = servers.findIndex(
    (n) =>
      value.server && JSON.stringify(n.raw) === JSON.stringify(value.server),
  );
  return (
    <>
      <p>
        {t(
          "Tor runs through the bundled Tor daemon. Chain it with any of your servers, with Aether or with Psiphon, in either direction, when one of them is filtered.",
        )}
      </p>
      <Label title={t("Chain mode")}>
        <select
          value={value.mode}
          onChange={(e) => set({ ...value, mode: e.target.value })}
        >
          {Object.entries(modes).map(([k, label]) => (
            <option key={k} value={k}>
              {t(label)}
            </option>
          ))}
        </select>
      </Label>
      <p>{t(hints[value.mode])}</p>
      <PsiphonRegionSelect
        t={t}
        value={value.exitCountry}
        set={(exitCountry) => set({ ...value, exitCountry })}
      />
      <Label
        title={t("Bridges (optional)")}
        desc={t(
          "One bridge line per line. Plain, obfs4, snowflake, meek_lite and webtunnel bridges work through the bundled lyrebird transport.",
        )}
      >
        <textarea
          dir="ltr"
          rows={3}
          placeholder="203.0.113.1:443 0123456789ABCDEF0123456789ABCDEF01234567"
          value={value.bridges}
          onChange={(e) => set({ ...value, bridges: e.target.value })}
        />
      </Label>
      <Label
        title={t("Get bridges automatically")}
        desc={t(
          "Fetch free bridges from bridges.torproject.org (BridgeDB) and add them above. BridgeDB offers plain, obfs4 and WebTunnel bridges; snowflake and meek_lite lines can still be pasted manually.",
        )}
      >
        <select
          value={bridgeType}
          onChange={(e) => setBridgeType(e.target.value)}
          aria-label={t("Bridge type")}
        >
          <option value="vanilla">{t("Plain (vanilla)")}</option>
          <option value="obfs4">obfs4</option>
          <option value="webtunnel">WebTunnel</option>
        </select>
      </Label>
      <Label title={t("IPv6 bridges")}>
        <Switch value={bridgeIpv6} set={setBridgeIpv6} />
      </Label>
      <div className="aetherTools">
        <button
          type="button"
          className="subtle"
          disabled={bridgeBusy}
          onClick={fetchBridges}
        >
          {bridgeBusy && <LoaderCircle size={16} className="spin" />}
          {t(bridgeBusy ? "Fetching bridges…" : "Fetch bridges")}
        </button>
        <button type="button" className="subtle" onClick={openBridgeDb}>
          {t("Open BridgeDB")}
        </button>
        <button type="button" className="subtle" onClick={openGetBridgesBot}>
          {t("Open @GetBridgesBot on Telegram")}
        </button>
        <button type="button" className="subtle" onClick={pasteBridges}>
          {t("Paste bridges from clipboard")}
        </button>
      </div>
      <p>
        {t(
          "BridgeDB sometimes asks for a captcha. Veloce never bypasses it: if fetching fails, open BridgeDB, solve the captcha there, copy the bridge lines, then paste them here.",
        )}
      </p>
      {bridgeNote && <p>{bridgeNote}</p>}
      {serverMode && (
        <>
          <Label title={t("Server")}>
            <select
              value={picked >= 0 ? String(picked) : ""}
              onChange={(e) => {
                const node = servers[Number(e.target.value)];
                if (node) set({ ...value, server: node.raw, serverLink: "" });
              }}
            >
              <option value="">{t("Paste a link or config below")}</option>
              {servers.map((n, i) => (
                <option key={n.id + i} value={i}>
                  {n.name} · {protocol(n.raw.type)}
                  {partnerAloneHop(n)
                    ? " · " + t("alone hop (its own chain is not used)")
                    : ""}
                </option>
              ))}
            </select>
          </Label>
          <textarea
            dir="ltr"
            rows={4}
            placeholder={t("Paste a server link or config (any protocol)")}
            value={value.serverLink}
            onChange={(e) =>
              set({ ...value, serverLink: e.target.value, server: null })
            }
          />
          {value.server && !value.serverLink && (
            <p>
              {t("Selected server")}: {value.server.tag || ""} ·{" "}
              {protocol(value.server.type)}
            </p>
          )}
        </>
      )}
      {psiphonMode && (
        <PsiphonRegionSelect
          t={t}
          value={value.psiphonRegion}
          set={(psiphonRegion) => set({ ...value, psiphonRegion })}
        />
      )}
      {["tor-aether", "aether-after"].includes(value.mode) && (
        <Label title={t("Aether protocol")}>
          <select
            dir="ltr"
            value={value.aether.protocol}
            onChange={(e) =>
              set({
                ...value,
                aether: { ...value.aether, protocol: e.target.value },
              })
            }
          >
            <option value="masque">MASQUE</option>
            <option value="wg">WireGuard</option>
            <option value="gool">Gool</option>
            <option value="gool-classic">Gool classic</option>
            <option value="mim">MASQUE-in-MASQUE</option>
          </select>
        </Label>
      )}
    </>
  );
}
/*
 * Turn imported text (or a fetched subscription) into servers: local
 * formats are converted in model.ts, the rest go to the core parser.
 */
export async function receive(
  text: string,
  url: boolean,
  allowHttp: boolean,
  id: string,
  name = "",
) {
  return (await receiveWithInfo(text, url, allowHttp, id, name)).nodes;
}
/*
 * Same as receive(), plus the provider subscription account info
 * (usage/expiry/support links) when the source carries it: response
 * headers forwarded by Rust for URLs, `#key: value` comments for
 * pasted text.
 */
export async function receiveWithInfo(
  text: string,
  url: boolean,
  allowHttp: boolean,
  id: string,
  name = "",
): Promise<{ nodes: Server[]; info?: SubscriptionInfo }> {
  const wrap = (nodes: Server[], info?: SubscriptionInfo) => ({
    nodes,
    info,
  });
  /*
   * WireGuard .conf, OpenVPN .ovpn and SIP008 are converted locally
   * to sing-box endpoints/outbounds; every other format (share
   * links, Base64, sing-box JSON, Clash YAML/JSON) goes through the
   * core parser. The format is sniffed from the content, never from
   * a file extension.
   */
  if (!url) {
    const decoded = decodeLayers(text);
    const wg = wireguard(decoded, name);
    if (wg) return wrap(unpack({ endpoints: [wg] }, id), parseSubscriptionInfo({}, text));
    const ovpn = openvpn(decoded, name);
    if (ovpn) return wrap(unpack({ endpoints: [ovpn] }, id), parseSubscriptionInfo({}, text));
    /*
     * An edited/shared OpenVPN endpoint JSON stays local so its
     * app-only auth_user_pass flag and dns list survive the round
     * trip instead of going through the core parser.
     */
    const nativeOvpn = nativeOpenVPN(decoded);
    if (nativeOvpn) return wrap(unpack(nativeOvpn, id), parseSubscriptionInfo({}, text));
    const sip = sip008(decoded);
    if (sip) return wrap(unpack(sip, id), parseSubscriptionInfo({}, text));
    const native = nativeWireGuard(decoded);
    if (native) return wrap(unpack(native, id), parseSubscriptionInfo({}, text));
    const aether = nativeAether(decoded);
    if (aether) return wrap(unpack(aether, id), parseSubscriptionInfo({}, text));
    const psiphon = nativePsiphon(decoded);
    if (psiphon) return wrap(unpack(psiphon, id), parseSubscriptionInfo({}, text));
    const tor = nativeTor(decoded);
    if (tor) return wrap(unpack(tor, id), parseSubscriptionInfo({}, text));
    const smartDns = nativeSmartDns(decoded);
    if (smartDns) return wrap(unpack(smartDns, id), parseSubscriptionInfo({}, text));
    const extracted = extractSmartDns(decoded);
    if (extracted.entries.length) {
      if (!extracted.rest.trim()) {
        return wrap(unpack({ outbounds: extracted.entries, endpoints: [] }, id), parseSubscriptionInfo({}, text));
      }
      const data = await invoke<Obj>("import_profiles", {
        text: normalize(extracted.rest, name),
        url: false,
        allowHttp,
      });
      const outbounds = Array.isArray(data.outbounds)
        ? [...data.outbounds, ...extracted.entries]
        : extracted.entries;
      return wrap(unpack({ ...data, outbounds }, id), parseSubscriptionInfo({}, text));
    }
  }
  const data = await invoke<Obj>("import_profiles", {
    text: url ? text : normalize(text, name),
    url,
    allowHttp,
  });
  const sub = data._subscription;
  return wrap(
    unpack(data, id),
    url
      ? parseSubscriptionInfo(sub?.headers || {}, sub?.comments || "")
      : parseSubscriptionInfo({}, text),
  );
}
/** Import dialog: link, file, QR scan and manual protocol forms. */
export function Import({
  source,
  node,
  locals = [],
  servers = [],
  target,
  link,
  preset,
  t,
  close,
  submit,
  onDelete,
}: {
  source?: Source;
  // The single node being edited (the pencil on an Aether row), when
  // it lives inside a larger profile or local subscription.
  node?: Server;
  // Existing local subscriptions the new configs can be added into.
  locals?: Source[];
  // Existing servers that can be chained with Psiphon.
  servers?: Server[];
  // Preselected local subscription (the + on its Profiles row).
  target?: Source;
  link?: string;
  /*
   * Preselected Profile type for a new profile (the New
   * subscription choices on the Profiles page: "local" for a local
   * subscription, "url" for an external subscription link).
   */
  preset?: string;
  t: T;
  close: () => void;
  submit: (value: Source, append?: boolean) => void;
  // Editing only: delete this config (or, from a profile's pencil,
  // the whole profile), after the in-dialog confirmation below.
  onDelete?: () => void;
}) {
  const editingAether =
    node?.raw.type === "aether"
      ? node
      : source &&
          !source.url &&
          source.nodes.length === 1 &&
          source.nodes[0].raw.type === "aether"
        ? source.nodes[0]
        : undefined;
  const editingPsiphon =
    node?.raw.type === "psiphon"
      ? node
      : source &&
          !source.url &&
          source.nodes.length === 1 &&
          source.nodes[0].raw.type === "psiphon"
        ? source.nodes[0]
        : undefined;
  const editingTor =
    node?.raw.type === "tor" && node.raw.tor
      ? node
      : source &&
          !source.url &&
          source.nodes.length === 1 &&
          source.nodes[0].raw.type === "tor" &&
          source.nodes[0].raw.tor
        ? source.nodes[0]
        : undefined;
  const editingNode =
    node && !editingAether && !editingPsiphon && !editingTor ? node : undefined;
  /*
   * Adding starts with no type chosen: only the type select box is
   * shown until the user picks one. Editing keeps the existing
   * type, and a deep link already knows it is a URL.
   */
  const [tab, go] = useState(
    editingAether
      ? "aether"
      : editingPsiphon
        ? "psiphon"
        : editingTor
          ? "tor"
          : editingNode
          ? "manual"
          : source
            ? source.url
              ? "url"
              : "text"
            : link
              ? "url"
              : preset || "",
  );
  const [name, setName] = useState(
    initialEditName(
      editingAether || editingPsiphon || editingTor || editingNode,
      source,
    ),
  );
  const [url, setURL] = useState(source?.url || link || "");
  const [text, setText] = useState(
    source && !source.url && !editingAether && !editingPsiphon && !editingTor
      ? JSON.stringify(
          {
            outbounds: source.nodes
              .filter((n) => !n.endpoint)
              .map((n) => n.raw),
            endpoints: source.nodes.filter((n) => n.endpoint).map((n) => n.raw),
          },
          null,
          2,
        )
      : "",
  );
  const [aether, setAether] = useState<AetherSettings>(
    editingAether ? aetherSettings(editingAether.raw) : aetherDefaults,
  );
  const [psiphon, setPsiphon] = useState<PsiphonSettings>(() =>
    editingPsiphon
      ? psiphonSettings(editingPsiphon.raw)
      : {
          mode: "alone",
          region: "",
          serverLink: "",
          server: null,
          aether: aetherDefaults,
          torExitCountry: "",
          torBridges: "",
        },
  );
  const [tor, setTor] = useState<TorSettings>(() =>
    editingTor
      ? torSettings(editingTor.raw)
      : {
          mode: "alone",
          exitCountry: "",
          bridges: "",
          serverLink: "",
          server: null,
          aether: aetherDefaults,
          psiphonRegion: "",
        },
  );
  const editingAny =
    editingAether || editingPsiphon || editingTor || editingNode;
  /*
   * Universal chain for the profile being added/edited. Manual
   * add defaults to Alone; editing prefills the saved chain.
   */
  const [chain, setChain] = useState<ChainSettings>(() =>
    chainOf(editingAny),
  );
  const [manual, setManual] = useState(
      editingNode ? JSON.stringify(editingNode.raw, null, 2) : "",
    ),
    [vpn, setVPN] = useState(""),
    [ovpn, setOvpn] = useState(""),
    [ovpnFile, setOvpnFile] = useState(""),
    [vpnUser, setVpnUser] = useState(""),
    [vpnPass, setVpnPass] = useState(""),
    [files, setFiles] = useState<{ name: string; content: string }[]>([]),
    // Where local configs go: "" standalone profile, "new" a fresh
    // local subscription, otherwise the id of an existing one.
    [dest, setDest] = useState(target?.id || ""),
    [localName, setLocalName] = useState(""),
    [allow, consent] = useState(false),
    [busy, wait] = useState(false),
    [error, fail] = useState(""),
    [confirmDelete, askDelete] = useState(false);
  const isUrl = tab === "url";
  const editing = !!source;
  let http = false;
  try {
    http = incoming(url).http;
  } catch {}
  /*
   * Merge freshly imported nodes into the chosen destination: an
   * existing local subscription keeps its name and earlier configs
   * (duplicates by identity are dropped), a new one is created, and
   * a standalone profile behaves exactly as before.
   */
  function destination(
    nodes: Server[],
    fallbackName: string,
    id: string,
  ): Source {
    if (editing && source)
      return {
        id: source.id,
        name: name.trim() || source.name,
        url: source.url,
        ...(source.local ? { local: true } : {}),
        nodes,
        updated: Date.now(),
      };
    const existing = locals.find((x) => x.id === dest);
    if (existing) {
      const seen = new Set(existing.nodes.map((n) => n.id));
      return {
        ...existing,
        nodes: [...existing.nodes, ...nodes.filter((n) => !seen.has(n.id))],
        updated: Date.now(),
      };
    }
    if (dest === "new")
      return {
        id,
        name: localName.trim() || name.trim() || fallbackName,
        url: "",
        local: true,
        nodes,
        updated: Date.now(),
      };
    return {
      id,
      name: name.trim() || fallbackName,
      url: "",
      nodes,
      updated: Date.now(),
    };
  }
  /*
   * Attach the universal chain to the single profile being saved,
   * validating the partner (exists, alone, supported combo)
   * before anything is stored.
   */
  function attachChain(nodes: Server[]): Server[] {
    if (chain.mode === "alone")
      return nodes.map((n) => ({
        ...n,
        chain: { mode: "alone", partnerId: "", partnerName: "" },
      }));
    if (nodes.length !== 1)
      throw Error(t("A chain can only be set on a single profile"));
    const partner = servers.find((n) => n.id === chain.partnerId) || null;
    const problem = chainError(nodes[0], chain, partner);
    if (problem) throw Error(t(problem));
    return [
      {
        ...nodes[0],
        chain: { ...chain, partnerName: partner!.name },
      },
    ];
  }
  async function submitForm() {
    fail("");
    wait(true);
    try {
      if (preview)
        throw Error(t("Download the desktop build for live network actions."));
      if (tab === "local") {
        // Create an empty local subscription; configs are added into
        // it afterwards, one by one or as a list.
        const title = name.trim();
        if (!title) throw Error(t("Name the local subscription first"));
        submit({
          id: crypto.randomUUID(),
          name: title,
          url: "",
          local: true,
          nodes: [],
          updated: Date.now(),
        });
        return;
      }
      const a = isUrl ? incoming(url) : null;
      if (a?.http && !allow) throw Error(t("Allow HTTP for this subscription"));
      const existing = locals.find((x) => x.id === dest);
      const id = source?.id || existing?.id || crypto.randomUUID();
      if (tab === "tor") {
        let settings = tor;
        if (
          ["server-after", "tor-after"].includes(settings.mode) &&
          !chainable(settings.server?.type)
        ) {
          if (!settings.serverLink.trim())
            throw Error(t("Choose the other hop for this Tor chain"));
          const parsed = await receive(settings.serverLink, false, allow, id);
          const server = parsed.find((n) => chainable(n.raw.type));
          if (!server)
            throw Error(t("Choose the other hop for this Tor chain"));
          settings = { ...settings, server: server.raw };
          setTor(settings);
        }
        const problem = torError(settings);
        if (problem) throw Error(problem);
        const raw = torRaw(
          name.trim() || editingTor?.name || "Tor",
          settings,
          editingTor?.raw.tor_id || crypto.randomUUID(),
        );
        const nodes = attachChain(unpack({ outbounds: [raw] }, id));
        if (editingTor && source) {
          submit(
            {
              ...source,
              name: editedSourceName(source, raw.tag),
              nodes: source.nodes.map((n) =>
                n.id === editingTor.id ? { ...nodes[0], id: editingTor.id } : n,
              ),
              updated: Date.now(),
            },
            true,
          );
        } else submit(destination(nodes, raw.tag, id), !!existing);
        return;
      }
      if (tab === "psiphon") {
        let settings = psiphon;
        if (
          ["server-after", "after-server"].includes(settings.mode) &&
          !chainable(settings.server?.type)
        ) {
          if (!settings.serverLink.trim())
            throw Error(
              t(
                "Choose a server or paste its link or config for this Psiphon chain mode",
              ),
            );
          const parsed = await receive(settings.serverLink, false, allow, id);
          const server = parsed.find((n) => chainable(n.raw.type));
          if (!server)
            throw Error(
              t(
                "Choose a server or paste its link or config for this Psiphon chain mode",
              ),
            );
          settings = { ...settings, server: server.raw };
          setPsiphon(settings);
        }
        const problem = psiphonError(settings);
        if (problem) throw Error(problem);
        const raw = psiphonRaw(
          name.trim() || editingPsiphon?.name || "Psiphon",
          settings,
          editingPsiphon?.raw.psiphon_id || crypto.randomUUID(),
        );
        const nodes = attachChain(unpack({ outbounds: [raw] }, id));
        if (editingPsiphon && source) {
          submit(
            {
              ...source,
              name: editedSourceName(source, raw.tag),
              nodes: source.nodes.map((n) =>
                n.id === editingPsiphon.id
                  ? { ...nodes[0], id: editingPsiphon.id }
                  : n,
              ),
              updated: Date.now(),
            },
            true,
          );
        } else submit(destination(nodes, raw.tag, id), !!existing);
        return;
      }
      if (tab === "aether") {
        const problem = aetherError(aether);
        if (problem) throw Error(problem);
        const raw = aetherRaw(
          name.trim() || editingAether?.name || "Aether",
          aether,
          editingAether?.raw.aether_id || crypto.randomUUID(),
        );
        const nodes = attachChain(unpack({ outbounds: [raw] }, id));
        if (editingAether && source) {
          // Replace only this node inside its profile/group.
          submit(
            {
              ...source,
              name: editedSourceName(source, raw.tag),
              nodes: source.nodes.map((n) =>
                n.id === editingAether.id
                  ? { ...nodes[0], id: editingAether.id }
                  : n,
              ),
              updated: Date.now(),
            },
            true,
          );
        } else submit(destination(nodes, raw.tag, id), !!existing);
        return;
      }
      let nodes: Server[];
      let subInfo: SubscriptionInfo | undefined;
      if (tab === "file" && files.length) {
        nodes = [];
        for (const f of files) {
          const base = f.name.replace(/\.[^.]+$/, "").trim();
          nodes.push(...(await receive(f.content, false, allow, id, base)));
        }
        const seen = new Set<string>();
        nodes = nodes.filter((n) =>
          seen.has(n.id) ? false : (seen.add(n.id), true),
        );
      } else {
        const content =
          a?.url ||
          (tab === "manual"
            ? manual
            : tab === "vpn"
              ? ovpn.trim()
                ? ovpn
                : vpn
              : text);
        if (tab === "vpn" && ovpn.trim() && detectFormat(ovpn) !== "openvpn")
          throw Error(t("Invalid OpenVPN configuration"));
        if (
          (tab === "manual" || (tab === "vpn" && !ovpn.trim())) &&
          content.trim()
        ) {
          try {
            const problem = profileError(JSON.parse(content));
            if (problem) throw Error(t(problem));
          } catch (e) {
            if (e instanceof SyntaxError)
              throw Error(t("Invalid configuration"));
            throw e;
          }
        }
        const received = await receiveWithInfo(
          content,
          isUrl,
          allow,
          id,
          name.trim() || ovpnFile,
        );
        nodes = received.nodes;
        subInfo = received.info;
      }
      // Credentials typed in the VPN tab fill an .ovpn that carries
      // none of its own (auth-user-pass without an inline block).
      if (tab === "vpn" && (vpnUser || vpnPass))
        for (const n of nodes)
          if (n.raw.type === "openvpn-client") {
            if (vpnUser) n.raw.username = vpnUser;
            if (vpnPass) n.raw.password = vpnPass;
            n.raw.auth_user_pass = true;
          }
      if (tab === "manual" && !editingNode && name.trim()) {
        for (const n of nodes)
          if (n.raw.type === "smartdns") {
            n.name = name.trim();
            n.raw = { ...n.raw, tag: name.trim() };
          }
      }
      if (
        (tab === "manual" || tab === "vpn") &&
        !nodes.some((n) => n.raw.type === "smartdns")
      )
        nodes = attachChain(nodes);
      if (editingNode && source) {
        /*
         * Replace only this node inside its profile, local
         * subscription or subscription, keeping its id so the
         * selection and favorites survive the edit.
         */
        const edited = { ...nodes[0], id: editingNode.id };
        if (name.trim() && name.trim() !== editingNode.name) {
          edited.name = name.trim();
          edited.raw = { ...edited.raw, tag: name.trim() };
        }
        submit(
          {
            ...source,
            nodes: source.nodes.map((n) =>
              n.id === editingNode.id ? edited : n,
            ),
            updated: Date.now(),
          },
          true,
        );
      } else if (isUrl)
        submit({
          id,
          name: name.trim() || subInfo?.title || a?.name || nodes[0].name,
          url: a?.url || "",
          nodes,
          updated: Date.now(),
          ...(subInfo ? { info: subInfo } : {}),
        });
      else submit(destination(nodes, nodes[0].name, id), !!existing);
    } catch (e) {
      fail(t(String(e).replace(/^Error:\s*/, "")));
    } finally {
      wait(false);
    }
  }
  async function file(list: FileList) {
    try {
      const picked: { name: string; content: string }[] = [];
      for (const f of Array.from(list)) {
        if (f.size > 4194304) throw Error("4 MiB");
        if (f.type.startsWith("image/")) {
          const img = await createImageBitmap(f);
          const canvas = document.createElement("canvas");
          const scale = Math.min(1, 1800 / Math.max(img.width, img.height));
          canvas.width = img.width * scale;
          canvas.height = img.height * scale;
          const ctx = canvas.getContext("2d")!;
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          img.close();
          const qr = (await import("jsqr")).default(
            ctx.getImageData(0, 0, canvas.width, canvas.height).data,
            canvas.width,
            canvas.height,
          );
          if (!qr) throw Error("Invalid QR");
          fill(qr.data);
          return;
        }
        picked.push({ name: f.name, content: await f.text() });
      }
      if (picked.length === 1 && tab !== "file") {
        fill(picked[0].content, picked[0].name);
        return;
      }
      setFiles(picked);
      const base = picked[0]?.name.replace(/\.[^.]+$/, "").trim();
      if (picked.length === 1 && base && !name.trim()) setName(base);
      go("file");
    } catch (e) {
      fail(t(String(e).replace(/^Error:\s*/, "")));
    }
  }
  function fill(s: string, filename = "") {
    const format = detectFormat(s);
    const base = filename.replace(/\.[^.]+$/, "").trim();
    if (format === "openvpn") {
      setOvpn(s);
      setOvpnFile(base);
      if (base && !name.trim()) setName(base);
      go("vpn");
    } else if (
      /^veloce:\/\//i.test(s.trim()) ||
      (/^https?:\/\//i.test(s.trim()) &&
        !s.trim().includes("\n") &&
        !s.includes("@"))
    ) {
      setURL(s.trim());
      go("url");
    } else {
      // WireGuard .conf, SIP008, Clash YAML, JSON, Base64 and share
      // links all land in Text, where content sniffing imports them.
      setText(s);
      setFiles([]);
      if (base && !name.trim()) setName(base);
      go("text");
    }
    consent(false);
  }
  const ready = !tab
    ? false
    : tab === "local"
      ? !!name.trim()
      : tab === "aether" || tab === "psiphon" || tab === "tor"
        ? true
        : tab === "file"
          ? files.length > 0 || !!text.trim()
          : !!(
              isUrl
                ? url
                : tab === "manual"
                  ? manual
                  : tab === "vpn"
                    ? ovpn.trim() || vpn
                    : text
            ).trim();
  return (
    <Modal
      title={source ? "Edit profile" : "Add profile"}
      close={() => !busy && close()}
      t={t}
    >
      <div className="body">
        <Label title={t("Profile type")}>
          <select
            value={tab}
            onChange={(e) => {
              go(e.target.value);
              if (
                !["manual", "vpn", "aether", "psiphon", "tor"].includes(
                  e.target.value,
                )
              )
                setChain({ mode: "alone", partnerId: "", partnerName: "" });
              fail("");
            }}
          >
            <option value="" disabled>
              {t("Select a type")}
            </option>
            {Object.entries({
              url: "URL",
              text: "Text",
              file: "File",
              local: "Local",
              vpn: "VPN",
              psiphon: "Psiphon",
              tor: "Tor",
              aether: "Aether",
              manual: "Manual",
            }).map(([k, label]) => (
              <option key={k} value={k}>
                {t(label)}
              </option>
            ))}
          </select>
        </Label>
        {tab && (
          <>
            <input
              placeholder={t(
                tab === "local" ? "Local subscription name" : "Name (optional)",
              )}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            {tab === "local" ? (
              <p>
                {t(
                  "A local subscription is a named group with no URL. Add configs into it one by one or as a list; it is never refreshed from the network.",
                )}
              </p>
            ) : tab === "tor" ? (
              <>
                <TorForm
                  t={t}
                  value={tor}
                  set={(v) => {
                    setTor(v);
                    // Built-in mode and universal Chain are either/or,
                    // visibly: picking one resets the other to Alone.
                    if (v.mode !== "alone" && chain.mode !== "alone")
                      setChain({ mode: "alone", partnerId: "", partnerName: "" });
                  }}
                  servers={servers.filter(
                    (n) => chainable(n.raw.type) && !n.raw.detour,
                  )}
                />
                <ChainPicker
                  t={t}
                  value={chain}
                  set={(v) => {
                    setChain(v);
                    if (v.mode !== "alone" && tor.mode !== "alone")
                      setTor({ ...tor, mode: "alone" });
                  }}
                  servers={servers}
                  selfId={editingAny?.id}
                  selfType="tor"
                />
              </>
            ) : tab === "psiphon" ? (
              <>
                <PsiphonForm
                  t={t}
                  value={psiphon}
                  set={(v) => {
                    setPsiphon(v);
                    if (v.mode !== "alone" && chain.mode !== "alone")
                      setChain({ mode: "alone", partnerId: "", partnerName: "" });
                  }}
                  servers={servers.filter(
                    (n) => chainable(n.raw.type) && !n.raw.detour,
                  )}
                />
                <ChainPicker
                  t={t}
                  value={chain}
                  set={(v) => {
                    setChain(v);
                    if (v.mode !== "alone" && psiphon.mode !== "alone")
                      setPsiphon({ ...psiphon, mode: "alone" });
                  }}
                  servers={servers}
                  selfId={editingAny?.id}
                  selfType="psiphon"
                />
              </>
            ) : tab === "aether" ? (
              <>
                <AetherForm t={t} value={aether} set={setAether} />
                <ChainPicker
                  t={t}
                  value={chain}
                  set={setChain}
                  servers={servers}
                  selfId={editingAny?.id}
                  selfType="aether"
                />
              </>
            ) : isUrl ? (
              <>
                <input
                  dir="ltr"
                  type="url"
                  placeholder="https://   ·   veloce://"
                  value={url}
                  onChange={(e) => {
                    setURL(e.target.value);
                    consent(false);
                  }}
                />
                {http && (
                  <Label
                    title={t("Allow HTTP for this subscription")}
                    desc={t("HTTP is not encrypted.")}
                  >
                    <Switch value={allow} set={consent} />
                  </Label>
                )}
              </>
            ) : tab === "manual" ? (
              <>
                <Manual t={t} value={manual} set={setManual} />
                {(() => {
                  try {
                    if (JSON.parse(manual || "{}")?.type === "smartdns") return false;
                  } catch {}
                  return true;
                })() && (
                  <ChainPicker
                    t={t}
                    value={chain}
                    set={setChain}
                    servers={servers}
                    selfId={editingAny?.id}
                  />
                )}
              </>
            ) : tab === "vpn" ? (
              <>
                <p>
                  {t(
                    "WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and Tailscale run inside the Hiddify (x-ray, sing-box) core. Fill the form, or import an OpenVPN .ovpn file below.",
                  )}
                </p>
                <Manual
                  t={t}
                  value={vpn}
                  set={setVPN}
                  types={[
                    "wireguard",
                    "awg",
                    "openconnect",
                    "openvpn-client",
                    "ikev2-client",
                    "sstp-client",
                    "masque-client",
                    "tailscale",
                  ]}
                />
                <ChainPicker
                  t={t}
                  value={chain}
                  set={setChain}
                  servers={servers}
                  selfId={editingAny?.id}
                />
                <label className="drop">
                  <FileUp />
                  {t("Choose .ovpn file")}
                  {ovpnFile && <> · {ovpnFile}</>}
                  <input
                    hidden
                    type="file"
                    accept=".ovpn,.conf,.txt,text/plain"
                    onChange={(e) => e.target.files && file(e.target.files)}
                  />
                </label>
                <textarea
                  dir="ltr"
                  rows={5}
                  placeholder={t("Or paste OpenVPN .ovpn contents")}
                  value={ovpn}
                  onChange={(e) => setOvpn(e.target.value)}
                />
                {/^[ \t]*auth-user-pass\b/im.test(ovpn) && (
                  <p>
                    {t(
                      "This .ovpn asks for a username and password (auth-user-pass). Enter them now, or leave them empty and Veloce will ask when you connect.",
                    )}
                  </p>
                )}
                <input
                  dir="ltr"
                  placeholder={t("Username (for .ovpn without credentials)")}
                  value={vpnUser}
                  onChange={(e) => setVpnUser(e.target.value)}
                />
                <input
                  dir="ltr"
                  type="password"
                  placeholder={t("Password (for .ovpn without credentials)")}
                  value={vpnPass}
                  onChange={(e) => setVpnPass(e.target.value)}
                />
              </>
            ) : tab === "file" ? (
              <>
                <label className="drop">
                  <FileUp />
                  {t("Choose file")} · {t("QR image")}
                  <input
                    hidden
                    type="file"
                    multiple
                    onChange={(e) => e.target.files && file(e.target.files)}
                  />
                </label>
                <p>
                  {t(
                    "WireGuard .conf, OpenVPN .ovpn, .txt share links, sing-box JSON, Clash YAML, Base64 and SIP008 are detected from the file contents, whatever the extension.",
                  )}
                </p>
                {files.length > 0 && (
                  <p dir="ltr">{files.map((f) => f.name).join(" · ")}</p>
                )}
              </>
            ) : (
              <textarea
                dir="ltr"
                rows={8}
                placeholder={t("Paste configuration")}
                value={text}
                onChange={(e) => setText(e.target.value)}
              />
            )}
            {!editing && !isUrl && tab !== "local" && (
              <>
                <Label title={t("Local subscription")}>
                  <select
                    value={dest}
                    onChange={(e) => setDest(e.target.value)}
                  >
                    <option value="">{t("Standalone profile")}</option>
                    {locals.map((x) => (
                      <option key={x.id} value={x.id}>
                        {x.name}
                      </option>
                    ))}
                    <option value="new">
                      {t("Create new local subscription")}
                    </option>
                  </select>
                </Label>
                {dest === "new" && (
                  <input
                    placeholder={t("Local subscription name")}
                    value={localName}
                    onChange={(e) => setLocalName(e.target.value)}
                  />
                )}
                {!locals.length && dest !== "new" && (
                  <p>
                    {t(
                      "No local subscription yet. Create one to group configs you add yourself.",
                    )}
                  </p>
                )}
              </>
            )}
            {editingNode && source?.url && (
              <p>
                {t(
                  "This server came from a subscription; your edit lasts until the next refresh.",
                )}
              </p>
            )}
            {(isUrl || tab === "text" || tab === "vpn") && (
              <button
                className="link"
                onClick={async () => {
                  try {
                    const s = preview
                      ? await navigator.clipboard.readText()
                      : await readText();
                    if (s) fill(s);
                  } catch (e) {
                    fail(t(String(e).replace(/^Error:\s*/, "")));
                  }
                }}
              >
                <Clipboard size={16} />
                {t("Paste from clipboard")}
              </button>
            )}
            {error && <p className="error">{error}</p>}
          </>
        )}
        {confirmDelete && source && onDelete && (
          <p className="error">
            {t(node ? "Delete this config?" : "Remove source")} ·{" "}
            {node?.name || source.name}
            <br />
            {t(
              node
                ? "This removes this config from this device. This cannot be undone."
                : "This removes the source and its saved servers from this device.",
            )}
          </p>
        )}
      </div>
      <footer>
        {source && onDelete && !confirmDelete && (
          <button
            className="danger"
            style={{ marginInlineEnd: "auto" }}
            disabled={busy}
            onClick={() => askDelete(true)}
          >
            <Trash2 size={16} /> {t(node ? "Delete config" : "Remove source")}
          </button>
        )}
        {confirmDelete ? (
          <>
            <button disabled={busy} onClick={() => askDelete(false)}>
              {t("Keep config")}
            </button>
            <button
              className="danger"
              disabled={busy}
              onClick={() => onDelete?.()}
            >
              <Trash2 size={16} /> {t(node ? "Delete config" : "Remove")}
            </button>
          </>
        ) : (
          <>
            <button disabled={busy} onClick={close}>
              {t("Cancel")}
            </button>
            <button
              className="primary"
              onClick={submitForm}
              disabled={busy || !ready || (isUrl && http && !allow)}
            >
              {busy ? <LoaderCircle className="spin" /> : <Plus size={16} />}
              {t(
                tab === "local"
                  ? "Create local subscription"
                  : source
                    ? "Save changes"
                    : "Import servers",
              )}
            </button>
          </>
        )}
      </footer>
    </Modal>
  );
}

/*
 * Connect-time OpenVPN credentials: an `auth-user-pass` .ovpn
 * imports without a username/password, so connecting asks for them
 * first. Confirming saves them with the profile (they stay editable
 * from the pencil) and the connect then continues.
 */
export function OpenVPNCredentials({
  node,
  t,
  close,
  confirm,
}: {
  node: Server;
  t: T;
  close: () => void;
  confirm: (username: string, password: string) => void;
}) {
  const target = openvpnCredentialTarget(node.raw) || node.raw;
  const [username, setUsername] = useState(String(target.username || ""));
  const [password, setPassword] = useState(String(target.password || ""));
  const ready = !!username.trim() && !!password;
  return (
    <Modal title="OpenVPN username and password" close={close} t={t}>
      <div className="body">
        <p>
          {t(
            "This OpenVPN profile uses auth-user-pass, so it needs a username and password. They are saved with the profile and can be changed later from the pencil (Edit) button.",
          )}
        </p>
        <Label title={t("Username")}>
          <input
            dir="ltr"
            autoFocus={!username}
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </Label>
        <Label title={t("Password")}>
          <input
            dir="ltr"
            type="password"
            autoFocus={!!username && !password}
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && ready)
                confirm(username.trim(), password);
            }}
          />
        </Label>
      </div>
      <footer>
        <button onClick={close}>{t("Cancel")}</button>
        <button
          className="primary"
          disabled={!ready}
          onClick={() => confirm(username.trim(), password)}
        >
          {t("Connect")}
        </button>
      </footer>
    </Modal>
  );
}

/** Share dialog: copyable link and QR code for one source. */
export function Share({
  source,
  t,
  close,
  note,
}: {
  source: Source;
  t: T;
  close: () => void;
  note: (x: string) => void;
}) {
  const [qr, image] = useState("");
  const sanitized = source.url
    ? { nodes: source.nodes, stripped: false }
    : stripSmartDnsSecrets(source.nodes);
  const value = source.url
    ? "veloce://import?url=" +
      encodeURIComponent(source.url) +
      "&name=" +
      encodeURIComponent(source.name)
    : JSON.stringify({
        outbounds: sanitized.nodes.filter((n) => !n.endpoint).map((n) => n.raw),
        endpoints: sanitized.nodes.filter((n) => n.endpoint).map((n) => n.raw),
      });
  useEffect(() => {
    if (value.length < 2200)
      import("qrcode")
        .then((q) => q.toDataURL(value, { width: 250, margin: 2 }))
        .then(image)
        .catch(() => {});
  }, [value]);
  return (
    <Modal title="Share" close={close} t={t}>
      <p>
        {source.name} · {t("This contains private credentials.")}
      </p>
      {sanitized.stripped && (
        <p className="hint">
          {t("Secret Smart DNS credentials were removed from the shared JSON.")}
        </p>
      )}
      {qr && <img className="qr" src={qr} alt="QR" />}
      <footer>
        <button onClick={close}>{t("Cancel")}</button>
        <button
          className="primary"
          onClick={async () => {
            try {
              if (preview) await navigator.clipboard.writeText(value);
              else await writeText(value);
              note(t("Copied"));
              close();
            } catch (e) {
              note(String(e));
            }
          }}
        >
          <Copy size={17} />
          {t(source.url ? "Copy link" : "Copy JSON")}
        </button>
      </footer>
    </Modal>
  );
}

// Custom routing rules editor (Routing page): ordered rules, first
// enabled match wins, applied before region routing.
function RulesEditor({
  s,
  set,
  t,
}: {
  s: Obj;
  set: (k: string, v: any) => void;
  t: T;
}) {
  const rules = readRules(s.customRules);
  const [draft, setDraft] = useState<CustomRule | null>(null);
  const [error, setError] = useState("");
  const save = (next: CustomRule[]) => set("customRules", next);
  const field = (
    k: keyof CustomRule,
    label: string,
    placeholder: string,
  ) => (
    <Label title={t(label)}>
      <input
        dir="ltr"
        placeholder={placeholder}
        value={String(draft?.[k] || "")}
        onChange={(e) => draft && setDraft({ ...draft, [k]: e.target.value })}
      />
    </Label>
  );
  return (
    <>
      <p>
        {t(
          "Rules are checked top to bottom; the first enabled rule that matches decides. They apply before region routing.",
        )}
      </p>
      {rules.map((rule, i) => (
        <div className="ruleRow" key={rule.id}>
          <Switch
            value={rule.enabled}
            set={(v) =>
              save(rules.map((r) => (r.id === rule.id ? { ...r, enabled: v } : r)))
            }
          />
          <span className="truncate">
            {rule.name || t("Routing rule")} · {t(rule.action)}
            <small dir="ltr">
              {[
                rule.domainSuffixes,
                rule.domainKeywords,
                rule.ipCidrs,
                rule.ports,
                rule.processNames,
              ]
                .filter(Boolean)
                .join(" · ")}
            </small>
          </span>
          <button
            className="icon"
            title={t("Move up")}
            disabled={i === 0}
            onClick={() => {
              const next = [...rules];
              [next[i - 1], next[i]] = [next[i], next[i - 1]];
              save(next);
            }}
          >
            ↑
          </button>
          <button
            className="icon"
            title={t("Move down")}
            disabled={i === rules.length - 1}
            onClick={() => {
              const next = [...rules];
              [next[i + 1], next[i]] = [next[i], next[i + 1]];
              save(next);
            }}
          >
            ↓
          </button>
          <button
            className="subtle"
            onClick={() => {
              setDraft({ ...rule });
              setError("");
            }}
          >
            {t("Edit")}
          </button>
          <button
            className="icon"
            title={t("Delete rule")}
            onClick={() => save(rules.filter((r) => r.id !== rule.id))}
          >
            <Trash2 size={16} />
          </button>
        </div>
      ))}
      {!rules.length && <p>{t("No custom routing rules yet.")}</p>}
      {draft ? (
        <>
          <Label title={t("Rule name")}>
            <input
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </Label>
          <Label title={t("Action")}>
            <select
              value={draft.action}
              onChange={(e) => setDraft({ ...draft, action: e.target.value })}
            >
              <option value="proxy">{t("proxy")}</option>
              <option value="direct">{t("direct")}</option>
              <option value="block">{t("block")}</option>
            </select>
          </Label>
          {field("domainSuffixes", "Domain suffixes", "example.com, bank.example")}
          {field("domainKeywords", "Domain keywords", "ads, tracker")}
          {field("ipCidrs", "IP / CIDR", "203.0.113.0/24, 198.51.100.7")}
          {field("ports", "Ports", "443, 8000:9000")}
          {field(
            "processNames",
            "Process names",
            "firefox.exe, chrome.exe",
          )}
          <Label title={t("Network")}>
            <select
              value={draft.network}
              onChange={(e) => setDraft({ ...draft, network: e.target.value })}
            >
              <option value="">{t("TCP and UDP")}</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </Label>
          <p>{t("Process names apply in TUN mode.")}</p>
          {error && <p className="error">{error}</p>}
          <footer>
            <button onClick={() => setDraft(null)}>{t("Cancel")}</button>
            <button
              className="primary"
              onClick={() => {
                const problem = ruleError(draft);
                if (problem) return setError(t(problem));
                save(
                  rules.some((r) => r.id === draft.id)
                    ? rules.map((r) => (r.id === draft.id ? draft : r))
                    : [...rules, draft],
                );
                setDraft(null);
              }}
            >
              {t("Save rule")}
            </button>
          </footer>
        </>
      ) : (
        <button
          className="subtle"
          onClick={() => {
            setDraft(blankRule(crypto.randomUUID()));
            setError("");
          }}
        >
          <Plus size={16} /> {t("Add rule")}
        </button>
      )}
    </>
  );
}

// LAN/Wi-Fi sharing controls: protocol, bind, port, optional auth,
// LAN IP, copy link and QR, live start/stop while connected.
function LanSharing({
  s,
  set,
  t,
  info,
  online,
  note,
}: {
  s: Obj;
  set: (k: string, v: any) => void;
  t: T;
  info: Obj;
  online: boolean;
  note: (x: string) => void;
}) {
  const [status, setStatus] = useState<Obj>({});
  const [qr, setQr] = useState("");
  const lanIp = status.lan || info.lan || "";
  const link = lanIp ? lanLink(s, lanIp) : "";
  const problem = lanError(s);
  useEffect(() => {
    if (!preview)
      invoke<Obj>("lan_status").then(setStatus).catch(() => {});
  }, [online]);
  useEffect(() => {
    if (link)
      import("qrcode")
        .then((q) => q.toDataURL(link, { width: 220, margin: 2 }))
        .then(setQr)
        .catch(() => setQr(""));
    else setQr("");
  }, [link]);
  async function apply(next: Obj) {
    if (preview || !online) return;
    try {
      if (next.share) {
        const bad = lanError(next);
        if (bad) throw Error(t(bad));
        setStatus(await invoke<Obj>("lan_start", { settings: next }));
        note(t("LAN sharing started"));
      } else {
        setStatus(await invoke<Obj>("lan_stop"));
        note(t("LAN sharing stopped"));
      }
    } catch (e) {
      note(t(String(e).replace(/^Error:\s*/, "")));
      if (next.share) set("share", false);
    }
  }
  const input = (
    k: string,
    title: string,
    opts: { min?: number; max?: number; secret?: boolean } = {},
  ) => (
    <Label title={t(title)}>
      <input
        dir="ltr"
        type={opts.secret ? "password" : opts.min ? "number" : "text"}
        value={s[k]}
        min={opts.min}
        max={opts.max}
        onChange={(e) =>
          set(k, opts.min ? Number(e.target.value) : e.target.value)
        }
        onBlur={() => {
          if (opts.min)
            set(k, Math.max(opts.min, Math.min(opts.max!, Number(s[k]) || opts.min)));
        }}
      />
    </Label>
  );
  const select = (k: string, title: string, options: Record<string, string>) => (
    <Label title={t(title)}>
      <select value={s[k]} onChange={(e) => set(k, e.target.value)}>
        {Object.entries(options).map(([k2, v]) => (
          <option value={k2} key={k2}>
            {t(v)}
          </option>
        ))}
      </select>
    </Label>
  );
  return (
    <>
      <Label title={t("Share proxy on LAN")}>
        <Switch
          value={s.share}
          set={(v) => {
            set("share", v);
            void apply({ ...s, share: v });
          }}
        />
      </Label>
      <p>
        {t("Status")}:{" "}
        {t(
          status.active
            ? "LAN sharing active"
            : s.share
              ? "Starts on connect"
              : "LAN sharing stopped",
        )}
        {lanIp ? (
          <>
            {" · "}
            <span dir="ltr">{lanIp}</span>
          </>
        ) : (
          <> · {t("No private IPv4 address")}</>
        )}
      </p>
      {s.share && (
        <>
          {select("lanProtocol", "LAN protocol", {
            mixed: "Mixed (SOCKS5 + HTTP)",
            socks: "SOCKS5 only",
            http: "HTTP only",
          })}
          {select("lanBind", "Bind address", {
            all: "All interfaces",
            lan: "LAN address only",
          })}
          {input("lanPort", "LAN port · 1024–65535", { min: 1024, max: 65535 })}
          <Label title={t("Require authentication")}>
            <Switch value={s.lanAuth} set={(v) => set("lanAuth", v)} />
          </Label>
          {s.lanAuth && (
            <>
              {input("lanUsername", "LAN username")}
              {input("password", "Password · 8–128 characters", {
                secret: true,
              })}
            </>
          )}
          {problem && <p className="error">{t(problem)}</p>}
          {link && (
            <>
              <p dir="ltr">{link}</p>
              {qr && <img className="qr" src={qr} alt="QR" />}
              <div className="aetherTools">
                <button
                  className="subtle"
                  onClick={async () => {
                    try {
                      if (preview) await navigator.clipboard.writeText(link);
                      else await writeText(link);
                      note(t("Copied"));
                    } catch (e) {
                      note(String(e));
                    }
                  }}
                >
                  <Copy size={16} /> {t("Copy link")}
                </button>
                {online && (
                  <button
                    className="subtle"
                    onClick={() => void apply(s)}
                  >
                    {t("Apply LAN sharing")}
                  </button>
                )}
              </div>
            </>
          )}
          <p>
            {t(
              "Use only on a trusted LAN. Connections to this local proxy are not encrypted by Veloce. Reconnect after changing networks.",
            )}
          </p>
        </>
      )}
    </>
  );
}

/** Settings screen: mode, routing, DNS, language and protection. */
export function Settings({
  s,
  set,
  t,
  routing,
  info,
  protect,
  updates,
  note,
  online,
  resetAll,
}: {
  s: Obj;
  set: (k: string, v: any) => void;
  t: T;
  routing: boolean;
  info: Obj;
  protect: (pass: string) => void;
  updates: () => void;
  note: (s: string) => void;
  online: boolean;
  resetAll: () => void;
}) {
  const [tab, go] = useState("general"),
    [pass, key] = useState(""),
    [auto, on] = useState(false),
    [confirmReset, askReset] = useState(false);
  useEffect(() => {
    if (!preview)
      isEnabled()
        .then(on)
        .catch(() => {});
  }, []);
  const toggle = (k: string, title: string, desc?: string) => (
    <Label title={t(title)} desc={desc ? t(desc) : ""}>
      <Switch value={s[k]} set={(v) => set(k, v)} />
    </Label>
  );
  const input = (
    k: string,
    title: string,
    min?: number,
    max?: number,
    secret = false,
  ) => (
    <Label title={t(title)}>
      <input
        dir="ltr"
        type={secret ? "password" : min ? "number" : "text"}
        value={s[k]}
        min={min}
        max={max}
        onChange={(e) => set(k, min ? Number(e.target.value) : e.target.value)}
        onBlur={() => {
          if (min) set(k, Math.max(min, Math.min(max!, s[k])));
        }}
      />
    </Label>
  );
  const select = (
    k: string,
    title: string,
    options: Record<string, string>,
  ) => (
    <Label title={t(title)}>
      <select value={s[k]} onChange={(e) => set(k, e.target.value)}>
        {Object.entries(options).map(([k, v]) => (
          <option value={k} key={k}>
            {t(v)}
          </option>
        ))}
      </select>
    </Label>
  );
  /*
   * Numeric select box (timeout, concurrency): the value
   * stays a number, and there is no numeric field that can
   * stick or fail to parse.
   */
  const selectNum = (k: string, title: string, min: number, max: number) => (
    <Label title={t(title)}>
      <select
        value={Math.max(min, Math.min(max, Number(s[k]) || min))}
        onChange={(e) => set(k, Number(e.target.value))}
      >
        {Array.from({ length: max - min + 1 }, (_, i) => min + i).map((n) => (
          <option value={n} key={n}>
            {n}
          </option>
        ))}
      </select>
    </Label>
  );
  const group = (title: string, items: ReactNode) => (
    <section className="panel options">
      <h3>{t(title)}</h3>
      {items}
    </section>
  );
  const open = (url: string) =>
    preview
      ? window.open(url, "_blank", "noopener")
      : openUrl(url).catch((e) => note(String(e)));
  /*
   * Reset is offered on both Settings -> General and the Routing
   * page, and works while connected too: the caller reconnects
   * with the reset settings instead of refusing.
   */
  const resetGroup = group(
    "Reset to default",
    confirmReset ? (
      <>
        <p className="error">
          {t(
            "Reset all settings to their defaults? Servers, profiles and favorites are kept; the interface language is kept too.",
          )}
        </p>
        <footer>
          <button onClick={() => askReset(false)}>{t("Cancel")}</button>
          <button
            className="danger"
            onClick={() => {
              askReset(false);
              resetAll();
            }}
          >
            {t("Reset to default")}
          </button>
        </footer>
      </>
    ) : (
      <button className="subtle" onClick={() => askReset(true)}>
        {t("Reset to default")}
      </button>
    ),
  );
  return (
    <div className="prefs">
      {routing ? (
        <>
          {group(
            "Smart routing",
            <>
              {select("regional", "Routing", {
                off: "Disabled",
                auto: "Automatic",
                custom: "Custom",
              })}
              {select("region", "Routing region", {
                ir: "Iran",
                cn: "China",
                ru: "Russia",
                af: "Afghanistan",
                id: "Indonesia",
                tr: "Turkey",
                br: "Brazil",
                other: "Other",
              })}
              {s.regional === "custom" && (
                <>
                  {toggle("geoIp", "GeoIP", "Regional IPv4 and IPv6 ranges")}
                  {toggle("geoSite", "GeoSite", "Regional domain names")}
                </>
              )}
              {s.regional !== "off" && s.region !== "other" && (
                <p>
                  {t("Direct routes use your own IP.")}{" "}
                  {["af", "br", "id", "tr"].includes(s.region) &&
                    "GeoSite · " + t("Country suffix only")}
                </p>
              )}
              {toggle(
                "bypassLan",
                "Bypass local networks",
                "Reach private IPs outside the tunnel",
              )}
            </>,
          )}
          {group(
            "Split tunneling",
            <>
              {select("apps", "App selection", {
                all: "All",
                except: "Exclude",
                only: "Only",
              })}
              {s.apps !== "all" && (
                <>
                  <textarea
                    dir="ltr"
                    rows={3}
                    value={s.processes}
                    onChange={(e) => set("processes", e.target.value)}
                    placeholder="firefox.exe, chrome.exe"
                  />
                  <p>
                    {t("Process names, separated by commas")} ·{" "}
                    {t("Applies in TUN mode.")}
                  </p>
                </>
              )}
            </>,
          )}
          {group(
            "Custom routing rules",
            <RulesEditor s={s} set={set} t={t} />,
          )}
          {group(
            "LAN sharing",
            <LanSharing
              s={s}
              set={set}
              t={t}
              info={info}
              online={online}
              note={note}
            />,
          )}
          {resetGroup}
        </>
      ) : (
        <>
          <Tabs
            t={t}
            values={{
              general: "General",
              network: "Network",
              transport: "Transport",
              security: "Security",
              about: "About",
            }}
            value={tab}
            set={go}
          />
          {tab === "general" && (
            <>
              {group(
                "Appearance",
                <>
                  {select("lang", "Language", languages)}
                  {select("theme", "Theme", { dark: "Dark", light: "Light" })}
                  {select("accent", "Accent", {
                    iris: "Iris",
                    lagoon: "Lagoon",
                    rose: "Rose",
                  })}
                  {toggle("motion", "Motion", "Turn off for low GPU usage")}
                </>,
              )}
              {group(
                "Connection",
                <>
                  <Label title={t("Launch at login")}>
                    <Switch
                      value={auto}
                      set={(v) => {
                        if (preview) return on(v);
                        (v ? enable() : disable())
                          .then(() => on(v))
                          .catch((e) => note(String(e)));
                      }}
                    />
                  </Label>
                  {toggle("auto", "Auto-connect")}
                  {toggle(
                    "refresh",
                    "Refresh on launch",
                    "Update feeds older than 24 hours when disconnected",
                  )}
                  {toggle(
                    "updates",
                    "Check on launch",
                    "Contact GitHub for the latest stable release",
                  )}
                </>,
              )}
              {group(
                "Service mode",
                <>
                  {select("mode", "Service mode", {
                    tun: "VPN (TUN)",
                    system: "System Proxy",
                    proxy: "Proxy",
                  })}
                  <p>
                    {t(
                      "VPN routes all traffic through the tunnel. Proxy only serves a local SOCKS5/HTTP inbound on the proxy port, for apps you point at it by hand.",
                    )}
                  </p>
                  {s.mode === "proxy" &&
                    input("proxyPort", "Proxy port · 1024–65535", 1024, 65535)}
                  {s.mode === "proxy" && (
                    <p dir="ltr">SOCKS5 / HTTP · 127.0.0.1:{s.proxyPort}</p>
                  )}
                </>,
              )}
              {resetGroup}
            </>
          )}
          {tab === "network" && (
            <>
              {group(
                "DNS resolver",
                <>
                  {input("dns", "Resolver address")}
                  {input("bootstrap", "Bootstrap DNS IP")}
                  {select("strategy", "IPv6", {
                    prefer_ipv6: "Prefer v6",
                    prefer_ipv4: "Prefer v4",
                    ipv4_only: "IPv4 only",
                    ipv6_only: "IPv6 only",
                  })}
                  {toggle(
                    "dnsDirect",
                    "Direct DNS",
                    "Use a separate resolver for direct routes only. Proxied queries stay in the tunnel.",
                  )}
                  {s.dnsDirect && <Label title={t("Direct DNS address")} desc={t("IP, DNS URL or local; blank uses the resolver address above.")}>
                    <input dir="ltr" value={s.directResolver || ""} placeholder={s.dns} onChange={(e) => set("directResolver", e.target.value)}/>
                  </Label>}
                  {toggle("noCache", "Disable DNS cache")}
                  {toggle("fakeDns", "Enable FakeDNS", "Applies in TUN mode.")}
                </>,
              )}
              {group(
                "Tunnel",
                <>
                  {select("stack", "Stack", {
                    mixed: "Mixed",
                    system: "System",
                    gvisor: "gVisor",
                  })}
                  {toggle(
                    "blockWebQuic",
                    "Block web QUIC in VPN mode",
                    "Try this if sites keep loading. Rejects QUIC on UDP port 443 in the tunnel so browsers can retry over TCP. Reconnects the VPN.",
                  )}
                  {input("mtu", "VPN MTU · 1280–9000", 1280, 9000)}
                  {input("port", "Mixed port", 1024, 65535)}
                  {input("proxyPort", "Proxy port · 1024–65535", 1024, 65535)}
                </>,
              )}
              {group(
                "WebRTC",
                <>
                  {select("webrtc", "WebRTC route", {
                    proxy: "Through proxy",
                    direct: "Direct (bypass)",
                    block: "Block",
                  })}
                  <p>
                    {t(
                      "Proxy (default) sends WebRTC/STUN through the selected server, Direct lets it bypass the tunnel and can reveal your real IP, and Block rejects it. In VPN (TUN) mode a firewall guard also blocks WebRTC that browsers try to send outside the tunnel; in System Proxy mode, apps that ignore the system proxy are not covered.",
                    )}
                  </p>
                </>,
              )}
            </>
          )}
          {tab === "transport" && (
            <>
              {group(
                "Transport",
                <>
                  {select("mux", "Mux · compatible protocols only", {
                    off: "Off",
                    smux: "smux",
                    yamux: "yamux",
                    h2mux: "h2mux",
                    rmux: "rmux",
                  })}
                  {input("streams", "Max streams · 1–256", 1, 256)}
                  {toggle("padding", "Mux padding")}
                  {select("fragment", "TLS fragment", {
                    off: "Off",
                    segment: "Segment",
                    record: "Record",
                  })}
                  {input(
                    "fragmentDelay",
                    "Fallback delay · 1–5000 ms",
                    1,
                    5000,
                  )}
                </>,
              )}
              {group(
                "Real Delay",
                <>
                  {select("test", "Test type", {
                    url: "URL test",
                    tcp: "TCP",
                    icmp: "ICMP",
                  })}
                  {input("target", "Test URL")}
                  {selectNum(
                    "timeout",
                    "Timeout per request · 2–30 seconds",
                    2,
                    30,
                  )}
                  {selectNum(
                    "testConcurrency",
                    "Servers tested at once · 1–32",
                    1,
                    32,
                  )}
                  {toggle("warm", "Warm")}
                  <p>
                    {t(
                      "Warm tests send the request twice on the same connection and report only the second one, like Android and Hiddify.",
                    )}
                  </p>
                  {select("log", "Core log level", {
                    error: "Error",
                    warn: "Warning",
                    info: "Info",
                    debug: "Debug",
                    trace: "Trace",
                    fatal: "Fatal",
                    panic: "Panic",
                    off: "Off",
                  })}
                </>,
              )}
            </>
          )}
          {tab === "security" && (
            <>
              {group(
                "Vault password",
                <>
                  <p>
                    {t(
                      info.protected
                        ? "Password protection enabled"
                        : "Local encryption uses a key stored beside your profiles. Set a password for separate protection.",
                    )}
                  </p>
                  <Label title={t("Vault password")}>
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={pass}
                      onChange={(e) => key(e.target.value)}
                      placeholder={t("At least 8 characters")}
                    />
                  </Label>
                  <footer>
                    {info.protected && (
                      <button onClick={() => protect("")}>
                        {t("Remove password")}
                      </button>
                    )}
                    <button
                      className="primary"
                      disabled={pass.length < 8}
                      onClick={() => {
                        protect(pass);
                        key("");
                      }}
                    >
                      <LockKeyhole size={15} />
                      {t("Set password")}
                    </button>
                  </footer>
                </>,
              )}
              {group(
                "System Proxy",
                toggle(
                  "hold",
                  "Keep proxy on core failure",
                  "Only affects apps that use the system proxy.",
                ),
              )}
            </>
          )}
          {tab === "about" && (
            <>
              {group(
                "Veloce",
                <>
                  <Label
                    title={
                      "v" + info.version + (info.portable ? " · Portable" : "")
                    }
                  >
                    <span>
                      {info.platform} · {info.arch}
                    </span>
                  </Label>
                  <Label title="Hiddify (x-ray, sing-box) Core 6.2.1">
                    <span>
                      {info.core ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <Label
                    title={"Aether Core " + (info.aetherVersion || "2.5.0")}
                    desc={t("Embedded Cloudflare WARP core by CluvexStudio · AGPL-3.0")}
                  >
                    <span>
                      {info.aether ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <Label
                    title="Psiphon Core 2.0.44"
                    desc={t(
                      "Official Psiphon core (psiphon-labs/psiphon-tunnel-core) · GPL-3.0, run by the Aether core",
                    )}
                  >
                    <span>
                      {info.aether ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <Label
                    title="Tor Core 0.4.9.18"
                    desc={t(
                      "Bundled Tor daemon (expert bundle) driven by the Hiddify (x-ray, sing-box) core, with lyrebird for obfs4/snowflake/webtunnel bridges. Aether after Tor works through the universal chain.",
                    )}
                  >
                    <span>
                      {info.core ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <Label
                    title="Xray"
                    desc={t(
                      "XHTTP, FinalMask, mKCP, Raw, XDrive, custom gRPC paths and VLESS encryption for Xray-compatible servers, through the Hiddify (x-ray, sing-box) core",
                    )}
                  >
                    <span>
                      {info.core ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <button className="primary" onClick={updates}>
                    {t("Check updates")}
                  </button>
                  {info.latest && (
                    <button
                      className="link"
                      style={{ marginInlineStart: 14 }}
                      onClick={() =>
                        open(
                          "https://github.com/frank-vpl/Veloce-Desktop/releases/latest",
                        )
                      }
                    >
                      {t("Get update")} · {info.latest}
                      <ArrowUpRight size={16} />
                    </button>
                  )}
                </>,
              )}
              {group(
                "About developer",
                <>
                  <Label title={t("About developer")}>
                    <span>Hossein Pira</span>
                  </Label>
                  {(
                    [
                      ["Telegram", "@h3dev", "https://t.me/h3dev"],
                      [
                        "Email",
                        "h3dev.pira@gmail.com",
                        "mailto:h3dev.pira@gmail.com",
                      ],
                      [
                        "GitHub",
                        "frank-vpl/Veloce-Desktop",
                        "https://github.com/frank-vpl/Veloce-Desktop",
                      ],
                    ] as const
                  ).map(([label, value, url]) => (
                    <Label title={t(label)} key={label}>
                      <button
                        className="link"
                        dir="ltr"
                        onClick={() => open(url)}
                      >
                        {value}
                        <ArrowUpRight size={15} />
                      </button>
                    </Label>
                  ))}
                  <Label title={t("Contributors")}>
                    <button
                      className="link"
                      onClick={() =>
                        open(
                          "https://github.com/frank-vpl/Veloce-Desktop/graphs/contributors",
                        )
                      }
                    >
                      {t("Contributors")}
                      <ArrowUpRight size={15} />
                    </button>
                  </Label>
                </>,
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
