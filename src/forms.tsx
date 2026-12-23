// Form components: modals, tabs, protocol editors and settings controls.
import { useState, useRef, useEffect, type ReactNode } from "react";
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
} from "lucide-react";
import {
  type Obj,
  type Source,
  incoming,
  unpack,
  normalize,
  isWireGuard,
  nativeWireGuard,
  nativeAether,
  wireguard,
  protocol,
  aetherDefaults,
  aetherError,
  aetherRaw,
  aetherSettings,
  type AetherSettings,
} from "./model";
import protocolData from "./protocols.json";
import extra from "./fields.json";
import { languages, type T } from "./i18n";
import { preview } from "./preview";
const schema: Record<string, Record<string, string[]>> = protocolData;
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
    .split("_")
    .map((x) =>
      ["id", "mtu", "tls", "uuid", "ip", "sni", "alpn"].includes(x)
        ? x.toUpperCase()
        : x[0].toUpperCase() + x.slice(1),
    )
    .join(" ");
function Manual({
  value,
  set,
  t,
}: {
  value: string;
  set: (s: string) => void;
  t: T;
}) {
  const [view, change] = useState("form");
  const [fields, edit] = useState<Record<string, string>>({});
  const [all, more] = useState(false);
  const [type, select] = useState("vless");
  const defs: Record<string, string[]> = {
    ...schema[type],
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
        let out: Obj = { type };
        try {
          for (const [path, str] of Object.entries(data)) {
            if (!str) continue;
            const keys = path.split(".");
            const field = keys.pop()!;
            let o = out;
            for (const part of keys) o = o[part] ??= {};
            const [format] = keys.length
              ? (extra as any)[keys[0]]?.[field] || ["string"]
              : defs[field] || ["string"];
            o[field] =
              format === "integer"
                ? Number(str)
                : format === "boolean"
                  ? str === "true"
                  : format === "array" || format === "object"
                    ? JSON.parse(str)
                    : str;
          }
          set(JSON.stringify(out, null, 2));
        } catch {
          set("");
        }
      };
      if (!prefix && key === "tls")
        return (
          <details key={k}>
            <summary>TLS · uTLS · REALITY</summary>
            {form(
              {
                ...extra.tls,
                "utls.enabled": ["boolean"],
                "utls.fingerprint": [
                  "string",
                  "chrome",
                  "firefox",
                  "safari",
                  "edge",
                  "ios",
                  "android",
                  "randomized",
                ],
                "reality.enabled": ["boolean"],
                "reality.public_key": ["string"],
                "reality.short_id": ["string"],
              },
              "tls.",
            )}
          </details>
        );
      if (!prefix && key === "multiplex")
        return (
          <details key={k}>
            <summary>Multiplex</summary>
            {form(extra.multiplex, "multiplex.")}
          </details>
        );
      if (!prefix && key === "transport")
        return (
          <details key={k}>
            <summary>{t("Transport")}</summary>
            {form(
              {
                type: ["string", "ws", "http", "httpupgrade", "grpc", "quic"],
                path: ["string"],
                host: ["string"],
                headers: ["object"],
                service_name: ["string"],
              },
              "transport.",
            )}
          </details>
        );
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
          ) : (
            <input
              dir="ltr"
              placeholder={
                kind === "array" ? "[ … ]" : kind === "object" ? "{ … }" : ""
              }
              type={
                kind === "integer"
                  ? "number"
                  : /password|private_key|auth_key|psk/.test(key)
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
        set={change}
        values={{ form: "Form", json: "JSON" }}
      />
      {view === "json" ? (
        <textarea
          dir="ltr"
          value={value}
          onChange={(e) => set(e.target.value)}
          rows={13}
        />
      ) : (
        <>
          <Label title={t("Protocol")}>
            <select
              dir="ltr"
              value={type}
              onChange={(e) => {
                select(e.target.value);
                edit({});
                set(JSON.stringify({ type: e.target.value }));
              }}
            >
              {Object.keys(schema).map((k) => (
                <option value={k} key={k}>
                  {protocol(k)}
                </option>
              ))}
            </select>
          </Label>
          {form(defs)}
          <button className="link" onClick={() => more(!all)}>
            {t(all ? "Hide optional fields" : "Show all optional fields")}
          </button>
        </>
      )}
    </>
  );
}

// Aether profile form: no server, link or config file — the bundled
// Aether core registers a free Cloudflare WARP identity and scans for a
// gateway itself. The same form adds a profile and edits an existing
// one (the pencil on its server row), prefilled with every setting.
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
  // Endpoint scan and WARP key generation, like PattNG's Aether
  // editor: scan runs the core with these settings and fills the
  // manual peer with the gateway it finds; key generation registers
  // fresh WireGuard/MASQUE identities. Both stay cancellable.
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
export async function receive(
  text: string,
  url: boolean,
  allowHttp: boolean,
  id: string,
  name = "",
) {
  // WireGuard .conf is converted locally to a sing-box endpoint; every
  // other format still goes through the core parser.
  if (!url) {
    const wg = wireguard(text, name);
    if (wg) return unpack({ endpoints: [wg] }, id);
    const native = nativeWireGuard(text);
    if (native) return unpack(native, id);
    const aether = nativeAether(text);
    if (aether) return unpack(aether, id);
  }
  const data = await invoke<Obj>("import_profiles", {
    text: url ? text : normalize(text, name),
    url,
    allowHttp,
  });
  return unpack(data, id);
}
export function Import({
  source,
  link,
  t,
  close,
  submit,
}: {
  source?: Source;
  link?: string;
  t: T;
  close: () => void;
  submit: (value: Source) => void;
}) {
  const editingAether =
    source &&
    !source.url &&
    source.nodes.length === 1 &&
    source.nodes[0].raw.type === "aether"
      ? source.nodes[0]
      : undefined;
  const [tab, go] = useState(
    editingAether ? "aether" : source && !source.url ? "text" : "url",
  );
  const [name, setName] = useState(source?.name || "");
  const [url, setURL] = useState(source?.url || link || "");
  const [text, setText] = useState(
    source && !source.url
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
  const [manual, setManual] = useState(""),
    [wg, setWG] = useState(""),
    [wgFile, setWGFile] = useState(""),
    [allow, consent] = useState(false),
    [busy, wait] = useState(false),
    [error, fail] = useState("");
  const isUrl = tab === "url";
  let http = false;
  try {
    http = incoming(url).http;
  } catch {}
  async function submitForm() {
    fail("");
    wait(true);
    try {
      if (preview)
        throw Error(t("Download the desktop build for live network actions."));
      const a = isUrl ? incoming(url) : null;
      if (a?.http && !allow) throw Error(t("Allow HTTP for this subscription"));
      const id = source?.id || crypto.randomUUID();
      if (tab === "aether") {
        const problem = aetherError(aether);
        if (problem) throw Error(problem);
        const raw = aetherRaw(
          name.trim() || "Aether",
          aether,
          editingAether?.raw.aether_id || crypto.randomUUID(),
        );
        submit({
          id,
          name: raw.tag,
          url: "",
          nodes: unpack({ outbounds: [raw] }, id),
          updated: Date.now(),
        });
        return;
      }
      const nodes = await receive(
        a?.url || (tab === "manual" ? manual : tab === "wireguard" ? wg : text),
        isUrl,
        allow,
        id,
        name.trim() || wgFile,
      );
      submit({
        id,
        name: name.trim() || a?.name || nodes[0].name,
        url: a?.url || "",
        nodes,
        updated: Date.now(),
      });
    } catch (e) {
      fail(t(String(e).replace(/^Error:\s*/, "")));
    } finally {
      wait(false);
    }
  }
  async function file(f: File, wireguardOnly = false) {
    try {
      if (f.size > 4194304) throw Error("4 MiB");
      if (wireguardOnly) {
        const content = await f.text();
        if (!isWireGuard(content))
          throw Error("Invalid WireGuard configuration");
        fill(content, f.name);
      } else if (f.type.startsWith("image/")) {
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
      } else fill(await f.text(), f.name);
    } catch (e) {
      fail(t(String(e).replace(/^Error:\s*/, "")));
    }
  }
  function fill(s: string, filename = "") {
    if (isWireGuard(s)) {
      const base = filename.replace(/\.[^.]+$/, "").trim();
      setWG(s);
      setWGFile(base);
      if (base && !name.trim()) setName(base);
      go("wireguard");
    } else if (
      /^veloce:\/\//i.test(s) ||
      (/^https?:\/\//i.test(s) && !s.trim().includes("\n") && !s.includes("@"))
    ) {
      setURL(s.trim());
      go("url");
    } else {
      setText(s);
      go("text");
    }
    consent(false);
  }
  return (
    <Modal
      title={source ? "Edit profile" : "Add profile"}
      close={() => !busy && close()}
      t={t}
    >
      <Tabs
        t={t}
        values={{
          url: "URL",
          text: "Text",
          file: "File",
          wireguard: "WireGuard",
          aether: "Aether",
          manual: "Manual",
        }}
        value={tab}
        set={(v) => {
          go(v);
          fail("");
        }}
      />
      <div className="body">
        <input
          placeholder={t("Name (optional)")}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        {tab === "aether" ? (
          <AetherForm t={t} value={aether} set={setAether} />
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
          <Manual t={t} value={manual} set={setManual} />
        ) : tab === "wireguard" ? (
          <>
            <p>{t("Import a WireGuard .conf file or paste its contents.")}</p>
            <textarea
              dir="ltr"
              rows={9}
              placeholder={t("Paste WireGuard configuration")}
              value={wg}
              onChange={(e) => setWG(e.target.value)}
            />
            <label className="drop">
              <FileUp />
              {t("Choose .conf file")}
              {wgFile && <> · {wgFile}</>}
              <input
                hidden
                type="file"
                accept=".conf,.txt,text/plain"
                onChange={(e) =>
                  e.target.files?.[0] && file(e.target.files[0], true)
                }
              />
            </label>
          </>
        ) : tab === "file" ? (
          <label className="drop">
            <FileUp />
            {t("Choose file")} · {t("QR image")} · WireGuard .conf
            <input
              hidden
              type="file"
              onChange={(e) => e.target.files?.[0] && file(e.target.files[0])}
            />
          </label>
        ) : (
          <textarea
            dir="ltr"
            rows={8}
            placeholder={t("Paste configuration")}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        )}
        {(isUrl || tab === "text" || tab === "wireguard") && (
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
      </div>
      <footer>
        <button disabled={busy} onClick={close}>
          {t("Cancel")}
        </button>
        <button
          className="primary"
          onClick={submitForm}
          disabled={
            busy ||
            (tab !== "aether" &&
              !(
                isUrl
                  ? url
                  : tab === "manual"
                    ? manual
                    : tab === "wireguard"
                      ? wg
                      : text
              ).trim()) ||
            (isUrl && http && !allow)
          }
        >
          {busy ? <LoaderCircle className="spin" /> : <Plus size={16} />}
          {t(source ? "Save changes" : "Import servers")}
        </button>
      </footer>
    </Modal>
  );
}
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
  const value = source.url
    ? "veloce://import?url=" +
      encodeURIComponent(source.url) +
      "&name=" +
      encodeURIComponent(source.name)
    : JSON.stringify({
        outbounds: source.nodes.filter((n) => !n.endpoint).map((n) => n.raw),
        endpoints: source.nodes.filter((n) => n.endpoint).map((n) => n.raw),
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
export function Settings({
  s,
  set,
  t,
  routing,
  info,
  protect,
  updates,
  note,
}: {
  s: Obj;
  set: (k: string, v: any) => void;
  t: T;
  routing: boolean;
  info: Obj;
  protect: (pass: string) => void;
  updates: () => void;
  note: (s: string) => void;
}) {
  const [tab, go] = useState("general"),
    [pass, key] = useState(""),
    [auto, on] = useState(false);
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
            "LAN sharing",
            <>
              {toggle("share", "Share proxy on LAN")}
              {s.share && (
                <>
                  {input("lanPort", "LAN port · 1024–65535", 1024, 65535)}
                  {input(
                    "password",
                    "Password · 12–128 characters",
                    undefined,
                    undefined,
                    true,
                  )}
                  <p dir="ltr">
                    veloce @ {info.lan || "—"}:{s.lanPort}
                  </p>
                  <p>
                    {t(
                      "Use only on a trusted LAN. Connections to this local proxy are not encrypted by Veloce. Reconnect after changing networks.",
                    )}
                  </p>
                </>
              )}
            </>,
          )}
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
                  {toggle("motion", "Motion")}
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
                    "Send resolver traffic outside the VPN",
                  )}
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
                  {input("mtu", "VPN MTU · 1280–9000", 1280, 9000)}
                  {input("port", "Mixed port", 1024, 65535)}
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
                  {input("timeout", "Timeout (s)", 2, 30)}
                  {toggle("warm", "Warm")}
                  {select("log", "Core log level", {
                    error: "Error",
                    warn: "Warning",
                    info: "Info",
                    debug: "Debug",
                    trace: "Trace",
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
                  <Label title="sing-box (Hiddify) Core 6.1.1">
                    <span>
                      {info.core ? <Check size={16} /> : t("Missing core")}
                    </span>
                  </Label>
                  <Label
                    title={"Aether Core " + (info.aetherVersion || "2.5.0")}
                    desc={t("Cloudflare WARP core by CluvexStudio · AGPL-3.0")}
                  >
                    <span>
                      {info.aether ? <Check size={16} /> : t("Missing core")}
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
                </>,
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
