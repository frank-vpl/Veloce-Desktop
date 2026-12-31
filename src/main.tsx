/*
 * Application entry point and main window UI.
 *
 * Owns the top-level App state (store, selection, connection, stats and
 * exit location), the home/servers/sources/settings screens and every
 * call into the Rust backend. Forms live in forms.tsx, the domain model
 * in model.ts and purely visual pieces in visual.tsx.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  LayoutGrid,
  Globe2,
  Layers3,
  Waypoints,
  Settings2,
  Activity,
  Power,
  Plus,
  ChevronRight,
  Sun,
  Moon,
  Star,
  Search,
  Signal,
  ArrowUpDown,
  RefreshCw,
  ShieldCheck,
  Monitor,
  Check,
  LockKeyhole,
  LoaderCircle,
  Trash2,
  Pencil,
  Share2,
  Wifi,
  ChevronDown,
  Clock3,
  Shield,
  ShieldOff,
  ArrowDown,
  ArrowUp,
  ArrowRight,
  Globe,
  Ellipsis,
  FilePlus2,
  Inbox,
  LogOut,
  X,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "./style.css";
import { translate } from "./i18n";
import {
  defaults,
  normalizeSettings,
  statusIconMode,
  resetSettings,
  ensureExitLocation,
  clearExitLocation,
  exitSnapshot,
  subscribeExit,
  exitLabel,
  type ExitLocation,
  replaceSource,
  normalizeStoredNames,
  selectedSourceId,
  protocol,
  isSmartDns,
  smartDnsLabel,
  openvpnCredentialTarget,
  runSlidingWindow,
  withOpenVPNCredentials,
  chainOf,
  chainPartner,
  withChainNode,
  chainRequest,
  isTunnelSetting,
  bytes,
  clock,
  formatSubBytes,
  subscriptionDaysLeft,
  type Store,
  type Server,
  type Source,
  type Obj,
} from "./model";
import { Earth, Flag, Metric, clean } from "./visual";
import {
  Modal,
  Import,
  Share,
  Settings,
  receive,
  receiveWithInfo,
  OpenVPNCredentials,
} from "./forms";
import { preview, fixture } from "./preview";
import { CoreLogs } from "./core-logs";
const pages = [
  "Overview",
  "Servers",
  "Profiles",
  "Routing",
  "Activity",
  "Settings",
];
const icons = [LayoutGrid, Globe2, Layers3, Waypoints, Activity, Settings2];
/*
 * WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and
 * Tailscale are endpoints in the Hiddify (x-ray, sing-box) core, not
 * urltest outbounds, and their delay test does not work in any
 * mode (URL, TCP or ICMP): their rows offer no Test button and
 * Test all skips them, including a Psiphon profile chained with
 * one of them. Tor has no delay test either, in any mode.
 */
const noDelayTest = [
  "wireguard",
  "awg",
  "openconnect",
  "openvpn-client",
  "ikev2-client",
  "sstp-client",
  "masque-client",
  "tailscale",
  "tor",
];
const delayTestable = (n: Server, all: Server[] = []) => {
  const partner = chainPartner(n, all);
  return (
    !noDelayTest.includes(n.raw.type) &&
    !noDelayTest.includes(n.raw.psiphon?.server?.type) &&
    !noDelayTest.includes(n.raw.psiphon?.vless?.type) &&
    !noDelayTest.includes(n.raw.tor?.server?.type) &&
    // A Psiphon profile chained with Tor has a Tor hop: no test.
    !["tor-after", "after-tor"].includes(n.raw.psiphon?.mode) &&
    // A chained profile is tested through both hops; an endpoint
    // or Tor partner has no delay test, like the profile itself.
    !(chainOf(n).mode !== "alone" && (!partner || noDelayTest.includes(partner.raw.type)))
  );
};
const blank = (): Store => ({
  sources: [],
  settings: {
    ...defaults,
    lang: navigator.language.startsWith("fa") ? "fa" : "en",
  },
  stars: [],
  selected: "",
});
const zeros = () => Array(26).fill(0) as number[];
const emptyStats = () => ({
  up: 0,
  down: 0,
  seconds: 0,
  rx: zeros(),
  tx: zeros(),
});
type Stats = ReturnType<typeof emptyStats>;
/*
 * Root component: loads the store, tracks the connection and renders
 * the home, servers, sources and settings screens.
 */
function App() {
  const [d, write] = useState<Store>(blank),
    [info, meta] = useState<Obj>({}),
    [pass, key] = useState(""),
    [page, show] = useState(0),
    [logReturnPage, setLogReturnPage] = useState(0),
    [modal, dialog] = useState(""),
    [source, pick] = useState<Source>(),
    [editNode, pickNode] = useState<Server>(),
    [target, pickTarget] = useState<Source>(),
    [link, fill] = useState(""),
    [preset, pickPreset] = useState(""),
    /*
     * A connect paused at its start because the OpenVPN profile
     * (or a Psiphon profile's embedded server) still needs its
     * auth-user-pass username/password.
     */
    [credPending, pendCred] = useState<{
      target: Server;
      node: Server;
      store: Store;
      switching: boolean;
    }>();
  const [online, state] = useState(false),
    [busy, wait] = useState(false),
    [held, hold] = useState(false),
    [data, setData] = useState(emptyStats),
    [testing, testingNow] = useState(false),
    [delays, measure] = useState<Record<string, number>>({}),
    [refreshing, updating] = useState(false),
    [connecting, connectingType] = useState(""),
    [cancelling, cancellingNow] = useState(false),
    /*
     * Exit location lives in the session-level store in model.ts
     * (survives tab switches, focus changes and remounts); this
     * state only mirrors it for rendering, seeded from the store
     * so a remount shows the known flag immediately, no globe
     * flash and no refetch.
     */
    [exit, setExit] = useState<ExitLocation | null>(
      () => exitSnapshot()?.location ?? null,
    ),
    /*
     * Bumped on every successful connect/switch/disconnect so a
     * reconnect to the same server is a new connection identity
     * with a fresh lookup, while nothing else (page, focus,
     * settings that apply on reconnect) can change the identity.
     */
    [connectionSeq, bumpConnection] = useState(0);
  const [filter, search] = useState(""),
    [stars, star] = useState(false),
    [sorted, sort] = useState(false),
    [group, scope] = useState(""),
    [toast, pop] = useState(""),
    [events, log] = useState<Array<[string, string]>>([]);
  const s = d.settings,
    t = translate(s.lang),
    rtl = ["fa", "ar"].includes(s.lang);
  const list = d.sources.flatMap((x) => x.nodes),
    current = list.find((n) => n.id === d.selected);
  const previous = useRef(d),
    serial = useRef(Promise.resolve()),
    last = useRef(0),
    seq = useRef(0),
    nextBatch = useRef(Date.now() * 1000),
    prepared = useRef<{
      id: number;
      key: string;
      pending?: Promise<void>;
    } | undefined>(undefined),
    suppressedWarm = useRef(""),
    activeTest = useRef<{
      id: number;
      batchId: number;
      ready: Promise<void>;
      settings: Obj;
      pending: Set<string>;
      extra: Set<Promise<void>>;
    } | undefined>(undefined),
    checking = useRef(false),
    reconnectTimer = useRef(0),
    onlineRef = useRef(false),
    busyRef = useRef(false),
    toggleRef = useRef<(n?: Server, store?: Store, switching?: boolean) => Promise<void>>(async () => {}),
    action = useRef<() => void>(() => {}),
    started = useRef(false);
  onlineRef.current = online;
  busyRef.current = busy;
  // No browser context menu in the app; keep it in text fields so
  // paste still works there.
  useEffect(() => {
    const block = (e: MouseEvent) => {
      const el = e.target as HTMLElement | null;
      if (!el?.closest('input, textarea, [contenteditable="true"]'))
        e.preventDefault();
    };
    document.addEventListener("contextmenu", block);
    return () => document.removeEventListener("contextmenu", block);
  }, []);
  // Keep the native (Windows) title bar in sync with the app theme.
  useEffect(() => {
    if (!preview)
      getCurrentWindow()
        .setTheme(s.theme === "light" ? "light" : "dark")
        .catch(() => {});
  }, [s.theme]);
  // Keep the tray menu in sync: Disconnect while connected, Connect
  // otherwise, in the selected language. The tray (notification
  // area / menu bar) and taskbar/window icon also follow the
  // connection: a colored dot per service mode while connected,
  // the plain app icon while disconnected.
  useEffect(() => {
    if (preview) return;
    invoke("tray_labels", {
      open: t("Open"),
      toggle: t(
        online || held || (busy && connecting) ? "Disconnect" : "Connect",
      ),
      exit: t("Exit"),
    }).catch(() => {});
    const iconMode = statusIconMode(online, held, s.mode);
    invoke("status_icon", {
      mode: iconMode,
      tooltip:
        iconMode === "off"
          ? "Veloce"
          : "Veloce — " +
            t(
              iconMode === "tun"
                ? "VPN (TUN)"
                : iconMode === "system"
                  ? "System Proxy"
                  : "Proxy",
            ),
    }).catch(() => {});
  }, [online, held, busy, connecting, s.lang, s.mode]);
  const visible = list.filter(
    (n) =>
      (!group || d.sources.find((x) => x.id === group)?.nodes.includes(n)) &&
      (!stars || d.stars.includes(n.id)) &&
      (n.name + " " + n.raw.type + " " + (n.raw.server || ""))
        .toLowerCase()
        .includes(filter.toLowerCase()),
  );
  if (sorted)
    visible.sort(
      (a, b) =>
        Number(isSmartDns(a)) - Number(isSmartDns(b)) ||
        (delays[a.id] > 0 ? delays[a.id] : 1e8) -
          (delays[b.id] > 0 ? delays[b.id] : 1e8),
    );
  const quick = [...list]
    .sort(
      (a, b) =>
        Number(b.id === d.selected) - Number(a.id === d.selected) ||
        Number(d.stars.includes(b.id)) - Number(d.stars.includes(a.id)),
    )
    .slice(0, 4);
  const update = (v: Obj) => meta((x) => ({ ...x, ...v }));
  const record = (message: string) =>
    log((x) =>
      [
        [new Date().toLocaleTimeString(), message] as [string, string],
        ...x,
      ].slice(0, 150),
    );
  function note(message: string) {
    pop(message);
    window.clearTimeout(last.current);
    last.current = window.setTimeout(() => pop(""), 4600);
  }
  function fail(e: any) {
    note(String(e));
    record(String(e));
  }
  function save(next: Store, newPass?: string) {
    previous.current = next;
    write(next);
    if (!preview)
      serial.current = serial.current
        .then(async () => {
          await invoke("save", { data: next, newPass: newPass ?? null });
          if (newPass !== undefined) {
            update({ protected: !!newPass });
            note(t("Saved"));
          }
        })
        .catch(fail);
  }
  /*
   * Routing/settings changes that affect the running tunnel
   * apply by reconnecting automatically (debounced, so typing
   * or flipping several switches reconnects once) through the
   * same switching path as choosing another server, instead of
   * silently waiting for a manual reconnect.
   */
  function scheduleReconnect(delay = 900) {
    window.clearTimeout(reconnectTimer.current);
    reconnectTimer.current = window.setTimeout(() => {
      if (!onlineRef.current) return;
      if (busyRef.current) return scheduleReconnect(700);
      const store = previous.current;
      const node = store.sources
        .flatMap((x) => x.nodes)
        .find((n) => n.id === store.selected);
      if (!node) return;
      record(t("Reconnecting to apply settings…"));
      // Always use the current action, not the render captured when
      // the timer was scheduled (which may still think it is busy).
      void toggleRef.current(node, store, true);
    }, delay);
  }
  function settings(k: string, v: any) {
    const store = previous.current;
    save({ ...store, settings: { ...store.settings, [k]: v } });
    if (onlineRef.current && isTunnelSetting(k)) scheduleReconnect();
  }
  function go(i: number, id?: string) {
    show(i);
    search("");
    star(false);
    /*
     * Opening the server list lands on the subscription (or local
     * subscription/group) of the currently selected config, not
     * on "all profiles" or the first source. An explicit id (a
     * profile row, a just-imported source) still wins, and once
     * the list is open the filter select is only changed by hand:
     * nothing here re-applies while the user switches sources.
     */
    scope(id ?? (i === 1 ? selectedSourceId(d) : ""));
    document.querySelector("main")?.scrollTo(0, 0);
  }
  function openCoreLogs() {
    if (page === 6) return;
    setLogReturnPage(page);
    show(6);
    document.querySelector("main")?.scrollTo(0, 0);
  }
  function closeCoreLogs() {
    show(logReturnPage);
    document.querySelector("main")?.scrollTo(0, 0);
  }
  function open(
    src?: Source,
    url = "",
    node?: Server,
    into?: Source,
    presetType = "",
  ) {
    pick(src);
    pickNode(node);
    pickTarget(into);
    fill(url);
    pickPreset(presetType);
    dialog("import");
  }
  // Prepare the selected subscription, not the current search/sort results.
  // This keeps the same isolated core warm as the user searches or sorts.
  const warmNodes = useMemo(
    () =>
      d.sources
        .filter((source) => !group || source.id === group)
        .flatMap((source) => source.nodes)
        .filter((n) => !isSmartDns(n) && delayTestable(n, list))
        .sort((a, b) => a.id.localeCompare(b.id)),
    [d.sources, group],
  );
  const warmKey = useMemo(
    () =>
      JSON.stringify([
        warmNodes,
        // Chain partners of the warmed nodes: editing a partner
        // must re-prepare, even if it is in another group.
        warmNodes.map((n) => chainPartner(n, list)),
        s,
      ]),
    [warmNodes, list, s],
  );

  function retirePrepared() {
    const old = prepared.current;
    prepared.current = undefined;
    if (old && !preview)
      invoke("cancel_probes", { batchId: old.id }).catch(() => {});
  }

  function prepareBatch(nodes: Server[], settings: Obj, key: string) {
    if (prepared.current?.key !== key) {
      retirePrepared();
      nextBatch.current = Math.max(nextBatch.current + 1, Date.now() * 1000);
      prepared.current = { id: nextBatch.current, key };
    }
    const batch = prepared.current!;
    // An early tap joins the in-flight prewarm. Later taps recheck the
    // backend cache, which can expire after three minutes of inactivity.
    if (!batch.pending) {
      const pending = preview
        ? Promise.resolve()
        : invoke<void>("prepare_probes", {
            batchId: batch.id,
            nodes: nodes.map((n) => {
              try {
                return withChainNode(n, list);
              } catch {
                return n;
              }
            }),
            settings,
          });
      batch.pending = pending;
      const clear = () => {
        if (batch.pending === pending) batch.pending = undefined;
      };
      void pending.then(clear, clear);
    }
    return { id: batch.id, ready: batch.pending! };
  }

  useEffect(() => {
    if (activeTest.current || busy) return;
    if (page !== 1 || !warmNodes.length || s.test !== "url") {
      suppressedWarm.current = "";
      retirePrepared();
      return;
    }
    // Stop really stops: do not immediately prewarm the stopped group
    // again. Opening another group or explicitly testing can start it.
    if (suppressedWarm.current === warmKey) return;
    // Start the probe-only core on opening the list, before Test all.
    const timer = window.setTimeout(() => {
      if (!activeTest.current)
        prepareBatch(warmNodes, s, warmKey).ready.catch(() => {});
    }, 80);
    return () => window.clearTimeout(timer);
  }, [page, warmKey, busy, testing]);

  const cancel = () => {
    seq.current++;
    if (page === 1) suppressedWarm.current = warmKey;
    activeTest.current = undefined;
    retirePrepared();
    testingNow(false);
    measure((ds) =>
      Object.fromEntries(Object.entries(ds).filter(([, v]) => v !== 0)),
    );
  };

  async function probeOne(n: Server, batchId: number, settings: Obj) {
    let value = -1;
    try {
      if (preview) {
        await new Promise((r) => setTimeout(r, 240));
        value = [28, 36, 49, 61, 103, 114, 129, 169][list.indexOf(n)] || 76;
      } else
        value = await invoke<number>("probe", {
          request: chainRequest(n, list, settings),
          batchId,
        });
    } catch (e) {
      // Keep failure reasons in the existing in-memory event list. Stop
      // must not report late errors from an already cancelled batch.
      if (activeTest.current?.batchId === batchId)
        record(t("Test failed") + " · " + n.name + ": " + String(e));
    }
    return value;
  }

  async function test(nodes: Server[]) {
    const single = nodes.length === 1;
    const queue = [
      ...new Map(
        nodes
          .filter((n) => delayTestable(n, list) && (single || !isSmartDns(n)))
          .map((n) => [n.id, n]),
      ).values(),
    ];
    if (!queue.length) return;
    const existing = activeTest.current;
    if (existing) {
      // A manual row test may join the active core, but never duplicate
      // a queued probe or write a stale result after Stop.
      if (
        queue.length !== 1 ||
        existing.pending.has(queue[0].id) ||
        existing.extra.size >= 1
      )
        return;
      const n = queue[0];
      existing.pending.add(n.id);
      measure((ds) => ({ ...ds, [n.id]: 0 }));
      const extra = (async () => {
        let value = -1;
        try {
          await existing.ready;
          if (seq.current !== existing.id) return;
          value = await probeOne(n, existing.batchId, existing.settings);
        } catch {}
        if (seq.current === existing.id) {
          existing.pending.delete(n.id);
          measure((ds) => ({ ...ds, [n.id]: value }));
        }
      })();
      existing.extra.add(extra);
      void extra.then(() => existing.extra.delete(extra));
      return;
    }
    const id = ++seq.current;
    suppressedWarm.current = "";
    testingNow(true);
    measure((ds) => ({
      ...ds,
      ...Object.fromEntries(queue.map((n) => [n.id, 0])),
    }));
    const groupNodes = page === 1 && s.test === "url" ? warmNodes : queue;
    const key =
      groupNodes === warmNodes ? warmKey : JSON.stringify([groupNodes, s]);
    const batch = prepareBatch(groupNodes, s, key);
    const run = {
      id,
      batchId: batch.id,
      ready: batch.ready,
      settings: s,
      pending: new Set(queue.map((n) => n.id)),
      extra: new Set<Promise<void>>(),
    };
    activeTest.current = run;
    try {
      await run.ready;
      if (seq.current !== id) return;
      await runSlidingWindow(
        queue,
        Number(s.testConcurrency),
        async (n) => {
          const value = await probeOne(n, run.batchId, run.settings);
          if (seq.current === id) {
            run.pending.delete(n.id);
            measure((ds) => ({ ...ds, [n.id]: value }));
          }
        },
        () => seq.current === id,
      );
      while (run.extra.size && seq.current === id)
        await Promise.all([...run.extra]);
    } catch {
      if (seq.current === id)
        measure((ds) => ({
          ...ds,
          ...Object.fromEntries([...run.pending].map((nodeId) => [nodeId, -1])),
        }));
    } finally {
      if (seq.current === id) {
        activeTest.current = undefined;
        // Cold runs must not inherit mux pools/connections from a prior
        // run. A fresh core can still be prepared while reading results.
        if (run.settings.warm !== true) retirePrepared();
        testingNow(false);
        record(t("Test complete"));
      }
    }
  }
  /*
   * Connecting dials the selected profile exactly as saved. There
   * is no Psiphon chaining question at connect time: chaining is
   * chosen only in the Psiphon profile itself (Add profile →
   * Psiphon, or its pencil), never asked here.
   */
  async function toggle(n = current, store = d, switching = false) {
    // An explicit switch/disconnect supersedes a queued auto-reconnect.
    window.clearTimeout(reconnectTimer.current);
    if (busyRef.current) {
      /*
       * Connecting (Aether's gateway scan can take minutes) stays
       * cancellable: the power button remains clickable and flags
       * the in-flight connect to stop instead of being disabled.
       */
      if (connecting && !cancelling && !preview) {
        cancellingNow(true);
        record(t("Cancel connection"));
        invoke("disconnect").catch(() => {});
      }
      return;
    }
    if (!n && !online && !held) {
      list.length ? go(1) : open();
      return;
    }
    cancel();
    const down = (online || held) && !switching;
    /*
     * An auth-user-pass OpenVPN profile imported without
     * credentials asks for its username/password at connect start,
     * before anything dials; confirming saves them with the profile
     * and resumes this same connect.
     */
    if (!down && n) {
      /*
       * A broken universal chain (partner deleted or itself
       * chained since) fails clearly here instead of silently
       * connecting alone.
       */
      try {
        withChainNode(n, store.sources.flatMap((x) => x.nodes));
      } catch (e) {
        note(t(String(e).replace(/^Error:\s*/, "")));
        return;
      }
    }
    const credTarget =
      !down && n
        ? openvpnCredentialTarget(n.raw)
          ? n
          : (() => {
              const partner = chainPartner(
                n,
                store.sources.flatMap((x) => x.nodes),
              );
              return partner && openvpnCredentialTarget(partner.raw)
                ? partner
                : undefined;
            })()
        : undefined;
    if (credTarget && n) {
      pendCred({ target: credTarget, node: n, store, switching });
      dialog("ovpn-credentials");
      return;
    }
    if (
      !down &&
      n &&
      !preview &&
      // Aether is absent on purpose: its SOCKS5 hop is loopback-only
      // inside an encrypted WARP tunnel, not a plain proxy server.
      ["socks", "http", "vless", "trojan"].includes(n.raw.type) &&
      !n.raw.tls?.enabled &&
      !window.confirm(
        t(
          "This server link does not encrypt its transport. Use only a trusted provider.",
        ),
      )
    )
      return;
    // Claim the operation synchronously, before React's next render.
    busyRef.current = true;
    wait(true);
    connectingType(down ? "" : n?.raw.type || "");
    try {
      if (preview) await new Promise((r) => setTimeout(r, 400));
      else if (down) await invoke("disconnect");
      else
        await invoke("connect", {
          request: chainRequest(
            n!,
            store.sources.flatMap((x) => x.nodes),
            store.settings,
          ),
        });
      if (switching) save({ ...previous.current, selected: n!.id });
      if (down) clearExitLocation();
      bumpConnection((x) => x + 1);
      hold(false);
      state(!down);
      setData(emptyStats());
      record(
        t(down ? "Session ended" : "Connected") + (down ? "" : " · " + n!.name),
      );
      checking.current = false;
    } catch (e) {
      clearExitLocation();
      state(false);
      if (String(e).includes("Connection cancelled")) {
        note(t("Connection cancelled"));
        record(t("Connection cancelled"));
      } else fail(e);
    } finally {
      busyRef.current = false;
      wait(false);
      connectingType("");
      cancellingNow(false);
    }
  }
  toggleRef.current = toggle;
  action.current = () => {
    if (info.ready && !modal) void toggle();
  };
  function choose(n: Server) {
    if (busy) return;
    if (n.id !== d.selected) {
      if (online) void toggle(n, d, true);
      else save({ ...d, selected: n.id });
    }
    go(0);
  }
  /** Re-fetch every enabled subscription source and merge the result. */
  async function refresh(items: Source[]) {
    if (refreshing) return;
    updating(true);
    for (const x of items.filter((x) => x.url)) {
      try {
        if (preview) throw Error(t("Use desktop build to connect."));
        const { nodes, info } = await receiveWithInfo(
          x.url,
          true,
          x.url.startsWith("http:"),
          x.id,
        );
        if (!previous.current.sources.includes(x)) continue;
        if (
          online &&
          x.nodes.some((n) => n.id === d.selected) &&
          !nodes.some((n) => n.id === d.selected)
        )
          throw Error(t("Please disconnect first"));
        save(
          replaceSource(previous.current, {
            ...x,
            nodes,
            updated: Date.now(),
            ...(info ? { info } : {}),
          }),
        );
        note(t("Updated") + " · " + x.name);
      } catch (e) {
        fail(e);
      }
    }
    updating(false);
  }
  /** Check for a newer release and surface it in the UI. */
  async function updates() {
    if (preview) {
      note(t("Use desktop build to connect."));
      return;
    }
    try {
      const u = await invoke<Obj>("update");
      if (u.new) {
        update({ latest: u.version });
        note(t("Update available") + " · " + u.version);
      } else note(t("No update available"));
    } catch (e) {
      fail(e);
    }
  }
  /** First load: unlock the vault, restore state and resume sharing. */
  async function init(p: string | null) {
    try {
      const result = preview
        ? ({
            data: fixture(),
            version: "0.3.9",
            platform: "Desktop",
            arch: "x64",
            core: true,
          } as Obj)
        : await invoke<Obj>("load", { pass: p });
      if (result.locked) {
        update(result);
        return;
      }
      const store: Store = result.data
        ? normalizeStoredNames({
            ...result.data,
            settings: normalizeSettings(result.data.settings),
          })
        : blank();
      previous.current = store;
      write(store);
      meta({ ...result, ready: true });
      key("");
      if (preview) {
        state(true);
        measure(
          Object.fromEntries(
            store.sources[0].nodes.map((n, i) => [
              n.id,
              [28, 36, 49, 61, 103, 114, 129, 169][i],
            ]),
          ),
        );
        setData({
          seconds: 4722,
          down: 1387459055,
          up: 246744507,
          rx: [
            1, 3, 2, 4, 8, 7, 10, 5, 4, 6, 9, 7, 8, 12, 10, 16, 19, 15, 12, 7,
            6, 11, 8, 13, 16, 12.4,
          ].map((n) => n * 1048576),
          tx: [
            1, 2, 1, 1, 3, 4, 2, 2, 1, 3, 2, 4, 3, 6, 4, 5, 2, 3, 1, 2, 4, 6, 3,
            5, 4, 3.8,
          ].map((n) => n * 1048576),
        });
      } else {
        if (result.link) open(undefined, result.link);
        if (store.settings.updates) void updates();
        const node = store.sources
          .flatMap((x) => x.nodes)
          .find((n) => n.id === store.selected);
        if (!result.link && store.settings.auto && node)
          void toggle(node, store, false);
        else if (store.settings.refresh)
          void refresh(
            store.sources.filter((x) => Date.now() - x.updated >= 86400000),
          );
      }
    } catch (e) {
      update({ error: String(e) });
      fail(e);
    }
  }
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void init(null);
    if (!preview) {
      void listen("toggle", () => action.current());
      void listen<string>("import-link", (e) => open(undefined, e.payload));
    }
    const hot = (e: KeyboardEvent) => {
      if (
        (e.ctrlKey || e.metaKey) &&
        e.key.toLowerCase() === "n" &&
        !document.querySelector("dialog")
      ) {
        e.preventDefault();
        open();
      }
      if (e.key === " " && e.target === document.body) {
        e.preventDefault();
        action.current();
      }
    };
    window.addEventListener("keydown", hot);
    return () => window.removeEventListener("keydown", hot);
  }, []);
  useEffect(() => {
    if (!online || busy) return;
    let valid = true;
    let last = performance.now();
    const id = setInterval(async () => {
      if (checking.current) return;
      checking.current = true;
      try {
        if (preview) {
          setData((o) => {
            const rx = (10 + Math.random() * 7) * 1048576,
              tx = (1.6 + Math.random() * 3) * 1048576;
            return {
              seconds: o.seconds + 1,
              down: o.down + rx,
              up: o.up + tx,
              rx: [...o.rx.slice(1), rx],
              tx: [...o.tx.slice(1), tx],
            };
          });
          return;
        }
        const v = await invoke<Obj>("stats");
        if (!valid) return;
        if (!v.active) {
          clearExitLocation();
          state(false);
          hold(!!v.held);
          fail(t(v.held ? "System proxy held until released" : "Core stopped"));
          return;
        }
        if (v.down == null) return;
        const now = performance.now(),
          dt = Math.max(0.1, (now - last) / 1000);
        last = now;
        setData((o) => ({
          seconds: v.seconds,
          down: v.down,
          up: v.up,
          rx: [...o.rx.slice(1), Math.max(0, v.down - o.down) / dt],
          tx: [...o.tx.slice(1), Math.max(0, v.up - o.up) / dt],
        }));
      } catch (e) {
        if (valid) fail(e);
      } finally {
        checking.current = false;
      }
    }, 1000);
    return () => {
      valid = false;
      clearInterval(id);
    };
  }, [online, busy]);
  /*
   * Exit location on the Home server card: first try 2 seconds
   * after connecting, up to 5 tries total (ipwho.is, then
   * freeipapi.com fallback, through the tunnel/proxy); when
   * nothing answers, only the globe icon shows. The result is
   * kept in the session-level store (model.ts) keyed by the
   * connection identity -- connection sequence + selected
   * server -- so switching tabs/pages, opening the server list,
   * losing/regaining window focus, remounting, or editing
   * settings that only apply on reconnect (mode, mixed/proxy
   * ports) never clears it and never refetches. Only disconnect
   * or a new connection identity resets it, and stale results
   * from a previous connection are discarded in the store.
   * Cleanup here only unsubscribes the render mirror; it must
   * not cancel the lookup or clear the known location.
   */
  useEffect(
    () => subscribeExit((s) => setExit(s?.location ?? null)),
    [],
  );
  const exitKey = online && d.selected ? connectionSeq + ":" + d.selected : "";
  /*
   * Home ping, like Android: once a connection is up, measure
   * the connected config once so the Latency metric on
   * Overview shows its ping without opening the server list;
   * clicking the metric re-tests that same config. Only for
   * configs that have a delay test at all (endpoint/Tor
   * profiles show no Latency metric), and only once per
   * connection identity, so tab switches and remounts never
   * re-test by themselves. If a bulk test is running, wait
   * for it instead of consuming this connection's one test.
   */
  const homePingKey = useRef("");
  useEffect(() => {
    if (
      !online ||
      preview ||
      !exitKey ||
      busy ||
      testing ||
      homePingKey.current === exitKey
    )
      return;
    const node = list.find((n) => n.id === d.selected);
    if (!node || !delayTestable(node, list)) return;
    const timer = window.setTimeout(() => {
      if (!onlineRef.current || busyRef.current || activeTest.current) return;
      // Do not consume the one automatic ping until it actually starts.
      homePingKey.current = exitKey;
      void test([node]);
    }, 600);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [online, exitKey, busy, testing]);
  useEffect(() => {
    if (!online) {
      clearExitLocation();
      return;
    }
    if (preview || !exitKey || (current && isSmartDns(current))) return;
    ensureExitLocation(exitKey, () =>
      invoke<ExitLocation | null>("exit_location"),
    );
  }, [online, exitKey, current]);
  useEffect(() => {
    document.documentElement.dir = rtl ? "rtl" : "ltr";
    document.documentElement.lang = s.lang;
  }, [s.lang]);
  if (!info.ready)
    return (
      <div className="loader">
        <img src="./veloce.svg" width={75} />
        <h1>Veloce</h1>
        {info.locked ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void init(pass);
            }}
          >
            <input
              type="password"
              autoFocus
              autoComplete="current-password"
              placeholder={t("Vault password")}
              value={pass}
              onChange={(e) => key(e.target.value)}
            />
            <button className="primary">
              <LockKeyhole size={16} />
              {t("Unlock")}
            </button>
          </form>
        ) : (
          !info.error && <LoaderCircle className="spin" />
        )}
        <p>{info.error}</p>
      </div>
    );
  const status = t(
    cancelling
      ? "Disconnecting"
      : busy
        ? connecting === "aether"
          ? "Aether is scanning for a gateway…"
          : online
            ? "Disconnecting"
            : "Connecting"
        : held
          ? "Release proxy"
          : online
            ? "Connected"
            : "Disconnected",
  );
  const mode = (
    <div className="mode">
      {(
        [
          ["tun", "VPN", Shield],
          ["system", "System Proxy", Monitor],
          ["proxy", "Proxy", Wifi],
        ] as const
      ).map(([m, label, Icon]) => (
        <button
          key={m}
          disabled={busy}
          className={m === s.mode ? "selected" : ""}
          aria-pressed={m === s.mode}
          onClick={() => settings("mode", m)}
        >
          <Icon size={16} />
          {t(label)}
        </button>
      ))}
    </div>
  );
  const add = (
    <button className="primary" onClick={() => open()}>
      <Plus size={18} />
      {t("Add profile")}
    </button>
  );
  // The Profiles (sources) page button is only "New subscription":
  // tapping it offers Local or External link (see the dialog below).
  const newSubscription = (
    <button className="primary" onClick={() => dialog("new-subscription")}>
      <Plus size={18} />
      {t("New subscription")}
    </button>
  );
  function row(n: Server) {
    const fav = d.stars.includes(n.id),
      sel = d.selected === n.id,
      delay = delays[n.id];
    return (
      <div
        key={n.id}
        className={"server " + (sel ? "active " : "") + "editable"}
      >
        <button
          className="serverName"
          disabled={busy}
          onClick={() => choose(n)}
          title={n.raw.server}
        >
          <Flag name={n.name} />
          <span className="truncate" dir="auto">
            {clean(n.name)}
          </span>
          {sel && <Check size={16} className="mark" />}
        </button>
        <small className="type" dir="ltr">
          {protocol(n.raw.type)}
          {isSmartDns(n) && smartDnsLabel(n.raw.transport)
            ? " · " + smartDnsLabel(n.raw.transport)
            : ""}
          {chainOf(n).mode !== "alone" &&
            " · " +
              t("Chain") +
              ": " +
              (chainPartner(n, list)?.name || chainOf(n).partnerName)}
        </small>
        {delayTestable(n, list) ? (
          <button
            className={
              "latency " +
              (!delay
                ? ""
                : delay < 0
                  ? "red"
                  : delay > 100
                    ? "yellow"
                    : "green")
            }
            disabled={busy}
            onClick={() => test([n])}
            title={t("Test")}
            dir="ltr"
          >
            {delay === 0 ? (
              <LoaderCircle size={15} className="spin" />
            ) : (
              <Signal size={16} strokeWidth={2.6} />
            )}{" "}
            {delay === 0
              ? ""
              : delay > 0
                ? delay + " ms"
                : delay < 0
                  ? t("Test failed")
                  : t("Test")}
          </button>
        ) : (
          <span aria-hidden="true" />
        )}
        <button
          title={t(n.raw.type === "aether" ? "Edit Aether settings" : "Edit")}
          aria-label={t(
            n.raw.type === "aether" ? "Edit Aether settings" : "Edit",
          )}
          className="icon"
          disabled={busy}
          onClick={() =>
            open(
              d.sources.find((x) => x.nodes.includes(n)),
              "",
              n,
            )
          }
        >
          <Pencil size={16} />
        </button>
        <button
          title={t(fav ? "Unfavorite" : "Favorite")}
          className={"icon " + (fav ? "fav" : "")}
          onClick={() =>
            save({
              ...d,
              stars: fav
                ? d.stars.filter((x) => x !== n.id)
                : [...d.stars, n.id],
            })
          }
        >
          <Star size={17} fill={fav ? "currentColor" : "none"} />
        </button>
      </div>
    );
  }
  function empty(sources = false) {
    return (
      <div className="empty">
        <Inbox />
        <h3>{t(list.length ? "No results" : "Bring your own server")}</h3>
        <span>
          {t(
            list.length
              ? "Try a different search"
              : "Add a subscription or a configuration file from your provider.",
          )}
        </span>
        {!list.length && (sources ? newSubscription : add)}
      </div>
    );
  }
  return (
    <div
      className={
        "shell " + s.theme + " " + s.accent + (s.motion ? "" : " still")
      }
      dir={rtl ? "rtl" : "ltr"}
    >
      <aside>
        <div className="brand" role="button" tabIndex={0}
          aria-label={t("Open core logs")} title={t("Double-click to open core logs")}
          onDoubleClick={openCoreLogs}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCoreLogs(); }
          }}>
          <img src="./veloce.svg" alt="" />
          Veloce
        </div>
        <nav>
          {pages.map((title, i) => {
            const Icon = icons[i];
            return (
              <button
                key={i}
                aria-label={t(title)}
                title={t(title)}
                className={page === i ? "current" : ""}
                aria-current={page === i ? "page" : undefined}
                onClick={() => go(i)}
              >
                <Icon size={19} />
                <span>{t(title)}</span>
                {i === 1 && !!list.length && <b>{list.length}</b>}
              </button>
            );
          })}
          <button
            aria-label={t("Exit")}
            title={t("Exit")}
            onClick={() => dialog("exit")}
          >
            <LogOut size={19} />
            <span>{t("Exit")}</span>
          </button>
        </nav>
        <div className="sideBottom">
          {preview && <span className="preview">{t("Preview")}</span>}
          <div className="sidefoot">
            <span dir="ltr">Veloce {info.version}</span>
            <button
              className="icon"
              title={t("Theme")}
              onClick={() =>
                settings("theme", s.theme === "light" ? "dark" : "light")
              }
            >
              {s.theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
            </button>
          </div>
        </div>
      </aside>
      <main>
        <div className="canvas">
          <header className="top">
            <h1>{t(page === 6 ? "Core logs" : pages[page])}</h1>
            {page === 0 && <button className="icon mobile-log-brand" title={t("Double-click to open core logs")} aria-label={t("Open core logs")}
              onDoubleClick={openCoreLogs} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCoreLogs(); } }}>
              <img src="./veloce.svg" alt="" width={28} height={28}/>
            </button>}
            {page === 6 ? (
              <button className="subtle" onClick={closeCoreLogs}>{t("Back")}</button>
            ) : page === 0 ? (
              mode
            ) : page === 1 ? (
              add
            ) : page === 2 ? (
              newSubscription
            ) : page === 4 ? (
              <button className="subtle" onClick={() => log([])}>
                {t("Clear")}
              </button>
            ) : online ? (
              <small>{t("Settings apply on reconnect.")}</small>
            ) : null}
          </header>
          {page === 0 && (
            <>
              <section className={"hero panel " + (online ? "live" : "")}>
                <div className="heroMain">
                  <div className="heroText">
                    <div className="state">
                      {online ? (
                        <ShieldCheck size={16} />
                      ) : (
                        <ShieldOff size={16} />
                      )}{" "}
                      {status}
                    </div>
                    <div className="timer" dir="ltr">
                      {clock(data.seconds)}
                    </div>
                    <button
                      className="chosen"
                      onClick={() => (list.length ? go(1) : open())}
                    >
                      {current ? (
                        <>
                          <Flag
                            name={current.name}
                            country={
                              online && exit ? exit.countryCode : undefined
                            }
                            globeOnly={online && !exit}
                          />
                          <span
                            className="chosenText"
                            title={
                              clean(current.name) +
                              (online && exit
                                ? " · " +
                                  exitLabel(exit) +
                                  (exit.ip ? " · " + exit.ip : "")
                                : "")
                            }
                          >
                            <b dir="auto">{clean(current.name)}</b>
                            {online && exit && (
                              <small dir="auto">
                                {exitLabel(exit)}
                                {exit.ip ? " · " + exit.ip : ""}
                              </small>
                            )}
                          </span>
                        </>
                      ) : (
                        <>
                          <Globe size={19} />
                          {t(list.length ? "Choose a server" : "Add profile")}
                        </>
                      )}
                      <ChevronDown size={16} />
                    </button>
                  </div>
                  <div className="space">
                    <Earth motion={s.motion} />
                    <div className="dial">
                      <button
                        className="power"
                        aria-label={t(
                          busy && connecting
                            ? "Cancel connection"
                            : online
                              ? "Disconnect"
                              : "Connect",
                        )}
                        title={t(
                          busy && connecting
                            ? "Cancel connection"
                            : online
                              ? "Disconnect"
                              : "Connect",
                        )}
                        disabled={(busy && !connecting) || cancelling}
                        onClick={() => toggle()}
                      >
                        {busy ? (
                          <LoaderCircle className="spin" />
                        ) : (
                          <Power strokeWidth={2.2} />
                        )}
                      </button>
                    </div>
                  </div>
                </div>
                <div
                  className={
                    "metrics" +
                    (online && current && delayTestable(current, list)
                      ? " withLatency"
                      : "")
                  }
                >
                  <Metric
                    i={0}
                    name={t("Download")}
                    history={data.rx}
                    total={data.down}
                  />
                  <Metric
                    i={1}
                    name={t("Upload")}
                    history={data.tx}
                    total={data.up}
                  />
                  {online && current && delayTestable(current, list) && (
                    <Metric
                      i={2}
                      name={t("Latency")}
                      history={[]}
                      total={delays[current.id]}
                      onClick={() => void test([current])}
                      title={t("Tap to test ping again")}
                      disabled={delays[current.id] === 0}
                    />
                  )}
                </div>
              </section>
              {busy && connecting && !cancelling && (
                <small className="hint">
                  {t("Tap the power button again to cancel.")}
                </small>
              )}
              {current && isSmartDns(current) && !online && (
                <small className="hint">
                  {t(
                    "Smart DNS runs in DNS-only TUN mode and requires administrator permission.",
                  )}
                </small>
              )}
              {s.mode === "tun" && !online && !(current && isSmartDns(current)) && (
                <small className="hint">
                  {t("VPN requires administrator permission.")}
                </small>
              )}
              {s.mode === "proxy" && (
                <small className="hint" dir="ltr">
                  SOCKS5 / HTTP · 127.0.0.1:{s.proxyPort}
                </small>
              )}
              <header className="sectionTitle">
                <h2>{t("Quick access")}</h2>
                <div className="tools">
                  {list.length > 0 && (
                    <button className="link" onClick={() => go(1)}>
                      {t("View all")}
                      <ArrowRight size={16} />
                    </button>
                  )}
                  {list.length > 0 && (
                    <button className="subtle" onClick={() => open()}>
                      <Plus size={16} />
                      {t("Add profile")}
                    </button>
                  )}
                </div>
              </header>
              <section className="panel rows">
                {quick.length ? quick.map(row) : empty()}
              </section>
            </>
          )}
          {page === 1 && (
            <>
              <div className="filters">
                <label className="search">
                  <Search size={17} />
                  <input
                    autoFocus
                    placeholder={t("Search servers")}
                    value={filter}
                    onChange={(e) => search(e.target.value)}
                  />
                </label>
                <select
                  aria-label={t("Profiles")}
                  value={group}
                  onChange={(e) => scope(e.target.value)}
                >
                  <option value="">{t("All profiles")}</option>
                  {d.sources.map((x) => (
                    <option key={x.id} value={x.id}>
                      {x.name}
                    </option>
                  ))}
                </select>
                <button
                  className={"icon boxed " + (stars ? "fav" : "")}
                  title={t("Favorites")}
                  onClick={() => star(!stars)}
                >
                  <Star size={17} fill={stars ? "currentColor" : "none"} />
                </button>
                <button
                  className={"icon boxed " + (sorted ? "selected" : "")}
                  title={t("Sort by delay")}
                  onClick={() => sort(!sorted)}
                >
                  <ArrowUpDown size={17} />
                </button>
                <button
                  className="subtle"
                  disabled={
                    busy ||
                    (!testing &&
                      !visible.some((n) => !isSmartDns(n) && delayTestable(n, list)))
                  }
                  onClick={() => (testing ? cancel() : test(visible))}
                >
                  <Activity size={17} />
                  {t(testing ? "Stop" : "Test all")}
                </button>
              </div>
              <section className="panel rows">
                {visible.length ? visible.map(row) : empty()}
              </section>
            </>
          )}
          {page === 2 && (
            <>
              {d.sources.some((x) => x.url) && (
                <button
                  className="link"
                  disabled={refreshing}
                  onClick={() => refresh(d.sources)}
                >
                  <RefreshCw size={16} className={refreshing ? "spin" : ""} />
                  {t("Refresh all subscriptions")}
                </button>
              )}
              {d.sources.map((x) => (
                <section className="panel profile" key={x.id}>
                 <div className="profileRow">
                  <button className="info" onClick={() => go(1, x.id)}>
                    <Layers3 />
                    <span className="truncate">
                      {x.name}
                      <small>
                        {x.nodes.length} {t("Servers")} ·{" "}
                        {x.url
                          ? new URL(x.url).hostname
                          : x.local
                            ? t("Local subscription")
                            : t("Local")}{" "}
                        · {new Date(x.updated).toLocaleDateString(s.lang)}
                      </small>
                    </span>
                  </button>
                  {x.local && (
                    <button
                      className="icon"
                      title={t("Add configs")}
                      aria-label={t("Add configs")}
                      onClick={() => open(undefined, "", undefined, x)}
                    >
                      <Plus size={16} />
                    </button>
                  )}
                  {x.url && (
                    <button
                      className="icon"
                      title={t("Refresh")}
                      disabled={refreshing}
                      onClick={() => refresh([x])}
                    >
                      <RefreshCw
                        size={16}
                        className={refreshing ? "spin" : ""}
                      />
                    </button>
                  )}
                  <button
                    className="icon"
                    title={t("Share")}
                    onClick={() => {
                      pick(x);
                      dialog("share");
                    }}
                  >
                    <Share2 size={16} />
                  </button>
                  <button
                    className="icon"
                    title={t("Edit")}
                    onClick={() => open(x)}
                  >
                    <Pencil size={16} />
                  </button>
                  <button
                    className="icon"
                    title={t("Remove")}
                    onClick={() => {
                      pick(x);
                      dialog("remove");
                    }}
                  >
                    <Trash2 size={16} />
                  </button>
                 </div>
                  {x.info && (
                    <div className="subInfo">
                      {x.info.total > 0 && (
                        <>
                          <div
                            className="subBar"
                            role="progressbar"
                            aria-valuemin={0}
                            aria-valuemax={100}
                            aria-valuenow={Math.round(
                              Math.min(
                                1,
                                (x.info.upload + x.info.download) /
                                  x.info.total,
                              ) * 100,
                            )}
                          >
                            <span
                              style={{
                                width:
                                  Math.min(
                                    100,
                                    ((x.info.upload + x.info.download) /
                                      x.info.total) *
                                      100,
                                  ) + "%",
                              }}
                            />
                          </div>
                          <small>
                            {formatSubBytes(x.info.upload + x.info.download)}{" "}
                            {t("of")} {formatSubBytes(x.info.total)}{" "}
                            {t("used")}
                            {subscriptionDaysLeft(x.info) !== null &&
                              " · " +
                                subscriptionDaysLeft(x.info) +
                                " " +
                                t("days left")}
                          </small>
                        </>
                      )}
                      {x.info.total <= 0 &&
                        subscriptionDaysLeft(x.info) !== null && (
                          <small>
                            {subscriptionDaysLeft(x.info)} {t("days left")}
                          </small>
                        )}
                      {x.info.announce && <small>{x.info.announce}</small>}
                      {(x.info.supportUrl || x.info.webPageUrl) && (
                        <div className="subLinks">
                          {x.info.supportUrl && (
                            <button
                              className="subtle"
                              onClick={() =>
                                preview
                                  ? window.open(
                                      x.info!.supportUrl,
                                      "_blank",
                                      "noopener",
                                    )
                                  : openUrl(x.info!.supportUrl).catch((e) =>
                                      fail(e),
                                    )
                              }
                            >
                              {t("Support")}
                            </button>
                          )}
                          {x.info.webPageUrl && (
                            <button
                              className="subtle"
                              onClick={() =>
                                preview
                                  ? window.open(
                                      x.info!.webPageUrl,
                                      "_blank",
                                      "noopener",
                                    )
                                  : openUrl(x.info!.webPageUrl).catch((e) =>
                                      fail(e),
                                    )
                              }
                            >
                              {t("Website")}
                            </button>
                          )}
                          <button
                            className="subtle"
                            onClick={() => go(1, x.id)}
                          >
                            {t("Subscriptions")}
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </section>
              ))}
              {!list.length && (
                <section className="panel">{empty(true)}</section>
              )}
            </>
          )}
          {(page === 3 || page === 5) && (
            <Settings
              key={page}
              info={info}
              routing={page === 3}
              s={s}
              t={t}
              set={settings}
              protect={(newPass) => save(d, newPass)}
              updates={updates}
              note={note}
              online={online}
              resetAll={() => {
                save({ ...d, settings: resetSettings(s) });
                note(t("Settings reset to default"));
                record(t("Settings reset to default"));
                // Reset while connected reconnects with the
                // defaults instead of being refused.
                if (online) scheduleReconnect(300);
              }}
            />
          )}
          {page === 6 && <CoreLogs level={String(s.log)} t={t}/>}
          {page === 4 && (
            <>
              <section className="panel totals">
                {[
                  clock(data.seconds),
                  bytes(data.down).join(" "),
                  bytes(data.up).join(" "),
                ].map((v, i) => (
                  <div key={i}>
                    <small>{t(["Session time", "Received", "Sent"][i])}</small>
                    <b dir="ltr">{v}</b>
                  </div>
                ))}
              </section>
              <h2>{t("Event log")}</h2>
              <section className="panel events">
                {events.length ? (
                  events.map(([time, msg], i) => (
                    <div key={i}>
                      <time dir="ltr">{time}</time>
                      <span>{msg}</span>
                    </div>
                  ))
                ) : (
                  <div className="empty">{t("No activity yet")}</div>
                )}
              </section>
            </>
          )}
        </div>
      </main>
      {modal === "ovpn-credentials" && credPending && (
        <OpenVPNCredentials
          t={t}
          node={credPending.target}
          close={() => {
            dialog("");
            pendCred(undefined);
          }}
          confirm={(username, password) => {
            const base = credPending.store;
            const sources = base.sources.map((x) => ({
              ...x,
              nodes: x.nodes.map((node) =>
                node.id === credPending.target.id
                  ? {
                      ...node,
                      raw: withOpenVPNCredentials(node.raw, username, password),
                    }
                  : node,
              ),
            }));
            const next = { ...base, sources };
            save(next);
            dialog("");
            const target = credPending;
            pendCred(undefined);
            const node =
              sources
                .flatMap((x) => x.nodes)
                .find((x) => x.id === target.node.id) || target.node;
            void toggle(node, next, target.switching);
          }}
        />
      )}
      {modal === "import" && (
        <Import
          t={t}
          source={source}
          node={editNode}
          locals={d.sources.filter((x) => x.local)}
          servers={list}
          target={target}
          link={link}
          preset={preset}
          close={() => dialog("")}
          onDelete={
            source
              ? () => {
                  /*
                   * Delete from the edit dialog, after its
                   * confirmation: a single config leaves its
                   * profile/group, unless it is the only one (then
                   * the empty profile goes too); a profile's pencil
                   * deletes the whole profile. The live connection's
                   * config cannot be deleted under it.
                   */
                  const base = previous.current;
                  const src = base.sources.find((x) => x.id === source.id);
                  if (!src) return;
                  const single = editNode && src.nodes.length > 1;
                  const deleting = single
                    ? src.nodes.filter((n) => n.id === editNode.id)
                    : src.nodes;
                  const selectedNode = base.sources
                    .flatMap((x) => x.nodes)
                    .find((n) => n.id === base.selected);
                  if (
                    online &&
                    deleting.some(
                      (n) =>
                        n.id === base.selected ||
                        n.id === chainOf(selectedNode).partnerId,
                    )
                  )
                    return note(t("Please disconnect first"));
                  const sources = single
                    ? base.sources.map((x) =>
                        x.id === src.id
                          ? {
                              ...x,
                              nodes: x.nodes.filter(
                                (n) => n.id !== editNode.id,
                              ),
                              updated: Date.now(),
                            }
                          : x,
                      )
                    : base.sources.filter((x) => x.id !== src.id);
                  const ids = new Set(
                    sources.flatMap((x) => x.nodes.map((n) => n.id)),
                  );
                  save({
                    ...base,
                    sources,
                    stars: base.stars.filter((id) => ids.has(id)),
                    selected: ids.has(base.selected) ? base.selected : "",
                  });
                  dialog("");
                  note(t("Config deleted"));
                  record(
                    t("Config deleted") + " · " + (editNode?.name || src.name),
                  );
                }
              : undefined
          }
          submit={(x, append) => {
            if (
              online &&
              !append &&
              source?.nodes.some((n) => n.id === d.selected)
            )
              throw Error(t("Please disconnect first"));
            const next = replaceSource(previous.current, x);
            save(next);
            dialog("");
            go(1, x.id);
            note(t("Saved"));
            record(t("Profile added") + " · " + x.name);
            /*
             * Editing the connected profile (or its chain
             * partner) while online reconnects with the edited
             * config instead of silently keeping the old one.
             */
            if (online) {
              const selectedNode = next.sources
                .flatMap((y) => y.nodes)
                .find((n) => n.id === next.selected);
              const partnerId = chainOf(selectedNode).partnerId;
              if (
                x.nodes.some(
                  (n) => n.id === next.selected || n.id === partnerId,
                )
              )
                scheduleReconnect(300);
            }
          }}
        />
      )}
      {modal === "new-subscription" && (
        <Modal t={t} close={() => dialog("")} title="New subscription">
          <div className="body">
            <button
              className="subtle choice"
              onClick={() => open(undefined, "", undefined, undefined, "local")}
            >
              <Layers3 size={18} />
              <span>
                {t("Local")}
                <small>
                  {t(
                    "A local subscription is a named group with no URL. Add configs into it one by one or as a list; it is never refreshed from the network.",
                  )}
                </small>
              </span>
            </button>
            <button
              className="subtle choice"
              onClick={() => open(undefined, "", undefined, undefined, "url")}
            >
              <Globe size={18} />
              <span>
                {t("External link")}
                <small>
                  {t(
                    "Add a subscription from an external link; it can be refreshed from the network.",
                  )}
                </small>
              </span>
            </button>
          </div>
          <footer>
            <button onClick={() => dialog("")}>{t("Cancel")}</button>
          </footer>
        </Modal>
      )}
      {modal === "share" && source && (
        <Share t={t} source={source} close={() => dialog("")} note={note} />
      )}
      {modal === "remove" && source && (
        <Modal t={t} close={() => dialog("")} title="Remove source">
          <h3>{source.name}</h3>
          <p>
            {t(
              "This removes the source and its saved servers from this device.",
            )}
          </p>
          <footer>
            <button onClick={() => dialog("")}>{t("Cancel")}</button>
            <button
              className="danger"
              onClick={() => {
                const owns = source.nodes.some((x) => x.id === d.selected);
                dialog("");
                if (owns && online) return note(t("Please disconnect first"));
                const sources = d.sources.filter((x) => x.id !== source.id);
                save({
                  ...d,
                  sources,
                  stars: d.stars.filter(
                    (id) => !source.nodes.some((n) => n.id === id),
                  ),
                  selected: owns ? "" : d.selected,
                });
                record(t("Remove source") + " · " + source.name);
              }}
            >
              {t("Remove")}
            </button>
          </footer>
        </Modal>
      )}
      {modal === "exit" && (
        <Modal t={t} close={() => dialog("")} title="Exit Veloce">
          <p>
            {t("Exit Veloce completely? The connection will be disconnected.")}
          </p>
          <footer>
            <button onClick={() => dialog("")}>{t("Cancel")}</button>
            <button
              className="danger"
              onClick={() => {
                dialog("");
                if (!preview) void invoke("quit");
              }}
            >
              {t("Exit")}
            </button>
          </footer>
        </Modal>
      )}
      {toast && (
        <button className="toast" onClick={() => pop("")} role="status">
          {toast}
          <X size={15} />
        </button>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
