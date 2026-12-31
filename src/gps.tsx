import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { ExternalLink, Globe2, MapPin, RefreshCw, X } from "lucide-react";
import { type T } from "./i18n";
import { preview } from "./preview";

type GpsStatus =
  | {
      state: "off" | "disconnected" | "proxy" | "waiting" | "missing" | "error";
    }
  | {
      state: "located";
      latitude: number;
      longitude: number;
      port?: number;
      clients?: number;
      geoClue?: "streaming" | "listening" | "failed";
      browser: keyof typeof browserMessages;
      browserName?: string;
    };

const messages = {
  off: "GPS is off",
  disconnected: "Connect in VPN (TUN) mode to start.",
  proxy: "GPS is paused in proxy modes. Select VPN (TUN).",
  waiting: "Waiting for VPN exit coordinates…",
  missing: "The exit lookup returned no valid coordinates.",
  error: "Could not read GPS status.",
  located: "Approximate VPN exit",
};
const geoMessages = {
  streaming: "GeoClue socket connected",
  listening: "Waiting for a GeoClue reader",
  failed: "GeoClue socket unavailable",
};
const browserMessages = {
  idle: "",
  starting: "Waiting for browser confirmation…",
  ready: "Location override confirmed in the temporary browser.",
  launch:
    "Could not start the browser. Check the installation and temporary folder.",
  timeout:
    "The browser did not confirm the location in time. Close it and retry.",
  pipe: "Lost the browser connection. Check whether browser policy allows DevTools.",
  rejected:
    "The browser rejected GPS setup. Check its version and DevTools policy.",
  protocol: "Unexpected browser response. Update the browser and retry.",
  exited: "The GPS browser exited unexpectedly. Reopen it to try again.",
  unavailable: "Install Chrome, Chromium or Edge in its standard location.",
};

/** Polling observes the native provider. Leaving Settings never controls its lifetime. */
export function GpsDetails({
  t,
  lang,
  retry,
}: {
  t: T;
  lang: string;
  retry: () => void;
}) {
  const [status, show] = useState<GpsStatus>();
  const [pending, setPending] = useState(false);
  const seq = useRef(0);
  useEffect(() => {
    if (preview) return;
    let valid = true;
    let timer: number;
    const poll = async () => {
      const current = seq.current;
      try {
        const value = await invoke<GpsStatus>("gps_status");
        if (valid && current === seq.current) show(value);
      } catch {
        if (valid && current === seq.current) show({ state: "error" });
      }
      if (valid) timer = window.setTimeout(poll, 900);
    };
    void poll();
    return () => {
      valid = false;
      window.clearTimeout(timer);
    };
  }, []);
  if (preview) return <p>{t("Use desktop build to connect.")}</p>;
  if (!status) return <p aria-live="polite">…</p>;
  if (status.state !== "located")
    return (
      <div role="status">
        <p>{t(messages[status.state])}</p>
        {status.state === "missing" && (
          <button
            className="subtle"
            onClick={() => {
              seq.current++;
              show({ state: "waiting" });
              retry();
            }}
          >
            <RefreshCw size={15} /> {t("Retry exit lookup")}
          </button>
        )}
      </div>
    );

  const running = ["starting", "ready"].includes(status.browser);
  const change = async () => {
    setPending(true);
    seq.current++;
    try {
      show(await invoke<GpsStatus>("gps_browser", { open: !running, lang }));
    } catch {
      show({ state: "error" });
    } finally {
      seq.current++;
      setPending(false);
    }
  };
  return (
    <div className="gpsDetails">
      <div className="gpsFix">
        <MapPin size={16} aria-hidden />
        <span>{t(messages.located)}</span>
        <bdi dir="ltr">
          {status.latitude.toFixed(5)}, {status.longitude.toFixed(5)}
        </bdi>
      </div>
      {status.port ? (
        <p>
          <bdi dir="ltr">NMEA · TCP · 127.0.0.1:{status.port}</bdi>
          {" · "}
          {t("Connected GPS clients")} {status.clients}
        </p>
      ) : (
        <p className="error">{t("The local NMEA stream is unavailable.")}</p>
      )}
      {status.geoClue && <p>{t(geoMessages[status.geoClue])}</p>}
      <p>
        {t(
          "Allow location on trusted sites. This temporary window closes on GPS off or disconnect, and follows server changes automatically. Save your work first.",
        )}
      </p>
      <button className="subtle" onClick={change} disabled={pending}>
        {running ? <X size={16} /> : <Globe2 size={16} />}
        {t(running ? "Close GPS browser" : "Open GPS browser")}
      </button>
      <p
        role="status"
        className={status.browser === "ready" ? "gpsConfirmed" : ""}
      >
        {status.browserName && (
          <>
            <bdi dir="ltr">{status.browserName}</bdi> ·{" "}
          </>
        )}
        {t(browserMessages[status.browser])}
      </p>
    </div>
  );
}

// Always start from a fixed HTTPS entry point. Never copy a login URL,
// account identifier, cookies or the GPS coordinates into another profile.
const googlePages = {
  signIn: "https://accounts.google.com/",
  maps: "https://www.google.com/maps/",
} as const;

export function GoogleBrowserActions({ t }: { t: T }) {
  const [opening, setOpening] = useState(false);
  const [failed, setFailed] = useState(false);
  if (preview) return null;
  const open = async (key: keyof typeof googlePages) => {
    if (opening) return;
    setOpening(true);
    setFailed(false);
    try {
      await openUrl(googlePages[key]);
    } catch {
      setFailed(true);
    } finally {
      setOpening(false);
    }
  };
  return (
    <div className="gpsDetails gpsExternal">
      <p>
        {t(
          "Google blocks sign-in in the simulated GPS window, so use these buttons instead: they open your default browser without the GPS override. Allowing location there can reveal your real position.",
        )}
      </p>
      <div className="gpsExternalActions">
        <button
          type="button"
          className="subtle"
          disabled={opening}
          onClick={() => open("signIn")}
        >
          <ExternalLink size={16} aria-hidden />
          {t("Google sign-in")}
        </button>
        <button
          type="button"
          className="subtle"
          disabled={opening}
          onClick={() => open("maps")}
        >
          <ExternalLink size={16} aria-hidden />
          {t("Maps in default browser")}
        </button>
      </div>
      {failed && (
        <p className="error" role="alert">
          {t(
            "Could not open your default browser. Check your system browser settings and retry.",
          )}
        </p>
      )}
    </div>
  );
}

/** Available with GPS off too: recovery never enables the location override. */
export function MapsLocationRefresh({ t, lang }: { t: T; lang: string }) {
  const [opening, setOpening] = useState(false);
  const [failed, setFailed] = useState(false);
  if (preview) return null;
  const refresh = async () => {
    if (opening) return;
    setOpening(true);
    setFailed(false);
    try {
      await invoke("refresh_maps_location", { lang });
    } catch {
      setFailed(true);
    } finally {
      setOpening(false);
    }
  };
  return (
    <div className="gpsDetails gpsExternal">
      <p>
        {t(
          "Maps stuck on an old place? Request a fresh position in your normal browser. To restore your real location, disconnect the VPN first.",
        )}
      </p>
      <button
        type="button"
        className="subtle"
        disabled={opening}
        onClick={refresh}
      >
        <RefreshCw size={16} aria-hidden />
        {t("Refresh Maps location")}
      </button>
      <p>
        {t(
          "This opens a local page. Location is read only after you choose to allow it. It does not erase Google site data or change the browser's GPS source.",
        )}
      </p>
      {failed && (
        <p className="error" role="alert">
          {t(
            "Could not open the location refresh page. Retry or check your default browser settings.",
          )}
        </p>
      )}
    </div>
  );
}
