import { translations } from "./i18n.js";

// Request a new fix from the browser. This cannot change its underlying
// location provider or clear data belonging to the google.com origin.
export const positionOptions = Object.freeze({
  maximumAge: 0,
  enableHighAccuracy: true,
  timeout: 20000,
});

export function validPosition(position) {
  const { latitude, longitude, accuracy } = position?.coords ?? {};
  return (
    Number.isFinite(latitude) &&
    Math.abs(latitude) <= 90 &&
    Number.isFinite(longitude) &&
    Math.abs(longitude) <= 180 &&
    Number.isFinite(accuracy) &&
    accuracy >= 0 &&
    Number.isFinite(position?.timestamp)
  );
}

export function mapsUrl(position) {
  if (!validPosition(position)) throw new Error("invalid");
  const { latitude, longitude } = position.coords;
  const url = new URL("https://www.google.com/maps/@");
  url.searchParams.set("api", "1");
  url.searchParams.set("map_action", "map");
  url.searchParams.set("center", `${latitude},${longitude}`);
  url.searchParams.set("zoom", "16");
  return url.href;
}

export function freshPosition(
  geolocation,
  timers = globalThis,
  now = Date.now,
) {
  return new Promise((resolve, reject) => {
    if (!geolocation) return reject(new Error("unsupported"));
    const started = now();
    let settled = false;
    let timer;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      timers.clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    // The browser's own timeout need not include time spent waiting for
    // permission. A separate limit also makes a late callback harmless.
    timer = timers.setTimeout(() => finish(new Error("timeout")), 30000);
    try {
      geolocation.getCurrentPosition(
        (position) => {
          if (!validPosition(position)) return finish(new Error("invalid"));
          if (
            position.timestamp < started - 1000 ||
            position.timestamp > now() + 5000
          )
            return finish(new Error("stale"));
          finish(null, position);
        },
        (error) =>
          finish(
            new Error(
              { 1: "denied", 2: "unavailable", 3: "timeout" }[error?.code] ??
                "unavailable",
            ),
          ),
        positionOptions,
      );
    } catch {
      finish(new Error("unavailable"));
    }
  });
}

export function mount(doc, browser, page) {
  const lang = page.location.hash.slice(1);
  const text = translations[lang] ?? translations.en;
  const language = translations[lang] ? lang : "en";
  doc.documentElement.lang = language;
  doc.documentElement.dir = ["fa", "ar"].includes(language) ? "rtl" : "ltr";
  doc.title = `Veloce · ${text.title}`;
  for (const element of doc.querySelectorAll("[data-text]"))
    element.textContent = text[element.dataset.text];
  const byId = (id) => doc.getElementById(id);
  const read = byId("read");
  const result = byId("result");
  const status = byId("status");
  let latest = null;
  let sequence = 0;
  read.addEventListener("click", async () => {
    if (read.disabled) return;
    const current = ++sequence;
    latest = null;
    result.hidden = true;
    for (const id of ["coordinates", "accuracy", "time"])
      byId(id).textContent = "";
    read.disabled = true;
    status.dataset.error = "false";
    status.textContent = text.waiting;
    try {
      if (!page.isSecureContext) throw new Error("unsupported");
      const position = await freshPosition(browser.geolocation);
      if (current !== sequence) return;
      latest = position;
      byId("coordinates").textContent =
        `${position.coords.latitude.toFixed(6)}, ${position.coords.longitude.toFixed(6)}`;
      byId("accuracy").textContent =
        `${Math.round(position.coords.accuracy)} m`;
      byId("time").textContent = new Date(position.timestamp).toLocaleString(
        language,
      );
      result.hidden = false;
      status.textContent = text.ready;
    } catch (error) {
      if (current !== sequence) return;
      status.dataset.error = "true";
      status.textContent = text[error.message] ?? text.unavailable;
    } finally {
      if (current === sequence) read.disabled = false;
    }
  });
  byId("maps").addEventListener("click", () => {
    if (latest) page.location.assign(mapsUrl(latest));
  });
  page.addEventListener("pagehide", () => {
    ++sequence;
    latest = null;
    result.hidden = true;
    read.disabled = false;
    for (const id of ["coordinates", "accuracy", "time"])
      byId(id).textContent = "";
    status.textContent = "";
  });
}

if (typeof document !== "undefined") mount(document, navigator, window);
