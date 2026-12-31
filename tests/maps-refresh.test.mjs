import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  freshPosition,
  mapsUrl,
  mount,
  positionOptions,
  validPosition,
} from "../src-tauri/src/maps_refresh/app.js";
import { translations } from "../src-tauri/src/maps_refresh/i18n.js";

const sample = (latitude = 35.7, longitude = 51.4, timestamp = Date.now()) => ({
  coords: { latitude, longitude, accuracy: 80 },
  timestamp,
});

test("fresh request uses zero maximum age and rejects old or invalid samples", async () => {
  const now = 1800000000000;
  const fix = sample(35.7, 51.4, now);
  let requests = 0;
  const geo = {
    getCurrentPosition(success, failure, options) {
      ++requests;
      assert.equal(options.maximumAge, 0);
      assert.equal(options.enableHighAccuracy, true);
      assert.equal(options.timeout, 20000);
      success(fix);
    },
  };
  assert.equal(await freshPosition(geo, globalThis, () => now), fix);
  assert.equal(requests, 1);
  assert.ok(Object.isFrozen(positionOptions));
  for (const [value, message] of [
    [sample(1, 2, now - 10000), "stale"],
    [sample(1, 2, now + 6000), "stale"],
    [sample(91, 2, now), "invalid"],
    [{ coords: { latitude: 1, longitude: 2 } }, "invalid"],
  ]) {
    await assert.rejects(
      freshPosition(
        {
          getCurrentPosition(ok) {
            ok(value);
          },
        },
        globalThis,
        () => now,
      ),
      { message },
    );
  }
});

test("permission, provider, timeout and missing-API failures never use an old fix", async () => {
  for (const [code, message] of [
    [1, "denied"],
    [2, "unavailable"],
    [3, "timeout"],
    [99, "unavailable"],
  ]) {
    await assert.rejects(
      freshPosition({
        getCurrentPosition(ok, fail) {
          fail({ code });
        },
      }),
      { message },
    );
  }
  await assert.rejects(freshPosition(null), { message: "unsupported" });
  await assert.rejects(
    freshPosition({
      getCurrentPosition() {
        throw new Error("provider error");
      },
    }),
    { message: "unavailable" },
  );
  let timeout, lateSuccess;
  const timers = {
    setTimeout(fn) {
      timeout = fn;
      return 1;
    },
    clearTimeout() {},
  };
  const pending = freshPosition(
    {
      getCurrentPosition(ok) {
        lateSuccess = ok;
      },
    },
    timers,
  );
  const rejected = assert.rejects(pending, { message: "timeout" });
  timeout();
  lateSuccess(sample());
  await rejected;
});

test("Maps link contains only the validated newly acquired center", () => {
  for (const [latitude, longitude] of [
    [0, 0],
    [-90, 180],
    [90, -180],
    [35.7, 51.4],
  ]) {
    const url = new URL(mapsUrl(sample(latitude, longitude)));
    assert.equal(url.origin, "https://www.google.com");
    assert.equal(url.pathname, "/maps/@");
    assert.deepEqual(
      [...url.searchParams],
      [
        ["api", "1"],
        ["map_action", "map"],
        ["center", `${latitude},${longitude}`],
        ["zoom", "16"],
      ],
    );
  }
  for (const bad of [
    null,
    sample(NaN, 1),
    sample(1, Infinity),
    sample("35", 51),
    sample(0, -181),
  ]) {
    assert.equal(validPosition(bad), false);
    assert.throws(() => mapsUrl(bad), /invalid/);
  }
});

function fixture(lang = "en") {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id))
      elements.set(id, {
        textContent: "",
        dataset: {},
        hidden: id === "result",
        disabled: false,
        events: {},
        addEventListener(name, fn) {
          this.events[name] = fn;
        },
      });
    return elements.get(id);
  }
  const calls = [],
    navigations = [],
    events = {};
  const doc = {
    documentElement: {},
    querySelectorAll: () => [],
    getElementById: element,
  };
  const browser = {
    geolocation: {
      getCurrentPosition(ok, fail, options) {
        calls.push({ ok, fail, options });
      },
    },
  };
  const page = {
    isSecureContext: true,
    location: {
      hash: `#${lang}`,
      assign(url) {
        navigations.push(url);
      },
    },
    addEventListener(name, fn) {
      events[name] = fn;
    },
  };
  mount(doc, browser, page);
  return { element, doc, page, calls, navigations, events };
}

test("page reads only on click; retry clears old data; errors cannot reopen old Maps coordinates", async () => {
  const f = fixture("fa");
  assert.equal(f.calls.length, 0);
  assert.equal(f.doc.documentElement.dir, "rtl");
  f.element("maps").events.click();
  assert.deepEqual(f.navigations, []);
  let request = f.element("read").events.click();
  assert.equal(f.calls.length, 1);
  f.calls[0].ok(sample());
  await request;
  assert.equal(f.element("result").hidden, false);
  assert.match(f.element("coordinates").textContent, /35\.700000/);
  assert.deepEqual(f.navigations, []);
  f.element("maps").events.click();
  assert.equal(
    new URL(f.navigations[0]).searchParams.get("center"),
    "35.7,51.4",
  );
  request = f.element("read").events.click();
  assert.equal(f.element("result").hidden, true);
  assert.equal(f.element("coordinates").textContent, "");
  f.calls[1].fail({ code: 1 });
  await request;
  assert.equal(f.element("status").textContent, translations.fa.denied);
  assert.equal(f.element("read").disabled, false);
  f.element("maps").events.click();
  assert.equal(f.navigations.length, 1);
});

test("leaving the page invalidates a late result and insecure contexts never request location", async () => {
  const f = fixture();
  const pending = f.element("read").events.click();
  f.events.pagehide();
  f.calls[0].ok(sample());
  await pending;
  assert.equal(f.element("result").hidden, true);
  f.element("maps").events.click();
  assert.deepEqual(f.navigations, []);
  f.page.isSecureContext = false;
  await f.element("read").events.click();
  assert.equal(f.calls.length, 1);
  assert.equal(f.element("status").textContent, translations.en.unsupported);
});

test("recovery content covers every UI language with complete labels and errors", () => {
  const html = readFileSync(
    new URL("../src-tauri/src/maps_refresh/index.html", import.meta.url),
    "utf8",
  );
  const labels = [...html.matchAll(/data-text="([a-z]+)"/g)].map(
    (match) => match[1],
  );
  assert.deepEqual(Object.keys(translations).sort(), [
    "ar",
    "de",
    "en",
    "fa",
    "ru",
    "tr",
    "zh",
  ]);
  const keys = Object.keys(translations.en).sort();
  for (const values of Object.values(translations)) {
    assert.deepEqual(Object.keys(values).sort(), keys);
    for (const label of labels) assert.ok(values[label]?.trim(), label);
    for (const key of keys) assert.ok(values[key]?.trim(), key);
  }
});
