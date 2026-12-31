import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  defaults,
  normalizeSettings,
  resetSettings,
  isTunnelSetting,
  parseIpWho,
  parseFreeIpApi,
  unpack,
  chainRequest,
} from "../src/model.ts";

test("GPS is an explicit local opt-in, resettable without reconnecting", () => {
  assert.equal(defaults.gpsSpoofing, false);
  for (const value of [undefined, null, 1, "true", {}, false]) {
    assert.equal(normalizeSettings({ gpsSpoofing: value }).gpsSpoofing, false);
  }
  const enabled = normalizeSettings({ lang: "fa", gpsSpoofing: true });
  assert.equal(enabled.gpsSpoofing, true);
  assert.equal(resetSettings(enabled).gpsSpoofing, false);
  assert.equal(resetSettings(enabled).lang, "fa");
  assert.equal(isTunnelSetting("gpsSpoofing"), false);
});

test("profile data cannot set the local GPS switch", () => {
  const local = normalizeSettings({});
  const nodes = unpack(
    {
      settings: { gpsSpoofing: true },
      outbounds: [
        {
          type: "socks",
          server: "example.invalid",
          server_port: 1080,
          tag: "test",
          gpsSpoofing: true,
        },
      ],
    },
    "local",
  );
  assert.ok(nodes.length);
  assert.equal(
    chainRequest(nodes[0], nodes, local).settings.gpsSpoofing,
    false,
  );
  assert.equal(defaults.gpsSpoofing, false);
});

test("both providers keep labels but omit invalid or incomplete coordinates", () => {
  for (const parse of [parseIpWho, parseFreeIpApi]) {
    const response = { countryCode: "de", country_code: "de", success: true };
    for (const latitude of [
      null,
      undefined,
      true,
      "",
      91,
      "0x1",
      NaN,
      Infinity,
      "-90.0001",
      {},
    ]) {
      const x = parse({ ...response, latitude, longitude: 10 });
      assert.equal(x.countryCode, "DE");
      assert.equal(x.latitude, undefined);
      assert.equal(x.longitude, undefined);
    }
    for (const longitude of ["", null, undefined, -181, 180.001]) {
      assert.equal(
        parse({ ...response, latitude: 90, longitude }).latitude,
        undefined,
      );
    }
    for (const [a, b] of [
      [0, 0],
      [90, -180],
      [-90, 180],
      [52.52, 13.405],
    ]) {
      const fix = parse({ ...response, latitude: a, longitude: String(b) });
      assert.equal(fix.latitude, a);
      assert.equal(fix.longitude, b);
    }
  }
});

test("GPS settings, actions, status and check page cover all seven languages", () => {
  const read = (name) =>
    readFileSync(new URL("../" + name, import.meta.url), "utf8");
  const locales = JSON.parse(read("src/locales.json"));
  const screen = read("src/gps.tsx");
  const forms = read("src/forms.tsx");
  const strings =
    forms.slice(forms.indexOf('"GPS Spoofing"'), forms.indexOf("<GpsDetails")) +
    screen;
  const keys = [...strings.matchAll(/"([A-Z][^"\n]+)"/g)]
    .map((m) => m[1])
    .filter((x) => x !== "Use desktop build to connect.");
  assert.ok(keys.length >= 20);
  const check = read("src-tauri/src/gps/location.html");
  for (const lang of ["en", "fa", "ar", "ru", "tr", "zh", "de"]) {
    assert.ok(check.includes(lang + ":["), lang);
    if (lang !== "en")
      for (const key of keys)
        assert.ok(locales[lang][key]?.trim(), lang + " " + key);
  }
});

test("web QUIC compatibility is opt-in and independent from GPS", () => {
  for (const value of [undefined, null, false, "true", 1, {}]) {
    assert.equal(normalizeSettings({ blockWebQuic: value }).blockWebQuic, false);
  }
  const enabled = normalizeSettings({ blockWebQuic: true });
  assert.equal(enabled.blockWebQuic, true);
  assert.equal(enabled.gpsSpoofing, false);
  assert.equal(resetSettings(enabled).blockWebQuic, false);
  assert.equal(isTunnelSetting("blockWebQuic"), true);
  assert.equal(normalizeSettings({ gpsSpoofing: true }).blockWebQuic, false);
});

test("Google handoff uses only the two approved pages and no login link inside GPS", () => {
  const read = (name) =>
    readFileSync(new URL("../" + name, import.meta.url), "utf8");
  const permissions = JSON.parse(read("src-tauri/capabilities/default.json")).permissions;
  const google = permissions
    .filter((p) => p.identifier === "opener:allow-open-url")
    .flatMap((p) => p.allow.map((a) => a.url))
    .filter((s) => s.includes("google.com"));
  assert.deepEqual(google.sort(), [
    "https://accounts.google.com/",
    "https://www.google.com/maps/",
  ]);
  const landing = read("src-tauri/src/gps/location.html");
  assert.doesNotMatch(landing, /accounts\.google\.com|<form/i);
  assert.match(landing, /id="signin"/);
});
