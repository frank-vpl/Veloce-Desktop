"""Check the built React settings in Chromium with a controlled Tauri IPC fixture.

Run npm run build first. Requires Playwright for Python. The separate Rust test
exercises the native provider with a real browser and two real geolocation APIs.
"""

import functools
import http.server
import json
import os
import threading
import tempfile
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


class Assets(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass


ROOT = Path(__file__).resolve().parents[1]
I18N = json.loads((ROOT / "src/locales.json").read_text(encoding="utf-8"))
IPC = """
window.calls = [];
window.externalLinks = [];
window.refreshCalls = [];
window.gps = {state:'located',latitude:-33.875,longitude:151.2,port:10110,clients:1,browser:'idle'};
window.__TAURI_INTERNALS__ = {
  metadata: {currentWindow:{label:'main'},currentWebview:{label:'main'}},
  transformCallback:()=>1, unregisterCallback:()=>{},
  invoke:async (cmd,args={})=>{
    if(cmd==='load')return {data:null,platform:'linux',arch:'x86_64',version:'0.3.33',core:true};
    if(cmd==='save')window.saved=args.data.settings;
    if(cmd==='refresh_maps_location'){
      window.refreshCalls.push(args.lang);
      if(window.failRefresh)throw new Error('location page failed');
      return null;
    }
    if(cmd==='plugin:opener|open_url'){
      window.externalLinks.push(JSON.parse(JSON.stringify(args)));
      if(window.failOpen)throw new Error('opener failed');
      return null;
    }
    if(cmd==='gps_status')return {...window.gps};
    if(cmd==='gps_browser'){
      window.calls.push(args.open);
      window.gps.browser=args.open?'ready':'idle';
      window.gps.browserName=args.open?'Chromium':'';
      return {...window.gps};
    }
    return false;
  }
};
"""


def exercise(browser, url):
    page = browser.new_page(viewport={"width": 820, "height": 640})
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.add_init_script(IPC)
    page.goto(url)
    page.locator("nav button").nth(5).click()
    lang_select = page.locator(".prefs select").first
    block = page.locator(".prefs .options").filter(has=page.locator("h3", has_text="GPS"))
    switch = block.get_by_role("checkbox")
    expect(switch).not_to_be_checked()
    block.get_by_role("button", name="Refresh Maps location", exact=True).click()
    assert page.evaluate("window.refreshCalls") == ["en"]
    expect(switch).not_to_be_checked()
    switch.check()
    page.wait_for_function("window.saved?.gpsSpoofing === true")
    expect(block.locator(".gpsFix")).to_contain_text("-33.87500, 151.20000")
    expect(block).to_contain_text("127.0.0.1:10110")
    for lang in ["en", "fa", "ar", "zh", "ru", "de", "tr"]:
        lang_select.select_option(lang)
        expect(page.locator("html")).to_have_attribute("lang", lang)
        expect(page.locator("html")).to_have_attribute("dir", "rtl" if lang in ("fa", "ar") else "ltr")
        t = I18N.get(lang, {})
        block.get_by_role("button", name=t.get("Refresh Maps location", "Refresh Maps location"), exact=True).click()
        assert page.evaluate("window.refreshCalls.at(-1)") == lang
        start = t.get("Open GPS browser", "Open GPS browser")
        stop = t.get("Close GPS browser", "Close GPS browser")
        block.get_by_role("button", name=start).click()
        expect(block.locator(".gpsConfirmed")).to_contain_text("Chromium")
        external = block.locator(".gpsExternal")
        sign_in = t.get("Google sign-in", "Google sign-in")
        maps = t.get("Maps in default browser", "Maps in default browser")
        assert not page.evaluate("window.externalLinks")
        external.get_by_role("button", name=sign_in, exact=True).click()
        external.get_by_role("button", name=maps, exact=True).click()
        assert page.evaluate("window.externalLinks.splice(0)") == [
            {"url": "https://accounts.google.com/"},
            {"url": "https://www.google.com/maps/"},
        ]
        expect(block.locator(".gpsConfirmed")).to_be_visible()
        assert block.evaluate("(el)=>el.scrollWidth <= el.clientWidth + 1")
        block.get_by_role("button", name=stop).click()
        expect(block.get_by_role("button", name=start)).to_be_visible()
        print(f"{lang} layout and browser commands passed")
    assert page.evaluate("window.calls") == [True, False] * 7
    lang_select.select_option("en")
    page.evaluate("window.failRefresh=true")
    block.get_by_role("button", name="Refresh Maps location", exact=True).click()
    expect(block.get_by_role("alert")).to_contain_text("Could not open the location refresh page")
    page.evaluate("window.failRefresh=false")
    block.get_by_role("button", name="Refresh Maps location", exact=True).click()
    expect(block.get_by_role("alert")).to_have_count(0)
    page.evaluate("window.failOpen=true")
    block.get_by_role("button", name="Google sign-in", exact=True).click()
    expect(block.get_by_role("alert")).to_contain_text("Could not open")
    page.evaluate("window.failOpen=false")
    block.get_by_role("button", name="Google sign-in", exact=True).click()
    expect(block.get_by_role("alert")).to_have_count(0)
    assert page.evaluate("window.calls") == [True, False] * 7
    assert page.evaluate("window.externalLinks") == [{"url": "https://accounts.google.com/"}] * 2
    print("Default browser links, failed-open recovery and GPS session isolation passed")
    for state, text in [("launch", "Could not start"), ("timeout", "in time"),
                        ("rejected", "rejected GPS"), ("pipe", "Lost the browser"),
                        ("exited", "exited unexpectedly"), ("protocol", "Unexpected browser")]:
        page.evaluate("s=>Object.assign(window.gps,{browser:s,browserName:'Microsoft Edge'})", state)
        expect(block).to_contain_text(text)
        expect(block).to_contain_text("Microsoft Edge")
        expect(block.locator(".gpsConfirmed")).to_have_count(0)
    block.get_by_role("button", name="Open GPS browser").click()
    expect(block.locator(".gpsConfirmed")).to_contain_text("Chromium")
    block.get_by_role("button", name="Close GPS browser").click()
    print("Distinct startup errors and a successful retry passed")
    for state, text in [("missing", "Retry exit lookup"), ("proxy", "paused in proxy modes"),
                        ("disconnected", "Connect in VPN"), ("waiting", "Waiting for VPN")]:
        page.evaluate("s=>window.gps={state:s}", state)
        expect(block).to_contain_text(text)
        expect(block.locator(".gpsFix")).to_have_count(0)
    switch.uncheck()
    page.wait_for_function("window.saved?.gpsSpoofing === false")
    switch.check()
    page.locator("nav button").nth(3).click()
    page.get_by_role("button", name="Reset to default", exact=True).click()
    page.locator("button.danger").filter(has_text="Reset to default").click()
    page.locator("nav button").nth(5).click()
    expect(switch).not_to_be_checked()
    tabs = page.locator(".prefs .tabs")
    tabs.get_by_role("button", name="Network", exact=True).click()
    quic = page.locator(".prefs label").filter(has_text="Block web QUIC").get_by_role("checkbox")
    expect(quic).not_to_be_checked()
    quic.check()
    page.wait_for_function("window.saved?.blockWebQuic === true && !window.saved.gpsSpoofing")
    quic.uncheck()
    page.wait_for_function("window.saved?.blockWebQuic === false")
    assert not errors, errors
    page.close()
    print("Default, missing fix, proxy, disconnect, waiting, off and Routing reset passed")


def exercise_landing(browser):
    gps = ROOT / "src-tauri/src/gps"
    # Mirror the atomic replacement the native driver makes after confirmation.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "location.html"
        path.write_bytes((gps / "waiting.html").read_bytes())
        page = browser.new_page()
        page.goto(path.as_uri() + "#fa")
        expect(page.get_by_role("link")).to_have_count(0)
        expect(page.get_by_role("button")).to_have_count(0)
        complete = path.with_suffix(".ready")
        complete.write_bytes((gps / "location.html").read_bytes())
        complete.replace(path)
        expect(page.get_by_role("link")).to_be_visible(timeout=5000)
        expect(page.locator("html")).to_have_attribute("lang", "fa")
        page.close()
    print("Startup gate released in the same tab with its language preserved")
    landing = (gps / "location.html").as_uri()
    maps = "https://www.google.com/maps/"
    for lang in ["en", "fa", "ar", "zh", "ru", "de", "tr"]:
        page = browser.new_page(viewport={"width": 360, "height": 640})
        hits = []
        def check(route):
            hits.append((route.request.url, route.request.headers.get("referer")))
            route.fulfill(status=200, content_type="text/html", body="<title>Maps link test</title>")
        # No Google traffic, browser credentials or permission grants in CI.
        page.route("https://**/*", check)
        page.goto(landing + "#" + lang)
        expect(page.locator("html")).to_have_attribute("lang", lang)
        expect(page.locator("html")).to_have_attribute("dir", "rtl" if lang in ("fa", "ar") else "ltr")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not hits
        expect(page.locator("#signin")).to_contain_text("Veloce")
        assert page.locator('a[href*="accounts.google.com"]').count() == 0
        anchor = page.get_by_role("link")
        expect(anchor).to_have_attribute("href", maps)
        assert anchor.inner_text().strip()
        anchor.click()
        expect(page).to_have_title("Maps link test")
        assert hits == [(maps, None)]
        page.close()
    print("All seven local pages and same-tab Maps links passed, no referrer or coordinates")


def exercise_maps_connect(pw):
    """Stop at CONNECT. The CI proxy never resolves a public name or forwards traffic."""
    seen = threading.Event()

    class TestProxy(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self):
            if self.path == "www.google.com:443":
                seen.set()
            self.send_error(502)

        def log_message(self, fmt, *args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), TestProxy) as proxy:
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        browser = pw.chromium.launch(
            executable_path=os.getenv("VELOCE_GPS_TEST_BROWSER"),
            headless=True,
            args=["--disable-quic", f"--proxy-server=http://127.0.0.1:{proxy.server_port}"],
        )
        try:
            page = browser.new_page()
            page.goto((ROOT / "src-tauri/src/gps/location.html").as_uri() + "#fa")
            assert not seen.is_set()
            page.get_by_role("link").click(no_wait_after=True)
            assert seen.wait(8), "missing Google Maps CONNECT on the configured proxy"
            print("Google Maps HTTPS CONNECT reached the local test proxy")
        finally:
            browser.close()
            proxy.shutdown()


if __name__ == "__main__":
    assets = functools.partial(Assets, directory=str(ROOT / "dist"))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), assets) as server, sync_playwright() as pw:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        exercise_maps_connect(pw)
        browser = pw.chromium.launch(executable_path=os.getenv("VELOCE_GPS_TEST_BROWSER"), headless=True)
        try:
            exercise_landing(browser)
            exercise(browser, f"http://127.0.0.1:{server.server_port}")
        finally:
            browser.close()
            server.shutdown()
