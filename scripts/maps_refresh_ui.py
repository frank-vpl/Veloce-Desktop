"""Exercise the production Rust page and Geolocation API in disposable Chromium.

The position provider is a Playwright fixture, not a real VPN or physical GPS.
All Google navigation is intercepted locally. No Google account is used.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]


def exercise(browser, url):
    origin = url.split("/maps-location/")[0]
    for language in ("en", "fa", "ar", "de", "ru", "tr", "zh"):
        context = browser.new_context(
            viewport={"width": 360, "height": 760},
            geolocation={"latitude": 52.52, "longitude": 13.405, "accuracy": 80},
        )
        context.grant_permissions(["geolocation"], origin=origin)
        hits = []

        def intercept(route):
            hits.append((route.request.url, route.request.headers.get("referer")))
            route.fulfill(status=200, content_type="text/html", body="<title>Maps fixture</title>")

        context.route("https://**/*", intercept)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.add_init_script("""
            window.locationRequests = 0;
            const original = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation);
            navigator.geolocation.getCurrentPosition = (...args) => {
                ++window.locationRequests;
                return original(...args);
            };
        """)
        response = page.goto(url.split("#")[0] + "#" + language)
        assert response.headers["cache-control"] == "no-store"
        assert "connect-src 'none'" in response.headers["content-security-policy"]
        expect(page.locator("html")).to_have_attribute("lang", language)
        expect(page.locator("html")).to_have_attribute("dir", "rtl" if language in ("fa", "ar") else "ltr")
        expect(page.locator("#result")).to_be_hidden()
        assert page.evaluate("window.locationRequests") == 0
        assert not hits
        page.locator("#read").click()
        expect(page.locator("#coordinates")).to_have_text("52.520000, 13.405000")
        context.set_geolocation({"latitude": 35.7, "longitude": 51.4, "accuracy": 80})
        page.locator("#read").click()
        expect(page.locator("#coordinates")).to_have_text("35.700000, 51.400000")
        assert page.evaluate("window.locationRequests") == 2
        assert not hits
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.locator("#maps").click()
        expect(page).to_have_title("Maps fixture")
        assert len(hits) == 1 and hits[0][1] is None
        parsed = urlparse(hits[0][0])
        assert parsed.netloc == "www.google.com"
        assert parse_qs(parsed.query)["center"] == ["35.7,51.4"]
        assert not errors, errors
        context.close()
        print(f"{language}: fresh sample, changed provider, consent, layout and Maps handoff passed")

    for failure in ("denied", "unavailable", "timeout", "stale"):
        context = browser.new_context()
        page = context.new_page()
        code = {"denied": 1, "unavailable": 2, "timeout": 3}.get(failure)
        if code:
            page.add_init_script(f"navigator.geolocation.getCurrentPosition = (ok, fail) => fail({{code:{code}}});")
        else:
            page.add_init_script("navigator.geolocation.getCurrentPosition = ok => ok({coords:{latitude:1,longitude:2,accuracy:20},timestamp:Date.now()-60000});")
        page.goto(url)
        page.locator("#read").click()
        expect(page.locator("#status")).to_have_attribute("data-error", "true")
        expect(page.locator("#result")).to_be_hidden()
        expect(page.locator("#read")).to_be_enabled()
        context.close()
        print(f"{failure}: old coordinates unavailable and retry enabled")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", type=Path, help="An already compiled standalone Rust host")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="maps-refresh-test-") as temporary:
        host = args.host
        if host is None:
            host = Path(temporary) / ("maps-refresh-host.exe" if os.name == "nt" else "maps-refresh-host")
            subprocess.run(["rustc", "--edition=2021", str(ROOT / "scripts/maps_refresh_test_host.rs"), "-o", str(host)], check=True)
        process = subprocess.Popen([str(host.resolve())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            url = process.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:"), url
            with sync_playwright() as pw:
                executable = os.getenv("VELOCE_GPS_TEST_BROWSER") or shutil.which("chromium")
                browser = pw.chromium.launch(executable_path=executable, headless=True, args=["--disable-background-networking"])
                try:
                    exercise(browser, url)
                finally:
                    browser.close()
        finally:
            process.communicate("\n", timeout=5)
            if process.returncode != 0:
                raise RuntimeError(f"Native page host failed: {process.returncode}")


if __name__ == "__main__":
    main()
