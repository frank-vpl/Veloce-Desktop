# GPS verification report

## Ordinary-browser Maps recovery — local source patch, 31 December 2026

Based on 0.3.34 at `9e67def4d064723b5132fd7c88829344e5a22bf5`.
This adds a recovery action, not a confirmed fix for the reporting user's
Google Maps cache. No extension is included. The local page requests a fresh
browser position and opens a new map view only after an explicit user action.
It cannot clear google.com site data, reset Maps' blue dot or correct the
browser/OS location provider. See [the Persian guide](Maps-Location-Recovery.fa.md).

| Check in this Linux workspace | Observed outcome |
| --- | --- |
| JavaScript | All 65 Node tests passed, including six recovery tests covering zero cache age, stale samples, permission/provider/timeout errors, late callbacks, retry, validated Maps URLs and seven-language coverage. |
| Frontend | TypeScript checking and the production Vite build passed. The existing large-chunk warning remains. |
| New native module | The actual `maps_refresh.rs` compiled as a standalone test crate with Debian Rust 1.85.1; all three socket/lifecycle tests passed. Its standalone production-page host compiled too. This does not lower the full application's Rust 1.88 minimum. |
| Python test scripts | Both updated/new browser test scripts passed Python syntax compilation. |
| Browser UI | Not executed successfully: the selected environment has no usable Chromium binary and its default temporary directory was absent. The native-page test and updated settings IPC test are included for a supported host/CI. No browser layout or Geolocation API runtime result is claimed here. |
| Complete Tauri application | Not built or tested natively in this workspace: Cargo, GTK/WebKit development prerequisites and a Windows toolchain were unavailable. The new Tauri command and default-browser OS handoff still require native integration testing. |
| Real Windows/VPN/Google account | Not tested. No account credentials or the user's real coordinates were used. |

The host disk was nearly full. For frontend validation, dependencies were
materialized from the unchanged package-lock.json and their integrity hashes
verified, omitting unneeded files and optional binaries. The successful
production build used the pinned dependencies; dependency versions and the
lockfile were not changed. The isolated compiler libraries were held in RAM.

To reproduce the browser checks on an equipped host:

```sh
npm ci
npm test
npm run build
python -m pip install playwright
python -m playwright install chromium
python scripts/maps_refresh_ui.py
python scripts/gps_ui.py
```

For `gps_ui.py`, set `VELOCE_GPS_TEST_BROWSER` to a valid Chrome/Chromium
executable when needed. The new page test uses a fixture location provider
and intercepts Google navigation; it does not demonstrate a real VPN/GPS fix.

## 0.3.33 sign-in handoff

Based on [0.3.32 at 029c4b4](https://github.com/frank-vpl/Veloce-Desktop/tree/029c4b4cafd23c2a142bb90a4d9389013426e812). The production frontend built and 54 Node tests passed. On Linux, Playwright and Chromium 158 exercised all seven languages, the fixed Google URLs, recovery from failure to launch the default browser and isolation of the GPS session. The opener was simulated at the Tauri IPC boundary. No account was used. No native OS handoff, Windows runtime or successful Google login was verified.

To check on Windows, enable GPS, open the temporary window, then select **Google sign-in** in Veloce Settings. Confirm the default browser receives the request. **Maps in default browser** should use the same regular profile. Check that the GPS window remains separate when it is closed and reopened.

## 0.3.32 working build, 31 December 2026

This revision starts from [0.3.31 at 627eabb](https://github.com/frank-vpl/Veloce-Desktop/tree/627eabbe775855c90d1a46c5a31175f9c02f14b4). The screenshot showed a valid exit and a generic setup error. Neither the underlying browser error nor the cause of the blank regular-browser page could be recovered from that message.

| Check on Debian 13 x86-64 | Result |
| --- | --- |
| Frontend | 53 Node tests passed. TypeScript and the production Vite build passed. |
| UI in Chromium 156.0.8078.79 headless shell | The built Settings page with fixture IPC passed in seven languages, including startup errors and retry. The local waiting page exposed no buttons, refreshed to the confirmed page and kept Persian selected. The Maps link stayed in the same tab, omitted coordinates and did not send a referrer. A separate local proxy recorded CONNECT to www.google.com on port 443 and deliberately stopped the request there. |
| Native modules | A standalone Rust harness importing the project GPS, routing and Aether modules passed 38 tests, including two real Chromium tests. A filesystem GeoClue socket test was excluded after a host permission failure. The two real browser tests also passed five consecutive repeat runs. |
| Browser observations | The native tests read a synthetic fix from both geolocation APIs in two tabs, tried an unavailable executable before a working browser, closed and reopened profiles, exercised a timeout and stopped the child on GPS off. A fixture with missing or rejected acknowledgements never published the controls. |
| Live Google Maps | A separate test harness relayed the native browser's inherited pipes to observe an isolated Chromium process. It opened the Persian page, followed its Maps link, observed the Google Maps title, search input and map canvases, then verified the synthetic position (−33.875, 151.2, nominal accuracy 5,000 m) through the page's geolocation API. The final build's flow passed twice. This used the test network's HTTP proxy and a temporary browser trust store containing the host's trusted proxy CA. A location grant was made only in the disposable test profile. The shipped code does not grant sites permission. |
| TUN compatibility | Configuration tests covered the optional QUIC reject rule, strict opt-in, TUN-only operation and unchanged DNS and final route. The pinned Hiddify library accepted the rule at configuration parsing. The host denied Netlink socket creation before service startup. No real VPN traffic or browser fallback over that TUN was verified. |
| Platform checks | Release builds for Windows GNU x86 and x64 completed. Windows package tests passed (8). GPS, routing and Aether modules and tests passed Rust type checking for Windows x86 and x64 and macOS Intel and Apple Silicon. Windows runtime, installer execution, macOS runtime, managed browser policies and the reporting user's VPN network were not tested. |

The browser executable used in this restricted test container was a headless shell with test-only launch options. Production browser launches keep normal sandbox and certificate checks. The native tests never rely on a remote browser debugging port.

### Manual Windows verification

1. Run the package matching the OS. Use a standard Chrome, Chromium or Edge installation. Connect in TUN mode with GPS initially off and record whether ordinary browsing works.
2. Enable GPS and wait for an exit. Open the GPS window, confirm the browser name and compare **Check location** with the reported exit. Select **Open Google Maps** and allow the site when requesting **Your location**.
3. Close the window and reopen it several times. Confirm that a normal close returns to idle. Disconnect while a window is starting and check that no alternative launches.
4. For a stalled ordinary browser, compare a fresh load with **Block web QUIC in VPN mode** off and on, using the same server. Wait for reconnection after each change. Leave the switch off if the result is unchanged.

## Earlier GPS implementation

The source is based on [Veloce Desktop 0.3.30 at 32a27f4](https://github.com/frank-vpl/Veloce-Desktop/tree/32a27f4e2e22552776bc1ae3fd6d5900f79fec37). The behavior reference was [Android GPS Spoofing at 046498a](https://github.com/frank-vpl/Veloce/blob/046498a061de4949763bca43e31d4bb0da3d52ec/docs/GPS-Spoofing.md). The desktop outputs and the optional GeoClue setup are described in [the guide](GPS-Spoofing.md).

**Coverage is partial.** No production VPN endpoint was used. The testing host was Debian 13 x86_64 with Rust 1.101.0, Node 24.24.0 and Chromium Headless Shell 156.0.8078.79. No release or CI run was published.

| Check | Observed outcome |
| --- | --- |
| Original source inventory | 415 upstream files matched their Git blob hashes before applying changes |
| Frontend | 52 Node tests passed. TypeScript and the production Vite build passed |
| Linux backend | Rust formatting and optimized Tauri build with the custom protocol passed. Existing warnings and the Vite large-chunk notice remain |
| Native tests | 57 tests passed in the run including the real Chromium test and excluding the separately attempted Unix pathname test |
| Real browser | In a disposable headless profile, two tabs each returned latitude −33.875, longitude 151.2 and 5,000 m accuracy through both getCurrentPosition and watchPosition. This used a fixed test coordinate and a permission grant restricted to the test's loopback origin. The test switched GPS off and checked profile removal |
| GPS and exit pipeline | Local SOCKS5 handshake and HTTP fixture responses exercised remote DNS, coordinate fallback and genuine TCP reads. Two readers, checksums, malformed samples, disconnect, same-port reconnect, opt-out, vault reload and core loss were tested |
| Linux GeoClue | A real Unix socket pair passed. GeoClue 2.7.2's own NMEA parser decoded −33.875 and 151.2 from the generated stream. Binding a Unix socket to a pathname returned EPERM in the test environment. A running system GeoClue service was not verified |
| Settings | Playwright drove the built interface at 820 × 640 in all seven languages with fixture Tauri IPC. It verified the default, on/off actions, browser controls, RTL, missing coordinates, waiting, proxy, disconnect and Routing reset |
| Hiddify | The project's checksum-verified Linux library parsed a SOCKS link. The full core smoke test stopped at Netlink socket creation with EPERM. The actual VPN, public exit lookup and complete VPN-to-browser flow remain unverified |
| Windows x64, macOS Intel and Apple Silicon | Rust type checks for the GPS module and its tests passed for x86_64-pc-windows-msvc, x86_64-apple-darwin and aarch64-apple-darwin in an isolated Cargo harness. No native desktop build, OS execution or installer test was run there |

## Reproduce the checks

Use the [build requirements](Building.md). For the browser integration test set VELOCE_GPS_TEST_BROWSER to the absolute path of a compatible local Chrome, Chromium or Edge executable. The environment variable is used only by tests. The UI test requires Python Playwright.

```sh
npm ci
npm test
npm run build
python3 -m pip install playwright
python3 scripts/gps_ui.py
cargo fmt --all --manifest-path src-tauri/Cargo.toml -- --check
cargo test --locked --manifest-path src-tauri/Cargo.toml -- --include-ignored
python3 scripts/core.py
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
```

On Linux run `python3 scripts/smoke.py src-tauri/target/release/veloce` in a normal network namespace. The manual **GPS verification** workflow includes these test categories for two Windows Server images, two Ubuntu images and macOS Intel and Arm runners. It does not publish binaries. Hosted images do not certify every supported end-user OS version.

## Remaining real-device checks

Before a release, run the product on Windows 10 and 11 x64, Ubuntu 22.04 and compatible Linux x86_64 distributions, macOS 11 and later on Intel and Apple Silicon. Use compatible installed browsers for the OS under test. Exercise each installer and portable format.

1. Verify upgrade and fresh-install defaults, then import profiles with similarly named fields. Confirm no listener, browser or GPS opt-in appears.
2. Connect a real TUN profile. Verify current exit coordinates in Settings. Check a client reading both NMEA sentences. Compare the first browser page with Settings after allowing location, then check a second site. Deny a permission and verify it stays denied.
3. Exercise proxy modes, network loss, core failure, tray-only operation, an unavailable provider, same-port reconnect, server switch during lookup, unavailable browser and profile cleanup. Confirm previous readers close and the old location is never reused on the new tunnel.
4. Switch GPS off while traffic is flowing. Check that the VPN remains up. Verify reset from General and Routing, persistence after restart, and that your ordinary browser profile was unchanged.
5. For configured Linux machines, verify the Unix socket, service selection, permission prompts, a fresh GeoClue client sample and restoration. Check the behavior of other configured location providers and cached positions.
