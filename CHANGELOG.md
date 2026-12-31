# Changelog

All notable changes to Veloce Desktop are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.3.37] - 2026-12-31

### Added

- Subscription account info on the Profiles page, like Android and
  Hiddify: used/total volume with a progress bar, days left and
  Support / Website / Subscriptions buttons, read from the
  `subscription-userinfo`, `profile-title`, `support-url` and
  `profile-web-page-url` response headers (or the same keys as body
  comments) when a subscription is added or refreshed. Existing
  subscriptions pick it up on their next refresh.

## [0.3.36] - 2026-12-31

### Removed

- GPS Spoofing entirely: the temporary location browser, local NMEA
  stream, Linux GeoClue socket, Refresh Maps location, the Google
  sign-in/Maps handoff buttons, their settings, documentation and
  tests. The exit country/city card and the independent Block web
  QUIC option remain.

## [0.3.35] - 2026-12-31

### Added

- **Refresh Maps location** under Settings → General → GPS Spoofing,
  available even when GPS Spoofing is off. A short-lived local page in
  the ordinary browser requests a new position with zero cache age,
  rejects stale samples and offers an explicit Maps link at that position.
  This recovery flow requires no extension. It does not erase Google's
  site data, reset Maps' blue dot or change the browser/OS location source.

### Fixed

- Linux AppImage TUN elevation now passes the AppImage file itself to
  `pkexec` instead of the FUSE-mounted executable root cannot access,
  and helper stderr is reported (session key redacted) when elevation
  fails. Thanks to @actually-genius (PR #15).

## [0.3.34] - 2026-12-31

### Fixed

- GPS spoofing now follows server switches: the previous exit fix is
  invalidated immediately, the exit lookup re-runs (with one
  confirmation re-lookup so a stale first answer cannot pin the old
  city), and the open GPS browser window and NMEA feed update to the
  new exit live instead of closing or staying on the old location.
- The GPS browser reports 25 m nominal accuracy instead of 5,000 m,
  so Maps zooms to the exit point like the Android mock location
  instead of showing a city-sized circle. Coordinates remain the
  approximate IP-exit position.

## [0.3.33] - 2026-12-31

### Added

- **Smart DNS (`dns://`) support** (contributed by @actually-genius in
  PR #10): import `dns://` profiles (`https`, `h3`, `tls`, `quic`, `tcp`,
  `udp`) from URL subscriptions, pasted text or files (including
  Base64-encoded feeds, preferring `type=https` over `type=udp`), or
  create/edit them manually under **Add profile → Manual → Protocol → DNS →
  Smart DNS** with a masked credential path and IP-verification guidance.
  Smart DNS runs in a minimal DNS-only `sing-box` TUN mode (`hijack-dns`,
  `ipv4_only`, `direct` outbound, bootstrap domain resolution, anti-bypass
  DoH/DoT reject rules, macOS DNS override/restore, WebRTC guard off), uses a
  direct DNS round-trip probe for single-row latency tests while staying
  excluded from proxy chaining, Bond legs, bulk proxy tests and LAN sharing,
  and strips secret DoH `path` credentials from shared JSON/QR exports and
  error messages.

### Changed

- The Iran flag in the server list now uses the same 4:3 aspect as the
  other flags instead of a square asset that rendered cropped.
- Home overview animation uses less GPU: compositor transform rotation
  instead of SMIL repaint, half the earth dots, no floaty/filter repaint,
  lighter backdrop blur, and it pauses while the window is hidden. The
  Motion setting now hints to turn it off for low GPU usage.
- Settings → About now has a Contributors button opening the GitHub
  contributors graph in the system browser.

- Settings now opens Google sign-in and signed-in Maps in the default browser.
  The temporary GPS window remains available for signed-out Maps use.
  Google sign-in and the location override stay in separate profiles.

## [0.3.32] - 2026-12-31

### Fixed

- The GPS window now starts on a local waiting page. Its controls appear
  after the browser confirms the location and page resume. Veloce tries
  another installed browser if setup fails before the first confirmation.
- The GPS window uses the local mixed proxy with HTTP CONNECT for HTTPS.
  It opens Google Maps in the same tab on request. Normal browser sessions
  and website permissions remain under the user's control.

### Added

- Settings shows the active browser and specific startup errors.
- An optional VPN network setting rejects detected QUIC on UDP port 443
  to let browsers retry over TCP when sites take too long to load.
  Both this setting and GPS default to off.

## [0.3.31] - 2026-12-31

### Added
- **GPS spoofing on desktop**: match the browser and system location
  to the VPN exit, with GeoClue support on Linux and verification
  docs.
- **Windows x86 (32-bit) builds**: setup and portable packages for
  32-bit Windows 10 with WebView2, with Hiddify and Psiphon cores
  built for Windows 386. NaiveProxy requires Cronet and is
  unavailable in the x86 build.

## [0.3.30] - 2026-12-29

### Fixed
- **Session traffic totals no longer count local chain hops**: in
  chain modes where Aether or Psiphon is the exit hop, the child
  core's dials through the internal `v-chain-in` inbound were added
  to Received and Sent on top of the same user traffic, roughly
  doubling both figures. The internal connection counters are now
  excluded for the whole session, including after they close, while
  ordinary user connections are unchanged.
- **Taskbar / Dock status dot now follows the connection**: the
  colored mode dot already shown in the tray/menu bar is also applied
  to the Windows taskbar button as an overlay badge (reapplied after
  the window is shown again or Explorer restarts), to the macOS Dock
  icon, and to the Linux GTK window icon list, and cleared on
  disconnect. Wayland shells that take the dock icon from the
  `.desktop` file may still show the plain icon there.

## [0.3.29] - 2026-12-28

### Fixed
- **Edit form keeps the config's own name**: opening the pencil
  edit of an Aether, Psiphon or Tor profile that lives in a
  subscription or local group filled the Name field with the
  subscription/group name instead of the config's saved name, so
  saving renamed the config. Every edit form (Aether, Psiphon,
  Tor, Manual and VPN, for all protocols/endpoints and imported
  configs) now starts from the config's own name; the id,
  selection, favorite and subscription assignment are preserved,
  and a local subscription keeps its own name when one of its
  configs is edited, even when it holds a single config.

## [0.3.28] - 2026-12-27

### Fixed
- Subscription links carrying a `#` fragment import again: providers
  append labels such as `.../sub.txt#(Provider.t.me)` (or a bare
  trailing `#`), and the fragment — client-side only, never sent to
  the server — is now stripped in the import form and in the fetch
  path instead of rejecting the whole link with "Invalid
  subscription URL". The stored subscription URL is the clean link
  without the fragment, matching Android.

## [0.3.27] - 2026-12-27

### Fixed
- OpenVPN .ovpn import no longer rejects provider files whose
  `reneg-sec` exceeds one day (Windscribe ships 432000, five days,
  which failed with "Invalid OpenVPN renegotiation"); `reneg-sec 0`
  now maps to disabled renegotiation like Android, and the legacy
  `ncp-ciphers` list is imported as `data_ciphers` instead of being
  silently dropped.

## [0.3.26] - 2026-12-27

### Fixed
- Keep the ordinary delay-test configuration close to 0.3.20: the
  bootstrap and per-profile tunneled resolvers are sufficient; the
  live-only Direct DNS resolver is created only when explicitly enabled.
  No direct DNS or direct HTTP fallback is introduced for a proxied test.
- Retry a fast shared-route transport/proxy-auth failure once in an
  isolated, concurrency-limited session. Keep the 0.3.20 HEAD, warm/cold,
  selected URL and successful-status measurement semantics.
- Do not consume the automatic Home ping before it starts. Report the
  backend reason for failed probes in the existing in-memory event list.
- Prevent stale delayed auto-reconnect actions and preserve closely
  spaced settings edits. Stop old LAN listeners on switch/failure and
  wait for port release before rebinding; honor late connect cancellation.
- Preserve the chain inbound routing rule ahead of the strict IP-version
  guard for Psiphon after Tor.


## [0.3.25] - 2026-12-27

### Fixed
- **"Hiddify Core stopped" on every connect and "Test failed" on
  every ping since 0.3.22**: the generated core config carried two
  fields the bundled Hiddify (sing-box) core rejects —
  `log.disable_color` (unknown field) and `dns.independent_cache`
  (deprecated, refused without an env opt-in) — so the core exited
  immediately on connect and on delay tests alike. Both fields are
  gone (ANSI colours are stripped when logs are captured; the core
  separates its DNS cache per server itself). Verified by running
  the generated configs in the released Windows core.
- **Universal chains never connected (0.3.23/0.3.24)**: the
  frontend sent the chain partner as `chainNode` inside the node
  while the backend expects it beside the node, so every chained
  profile failed with "partner no longer exists". The request
  shape is fixed, and the backend also accepts the old shape.
- **Core failures now show the core's own reason**: when the core
  stops during connect or a delay test, the error appends its last
  log line (usually the exact FATAL message) instead of only
  "Hiddify Core stopped". Core output is always captured into the
  bounded in-RAM tail, even when logging is off or probing.
- **Check updates no longer fails with HTTP 403** (#6): the update
  check asked the unauthenticated GitHub API, which is rate-limited
  per IP, so shared VPN/NAT exits hit the limit. It now reads the
  newest version from the github.com releases/latest redirect,
  which needs no API quota.

## [0.3.24] - 2026-12-27

### Added
- **Tor ↔ Psiphon chaining in both profile forms**: the Tor form's
  Chain mode now includes **Psiphon after Tor** and **Tor after
  Psiphon** (plus **Aether after Tor**, previously universal-chain
  only), and the Psiphon form's Chain mode includes **Tor after
  Psiphon** and **Psiphon after Tor**, with the other hop's exit
  region/country and Tor bridges editable in the form. Wiring reuses
  the existing mechanisms: a child exit (Psiphon/Aether after Tor)
  dials through Tor via the chain inbound and `--upstream`; Tor
  after Psiphon detours through the Psiphon SOCKS listener.
- **Every partner in the universal Chain picker**: Psiphon and Tor
  profiles now always appear in the Chain partner list of
  Manual/VPN/Aether/etc. forms, even when they carry their own
  chain. A chained partner is labeled **alone hop (its own chain is
  not used)** and contributes its core alone (region/exit country/
  bridges kept); its saved chain is neither used nor changed, and
  chains stay exactly two hops. Picking a built-in Tor/Psiphon chain
  mode visibly resets the universal Chain to Alone and vice versa.
  Default stays Alone, saved modes keep working, and connecting
  never asks. See [docs/Chaining.md](docs/Chaining.md).

---

## [0.3.23] - 2026-12-27

### Added
- **Universal chain for all protocols**: every Manual, VPN, Aether, Psiphon
  and Tor profile has a Chain select, default **Alone (no chain)**. **After
  partner** goes through the partner first and exits here; **Before partner**
  exits through the partner. The partner picker lists every other alone
  profile (any generic/endpoint protocol, Aether, Psiphon, Tor), the partner
  is resolved by id at connect time (editing it updates the chain), and the
  server row shows the chain partner. Aether as the exit dials through the
  first hop with the core's `--upstream` support (MASQUE/Gool/
  MASQUE-in-MASQUE forced to HTTP/2; WireGuard/Gool classic are blocked with
  a clear message), Psiphon ↔ Aether runs inside the one bundled core, and
  Tor can sit on either side, including Aether after Tor. Honest limits:
  Bond cannot chain (no detour field), two Aether or two Psiphon profiles
  cannot chain together, the partner must be alone (exactly two hops, no
  cycles), a partner with selector dependencies or its own detour is not
  offered, and a Psiphon/Tor profile uses either its built-in chain mode or
  the universal chain, not both. The legacy embedded Psiphon/Tor chain modes
  keep working unchanged. Chained profiles are delay-tested through both
  hops on the per-profile probe path; bulk testing is unchanged.

### Fixed
- **Routing/settings update while connected**: tunnel-affecting routing and
  settings changes (region routing, custom rules, split tunneling, DNS,
  service mode, WebRTC route, mux/fragment, ports, …) now reconnect
  automatically (debounced) through the switching path instead of silently
  applying only on the next manual reconnect. Appearance and delay-test
  settings still apply live without a reconnect.
- **Reset while connected**: Reset to default is now also on the Routing
  page and is allowed while connected, reconnecting with the defaults
  instead of refusing; reset no longer shares the mutable `customRules`
  default by reference.
- Editing the connected profile (or its chain partner) while online now
  reconnects with the edited config; deleting the connected profile's chain
  partner while online asks to disconnect first.

---

## [0.3.22] - 2026-12-27

### Added
- **Core logs**: double-click the Veloce name or logo (keyboard: focus it and
  press Enter/Space; a narrow window also shows a logo on Home) to open the
  core log screen — the latest 400 bounded lines in RAM with Copy/Clear, read
  through the authenticated worker channel; the configured log level applies
  on reconnect and the previous session tail stays until the next connect.
  Probe sessions do not collect logs.
- **Manual add/edit**: ALPN presets with custom ALPN, transport header
  name/value rows (repeated values and raw JSON mode) and an explicit
  `allowInsecure` toggle mapping to the native TLS `insecure` boolean, off by
  default. Switching JSON/Form reparses valid supported profile JSON and
  preserves opaque/unknown options.
- **Direct DNS address** field: remote, bootstrap and direct DNS are separate
  in the real core configuration; proxied queries stay in the tunnel even when
  Direct DNS is enabled, and native FakeDNS (TUN) falls back to real DNS for
  non-A/AAAA record types. See docs/DNS.md and docs/Desktop-Update.md.

---

## [0.3.21] - 2026-12-26

### Fixed
- **AmneziaWG `.conf` files import as AmneziaWG**: a WireGuard
  `.conf` carrying AmneziaWG keys (Jc/Jmin/Jmax, S1-S4, H1-H4 as
  values or ranges, I1-I5, HeaderProtectionKey in base64 or hex,
  ContentPaddingAddition, the 3.0 timers and the 3.1
  RandomTrailers/DisableCookies switches, in `[Interface]` or the
  3.x `[Device]` section) now becomes an `awg` endpoint with every
  obfuscation value kept, instead of silently dropping them and
  importing as plain WireGuard. Plain WireGuard files are
  unchanged, Interface DNS is consumed for AmneziaWG exactly as
  for WireGuard, and a `# Name = ...` comment names the server
  when the file has no name. A PersistentKeepalive range uses its
  lower bound.

### Added
- The manual AmneziaWG form shows the full 3.1 field set:
  Keepalive Timeout, Max Handshake Attempts, Random Trailers,
  Disable Cookies and the masquerade fields, in all six languages.

### Changed
- Settings → About: the Aether Core subtitle now says **Embedded
  Cloudflare WARP core by CluvexStudio · AGPL-3.0** in all six
  languages.

---

## [0.3.20] - 2026-12-25

### Added
- **Ping on Overview (home page), like Android**: when the
  connected config has a delay test, Overview measures it
  once after connecting and shows the Latency metric beside
  Download/Upload; clicking it re-tests that same config
  immediately. Endpoint/Tor profiles (WireGuard, AmneziaWG,
  OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE, Tailscale, Tor)
  show no Latency metric and are never tested there.
- **Servers tested at once** stays a select box in
  Settings -> Real Delay, 1-32 with default 32, and the
  chosen number caps bulk URL/TCP/ICMP tests with a sliding
  window (a finished server is replaced at once).

---

## [0.3.19] - 2026-12-25

### Fixed
- **Bulk Real Delay is fast, with no waiting on slow servers**:
  ordinary URL probes now share one dedicated probe-only core
  that is prepared when the server list opens, instead of
  starting a separate core process for every server. Each
  profile keeps its own authenticated inbound/outbound route,
  results land as they arrive, and slow servers no longer
  hold back the fast ones behind them. Stopping a bulk test
  prevents any further probes from starting.

### Changed
- **Servers tested at once is 1-32, default 32** (was 1-10,
  default 5): the select box in Settings -> Real Delay takes
  the wider range in all six languages. Installations still
  on the old default 5 are moved to 32 once; a limit chosen
  by hand is kept.

---

## [0.3.18] - 2026-12-25

### Fixed
- **Manual ping during a bulk test is immediate**: tapping
  one server while the list is testing now probes it at
  once beside the bulk window instead of cancelling the
  batch (the row's Test button also stays enabled during
  a bulk test). Test all still stops the batch.
- **Bulk window proven by tests**: the sliding-window
  runner is shared, pure code with unit tests proving it
  holds the chosen concurrency (1-10, default 5) in
  flight and refills the moment a server finishes, with
  no batch barrier.

---

## [0.3.17] - 2026-12-25

### Changed
- **Timeout and concurrency are select boxes**: "Timeout
  per request" (2-30 seconds) and "Servers tested at
  once" (1-10) in Settings → Real Delay are dropdowns
  now, like Language and Android — no numeric field that
  can stick or fail to parse.

---

## [0.3.16] - 2026-12-25

### Removed

- **Ping on Overview (home page)**: the connected config is
  no longer measured automatically after connecting and the
  Latency metric is gone from Overview, like Android. Delay
  tests in the server list are unchanged.

### Changed

- **Manual delay tests are immediate, with a sliding
  window**: every queued server shows as testing at once,
  results land as each probe finishes, and with "Servers
  tested at once" at 5 the moment one server finishes the
  next starts — no waiting for a whole batch. Language in
  Settings is a select box, like Android.

## [0.3.15] - 2026-12-25

### Changed

- **Real Delay matches Android**: Warm (unified) delay is now
  the default, including for settings saved before this
  release (an explicit Cold choice afterwards is kept). The
  URL test sends a HEAD request through each server twice on
  the same connection and reports only the second — one
  round trip, the number Hiddify and Android show — instead
  of a cold GET (or, with Warm on, the median of three GETs
  after a warm-up). Bulk tests keep running several servers
  at once (Settings → Real Delay → "Servers tested at once",
  1-10, default 5), each probe its own core session on its
  own loopback port, and the Overview ping after connecting
  uses the same measurement.

## [0.3.14] - 2026-12-25

### Added

- **Ping on Overview after connecting**, like Android: when
  the connected config has a delay test, it is measured once
  right after the connection comes up and the Latency metric
  shows the result; clicking the metric re-tests that same
  config. Endpoint and Tor profiles, which have no delay
  test, show no ping there, exactly as in the server list.

### Changed

- **Delay tests run 5 servers at once by default** (was a
  fixed three): Settings → Real Delay → "Servers tested at
  once" takes 1-10, the same setting as Android, and each
  parallel runner pulls the next server from the shared
  queue so results land as they finish.

## [0.3.13] - 2026-12-25

### Added

- **WebRTC firewall guard on Linux and macOS**: the guard that
  stopped browser WebRTC from leaking the real public IP in VPN
  (TUN) mode was Windows-only (WFP); Linux and macOS only had the
  core route rule, which per-interface STUN can bypass. With
  WebRTC route **Through proxy** (default) or **Block**, the
  elevated helper now also installs the guard on Linux (its own
  nftables table, with an iptables/ip6tables fallback) and macOS
  (a pf anchor under `com.apple`, enabled with a reference token
  so the system's own pf state is untouched). It blocks outbound
  UDP on all ports and TCP to the STUN/TURN ports 3478, 5349,
  19302 and 19305, except TUN/loopback source addresses (traffic
  that enters the core), root sockets (the core and Tor/lyrebird
  in the helper), the already-open Aether/Psiphon sockets
  exempted by local source port, DHCP, and private destinations
  while LAN bypass is on. The guard is removed on disconnect,
  server switch and app exit, a watchdog removes it if the
  helper dies, a Direct-route session clears any stale guard,
  and a guard that cannot be installed fails the connect closed
  instead of leaking. The Settings text, READMEs in all four
  languages and the docs no longer describe the guard as
  Windows-only.

## [0.3.12] - 2026-12-25

### Fixed

- **Tor console window on Windows, for real this time**: 0.3.11
  shipped the launcher as a console program after all, so the
  black `veloce-tor.exe` window still appeared. The workflow
  built the launcher in debug (where `windows_subsystem` was
  gated off by `not(debug_assertions)`) into `resources/tor`, and
  packaging copied the release GUI launcher first and then staged
  `resources/tor` over it — the debug console copy won. The
  launcher is now GUI-subsystem in every profile, the workflow
  builds it in release, packaging copies the release launcher
  after staging the Tor resources, and release verification now
  reads the PE subsystem of `Veloce.exe` and `veloce-tor.exe`
  and fails the build unless both are GUI (subsystem 2), so a
  console launcher can never ship again unnoticed.

## [0.3.11] - 2026-12-24

### Fixed

- **Tor console window on Windows, properly this time**: 0.3.9
  spawned the core worker with `CREATE_NEW_CONSOLE` + `SW_HIDE`,
  but the worker is the GUI-subsystem `Veloce.exe`, and Windows
  allocates no console for a GUI process — so when the core exec'd
  the bundled console `tor.exe`, Windows still opened a visible
  Tor window. The core now execs a small GUI-subsystem launcher,
  `veloce-tor.exe`, which opens no window itself and starts the
  real `tor.exe` beside it with `CREATE_NO_WINDOW`, forwarding
  every argument and stdio handle; Tor runs in a
  `KILL_ON_JOB_CLOSE` job owned by the launcher, so a Tor restart,
  disconnect or crash cannot orphan Tor/lyrebird or duplicate them
  on reconnect. The worker spawn itself is now
  `CREATE_NO_WINDOW` + suspended job assignment with no silent
  fallback to a window-showing spawn. Process names for the TUN
  loop guard and the WebRTC firewall guard cover the launcher
  alongside `tor.exe` / `lyrebird.exe`; macOS and Linux are
  unaffected.

## [0.3.10] - 2026-12-24

### Fixed

- **Exit country info on the Overview card no longer truncates at
  some window sizes**: the selected-server button now shows the
  server name on its own line and the exit city, country and IP on
  a second line that wraps instead of being cut off with an
  ellipsis (for example "Falkenstein/Vogtl., Germany" plus a long
  IPv6 address), the hero text column is wider, and the full text
  is also available as a tooltip.
- **WebRTC no longer leaks the real public IP on Windows in VPN
  (TUN) mode**: browsers gather ICE candidates per interface and
  bind a UDP socket to the physical adapter, and Windows'
  strong-host send model forces that socket's STUN out of the
  physical interface, bypassing the TUN default route — it never
  reached the core, so the 0.3.9 route rule could not see it and
  a leak test still showed the real IP (for example with a Tor
  profile). With WebRTC route **Through proxy** (default) or
  **Block**, the elevated helper now installs a firewall guard
  (dynamic-session WFP filters, removed on disconnect, switch,
  helper exit or crash) that blocks outbound UDP on all ports
  and TCP to the STUN/TURN ports 3478, 5349, 19302 and 19305,
  except traffic from the TUN/loopback addresses, the bundled
  Veloce/Aether/Psiphon/Tor/lyrebird processes, DHCP, and private
  remote addresses when LAN bypass is on. STUN from the TUN
  candidate still enters the core and follows the WebRTC route;
  with Tor or a TCP-only server it fails closed instead of
  leaking. **Direct** installs no guard. If the guard cannot be
  installed the connect fails with a clear error instead of
  silently leaking. System Proxy / Proxy modes and non-Windows
  platforms keep the route-rule behavior (documented in the
  setting text in all six languages, FAQ and Region Routing
  guide); local host candidates can still be enumerated by the
  browser.

## [0.3.9] - 2026-12-24

### Fixed

- **Tor no longer opens a black console window on Windows, and no
  duplicate Tor after reconnect**: the Hiddify (x-ray, sing-box)
  core worker was spawned with `CREATE_NO_WINDOW`, so when the core
  exec'd the bundled `tor.exe` (a console program) Windows gave Tor
  a fresh visible console, and disconnect killed only the worker,
  leaving Tor orphaned — the next connect spawned a second Tor
  window. The worker now starts with its own hidden console
  (`CREATE_NEW_CONSOLE` + `SW_HIDE`) that Tor and lyrebird inherit,
  and the whole core/Tor/lyrebird tree runs in a
  `KILL_ON_JOB_CLOSE` job object: disconnect, server switch, probe
  end, app exit and even a supervisor/helper crash terminate the
  entire tree, and termination is confirmed before the session is
  released, so reconnecting cannot race a still-dying Tor. Process
  names are unchanged, so the TUN loop guard for `tor.exe` /
  `lyrebird.exe` works exactly as before; macOS and Linux are
  unaffected. The Windows uninstaller also removes
  `resources\tor` (and `resources\pt`) now, which older
  uninstallers left behind.

### Added

- **Desktop shortcut checkbox in the Windows installer**: setup now
  shows a components page with **Create desktop shortcut** (checked
  by default, in English and Farsi); the desktop shortcut is created
  only when it stays checked, the Start Menu shortcut is always
  created, and uninstall removes both shortcuts.
- **Connection status icon** (issue #4): while connected, the tray
  (notification area / menu bar) and taskbar/window icon gain a
  colored dot — green for VPN (TUN), sky for System Proxy, violet
  for Proxy — and the tray tooltip names the mode; disconnecting
  restores the plain app icon. On macOS the menu-bar icon changes
  (the Dock icon remains the bundle icon).
- **WebRTC route setting**: **Settings → Network → WebRTC route**
  with **Through proxy** (the default), **Direct (bypass)** and
  **Block**, persisted with the other settings and applied on
  reconnect. The generated Hiddify (x-ray, sing-box) configuration
  matches WebRTC by the sniffed `stun`/`dtls` protocols plus the
  STUN/TURN ports 3478, 5349, 19302 and 19305, ahead of custom
  rules, LAN bypass, region routing and split tunneling: proxy
  routes it through the selected outbound/chain, direct bypasses
  the tunnel, block rejects it. It applies in every service mode to
  traffic that reaches Veloce; in System Proxy mode, apps that
  ignore the OS proxy are not covered (documented in the setting
  text, FAQ and Region Routing guide). All six interface languages
  (fa/ar/zh/ru/de/tr) are translated, with RTL for Persian and
  Arabic. Existing stored settings without the option migrate to
  the proxy default.
- **Installation guide**: new [docs/Installation.md](docs/Installation.md)
  with detailed install, update and uninstall steps for every
  package — Windows setup (including the desktop-shortcut checkbox)
  and portable ZIP, Linux AppImage (`chmod +x`, FUSE note), `.deb`,
  `.rpm` and `.tar.gz` with commands, and macOS `.dmg`/`.zip` with
  ad-hoc signing and Gatekeeper steps — linked from all four READMEs
  (en/fa/zh/ru), the docs index and Getting Started.

### Changed

- **Delay-test URL default matches Android**: the URL test now
  targets `http://captive.apple.com/hotspot-detect.html` by default,
  exactly like the Android app. A stored copy of the previous
  default (`https://www.gstatic.com/generate_204`) is migrated
  automatically on load (and in the Rust probe); a custom test URL
  you typed in Settings is kept as-is.

## [0.3.8] - 2026-12-24

### Fixed

- **Duplicate server names show the original name only**: servers
  that share one name inside a subscription (or local subscription)
  now show the identical original name, with no added number. The
  Hiddify (x-ray, sing-box) core's own " § N" tag suffix is
  stripped on import, subscription refresh, merge into a local
  subscription, pencil edit and load of stored data, and a leftover
  duplicate-generated " (N)" beside its plain base name is removed
  on load (a genuinely unique config named "Name (2)" keeps its
  name). Ids, the selection and favorites are untouched, so
  refreshing never silently switches the selected config.
- **Server list opens on the selected config's subscription**:
  opening **Servers** now filters the list to the subscription (or
  local subscription/group) that owns the currently selected
  config, instead of all profiles. The filter can still be switched
  by hand once the list is open, and with nothing selected it opens
  on all profiles.

### Changed

- **Sidebar no longer shows core versions**: the core card at the
  bottom of the sidebar (core names and versions) is gone; the app
  version stays in the sidebar footer and the Hiddify (x-ray,
  sing-box), Aether and Psiphon core versions remain in
  Settings → About.

## [0.3.7] - 2026-12-24

### Added

- **More Hiddify protocols in manual add + pencil edit**: AmneziaWG
  (VPN section, with obfuscation fields), Juicity, TrustTunnel,
  Sudoku, Mieru, ShadowQUIC, DNSTT, MasterDNS, GooseRelay, Soar,
  Call and Bond now have manual forms, import and pencil editing
  like every other protocol, with required-field validation in the
  form and again in Rust. SSH, SSTP, MASQUE, WireGuard, Psiphon and
  WARP (Aether) were already covered. Bond legs are validated
  (supported outbounds, ratios adding up to 100) and Bond is a
  standalone profile (it has no detour, so it is not offered as a
  Psiphon/Tor chain hop). AmneziaWG has no delay test, like the
  other VPN endpoints; Bond/Call/DNSTT/MasterDNS/GooseRelay/Soar
  delay tests always use the URL test.
- **Xray transports**: XHTTP (host/path/mode, padding and session
  options, xmux, h2 params, split download), Raw, mKCP and XDrive
  joined the transport form next to WebSocket/HTTP/HTTPUpgrade/
  gRPC (custom paths)/QUIC; FinalMask (tcp/udp masks) is editable
  on every manual profile, multiplex gained RMUX (form and
  Settings), Shadowsocks obfs-local stays available via plugin
  fields, and VLESS gained the `encryption` field. Nested
  sub-forms now store booleans/numbers with their real JSON types,
  and unknown imported fields still round-trip through pencil
  edits untouched. About, README (en/fa/zh/ru) and docs mention
  Xray compatibility through the Hiddify (x-ray, sing-box) core.

## [0.3.6] - 2026-12-24

### Fixed

- **Exit country no longer reloads**: once the Home card exit
  flag and city/country are received for a connection, they now
  stay for that whole connection. Switching tabs/pages, opening
  the server list, switching to another app and back (window
  focus loss/regain), remounting, or editing settings that only
  apply on reconnect (service mode, mixed/proxy ports) no longer
  clears the flag to the globe or repeats the ipwho.is /
  freeipapi.com lookup. The result is kept in session-level
  state keyed by the connection identity and is reset only on
  disconnect or a new connection (server/profile/chain switch
  or reconnect), with stale results from a previous connection
  discarded. A new connection keeps the existing schedule:
  first try 2 seconds after connecting, up to 5 tries total,
  otherwise only the globe icon.

## [0.3.5] - 2026-12-24

### Added

- **Automatic Tor bridges**: the Tor profile can fetch free bridges
  from bridges.torproject.org (BridgeDB) — choose plain (vanilla),
  obfs4 or WebTunnel, toggle IPv6, and press **Fetch bridges**;
  fetched lines are validated, de-duplicated and added to the
  bridges field. An **Open @GetBridgesBot on Telegram** button
  next to **Open BridgeDB** opens the Tor Project's Telegram bot
  for free bridge lines. BridgeDB sometimes asks for a captcha, which
  Veloce never bypasses: then **Open BridgeDB** (with your type and
  IPv6 choice), solve it there, copy the lines and use **Paste
  bridges from clipboard**. Manual pasting keeps working, and
  snowflake/meek_lite lines (not offered by BridgeDB) stay
  manual-paste only.

## [0.3.4] - 2026-12-24

### Fixed

- **Exit flag over Tor**: the Home card exit-location lookup
  (ipwho.is, freeipapi.com fallback) now goes through the mixed
  inbound as SOCKS5 with remote DNS (like the Android app) with a
  Tor-friendly timeout and a Veloce user agent, instead of an
  HTTP CONNECT capped at 8 seconds total, which a cold Tor stream
  plus TLS handshake routinely exceeded — so the flag never showed
  over Tor even though the same sites opened in the browser. The
  schedule is unchanged: first try 2 seconds after connecting, up
  to 5 tries total, otherwise only the globe icon (also shown if a
  flag image fails to load).

### Removed

- Delay testing for Tor is gone entirely, in every delay mode
  (URL, TCP and ICMP) and every Tor chain mode: Tor rows no longer
  offer a Test button and Test all skips them, like WireGuard,
  OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and Tailscale.

## [0.3.3] - 2026-12-24

### Added

- **SSTP, MASQUE and Tailscale in Add profile → VPN**, with manual
  forms, pencil edit and delete confirmation, like WireGuard,
  OpenConnect, OpenVPN and IKEv2. All run inside the sing-box
  (Hiddify) core (`with_sstp`, `with_masque`, `with_tailscale`); the
  MASQUE form is a custom sing-box MASQUE (CONNECT-IP) server, not
  Aether WARP, and Tailscale state is app-managed. None of the seven
  VPN endpoint protocols has a delay test in any mode.
- **Tor profiles** (Add profile → Tor): Tor alone, Tor → server,
  server → Tor, or Aether (WARP) → Tor, with exit country and plain
  bridge lines, pencil edit/delete, and no connect-time questions.
  The official Tor daemon (0.4.9.18, expert bundle) is bundled and
  driven by the core's tor outbound, with lyrebird for
  obfs4/snowflake/meek_lite/webtunnel bridges; Aether-after-Tor is
  not offered.
- **Proxy service mode**: VPN (TUN, now the default) / System Proxy /
  Proxy. Proxy only serves a local SOCKS5/HTTP mixed inbound on a
  custom, persisted, validated port (default 10808). Settings can be
  **reset to default** with a confirmation, without deleting servers,
  profiles or favorites (the interface language is kept).
- **Custom routing rules**: ordered domain suffix/keyword, IP/CIDR,
  port/range and process rules → proxy/direct/block, per-rule
  enable/disable, applied before region routing, persisted, with
  full add/edit/delete/reorder UI.
- **LAN/Wi-Fi sharing customization**: mixed/SOCKS5/HTTP protocol,
  custom port, bind choice (all interfaces or LAN address only),
  optional username/password authentication, LAN IP, copy link, QR
  code, live start/stop and status. Sharing is an app-owned forwarder
  in front of the mixed inbound, so it cannot loop through the TUN.
- **Exit location on the Home server card**: exit flag (circled) and
  city/country from ipwho.is with freeipapi.com fallback, queried
  through the tunnel/proxy — first try 2 seconds after connecting,
  up to 5 tries total, otherwise only the globe icon. Disconnect and
  server switches clear stale results.
- Import keeps detecting Clash YAML (and WireGuard `.conf`, OpenVPN
  `.ovpn`, share links, sing-box JSON, Base64, SIP008) from file
  contents; this is now documented on every surface alongside the
  new features. All new strings are translated in fa/ar/zh/ru/de/tr
  with RTL for fa/ar.

## [0.3.2] - 2026-12-23

### Changed

- The Profiles (sources) page button is now only **New
  subscription**. Tapping it offers two choices: **Local**, which
  opens the existing local-subscription creation flow, and
  **External link**, which opens the Add profile dialog preset to
  the URL type. The Servers and Overview pages keep **Add
  profile**. New strings are translated in fa/ar/zh/ru/de/tr.
- The Manual protocol list now has a **VPN** section with
  WireGuard first (then OpenConnect, OpenVPN, IKEv2, Tailscale,
  SSTP and MASQUE), matching Add profile → VPN, instead of burying
  WireGuard in the flat protocol list.

### Removed

- Delay testing for WireGuard, OpenConnect, OpenVPN and IKEv2 is
  gone entirely, in every delay mode (URL, TCP and ICMP): they are
  endpoints in the sing-box (Hiddify) core, not urltest outbounds,
  and their ping/test did not work, so their server rows no longer
  show a Test button, **Test all** skips them, and the backend
  probe refuses them (including a Psiphon profile chained with
  one of them).

## [0.3.1] - 2026-12-23

### Added

- The edit dialog (the pencil on any config, and on a profile) now
  has a Delete button: after an in-dialog confirmation it removes
  that config — and its profile too when it was the only one —
  clearing its selection and favorite. The config behind the live
  connection cannot be deleted until you disconnect.

### Fixed

- OpenVPN `.ovpn` files with bare `auth-user-pass` and no inline
  credentials (the usual provider file: inline `<ca>`/`<tls-crypt>`,
  no client certificate) now import successfully and stay usable:
  the import remembers that the server expects a username/password,
  connecting asks for them first when they are missing, saves them
  with the profile, and they remain editable from the pencil (Edit)
  form alongside the auth-user-pass toggle. Entering them in the
  VPN tab at import time still works, profiles imported earlier
  without credentials prompt the same way, and certificate-only
  profiles never prompt. The marker never reaches the core; a
  profile still missing its credentials fails with a clear message
  instead of a core authentication error. New strings are translated
  in fa/ar/zh/ru/de/tr.

### Removed

- The Psiphon chaining question on connect is gone entirely: no
  connect-time dialog and no "ask on every connect" setting.
  Connecting dials the selected profile exactly as saved; chaining
  (config or Aether behind/before Psiphon, Psiphon alone, exit
  region) is chosen only in the Psiphon profile itself
  (Add profile → Psiphon, or the pencil on its row).

## [0.3.0] - 2026-12-23

### Added

- Add profile starts with no type chosen: a Profile type select box
  (URL, Text, File, Local, VPN, Psiphon, Aether, Manual) is shown
  first and the rest of the form appears only after a type is
  picked. Editing a profile or server keeps its existing type.
- The Psiphon exit region is a select box everywhere (the Psiphon
  profile form and the connect-time chain picker), not a text
  input: Automatic (Psiphon chooses) plus the Psiphon egress
  countries with localized names in all interface languages; the
  stored value stays the ISO country code.
- About lists every bundled core with its version: sing-box (Hiddify)
  Core 6.2.1, Aether Core 2.5.0 and Psiphon Core 2.0.44.

- Aether core support: Add profile → Aether creates a named Cloudflare
  WARP profile with no server, link or config file — the bundled
  Aether core (CluvexStudio/Aether v2.5.0, AGPL-3.0, SHA-256-verified
  at build time) registers a free identity, scans for a gateway and
  serves loopback SOCKS5 that sing-box dials. The form covers protocol
  (MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE), scan
  mode, IP version, MASQUE HTTP/3 or HTTP/2, noize obfuscation, ECH,
  ClientHello fragmentation, manual peer, exit location, NAT64 (Gool),
  tunnel DNS and WireGuard keepalive, translated in all interface
  languages. A pencil button on the Aether server row reopens the form
  with every setting prefilled. Aether runs unelevated from the main
  process; in TUN mode its own process is routed direct before
  sniff/DNS hijack so it cannot loop into its own tunnel, and it is
  killed on disconnect, server switch and exit. Identity state lives
  in the vault data directory. Delay tests for Aether always use the
  URL test. Packages grow by roughly 25 MB for the bundled core.
- Aether editor tools, like PattNG: a Scan endpoint button runs the
  core with the form's settings and fills the manual peer with the
  gateway it finds, and Generate WARP keys registers fresh
  WireGuard/MASQUE identities (per protocol or all) — existing keys
  stay in place until the new ones are ready. Both are cancellable,
  and neither runs while an Aether session is connected.
- Free Psiphon support and proxy chaining: the official Psiphon
  tunnel core (psiphon-labs/psiphon-tunnel-core, GPL-3.0, unmodified,
  from the SHA-256-verified Aether archive; notices in the package)
  runs inside the bundled Aether core and serves loopback SOCKS5
  that sing-box chains through detour/the chain inbound. At connect
  time a picker chooses which existing config goes behind or before
  Psiphon — any sing-box protocol (not only VLESS) or an Aether
  profile — Psiphon alone, or no Psiphon, with a selectable exit
  region; the last choice is remembered and preselected, and can be
  applied without asking (Settings toggle; auto-connect uses it).
  The same five modes (Psiphon alone, server after Psiphon, Psiphon
  after server, Aether after Psiphon, Psiphon after Aether) can be
  saved as profiles (Add profile → Psiphon, picking an existing
  server or pasting any link/config) and edited from the pencil.
  Server-after-Psiphon carries TCP only, so UDP-based servers may
  not work in that direction; Aether after Psiphon is MASQUE over
  HTTP/2. Packages grow by roughly 22 MB for the Psiphon core.
- Connecting is cancellable: while a connection is in flight (for
  example during Aether's gateway scan) the power button stays
  clickable and tapping it again stops the attempt.
- The About page no longer shows an Aether source-code button; only
  the core name, version and status remain.
- Releases no longer publish a source ZIP asset (GitHub already
  provides source archives for every tag); the release-notes table
  lists only the packages and `SHA256SUMS.txt`.
- The Aether core is now mentioned alongside the Hiddify core
  everywhere the project presents its cores: README (all languages),
  docs, licenses, security policy, the sidebar core indicator and
  the repository description.
- OpenConnect, OpenVPN and IKEv2 support, running as endpoints inside
  the bundled sing-box (Hiddify) core on Windows, Linux and macOS —
  no extra binary or subprocess, so TUN mode needs no process loop
  guard for them. Add profile → VPN has manual forms for WireGuard,
  OpenConnect (server, flavor AnyConnect/GlobalProtect/Fortinet/F5/
  Pulse/Juniper NC, username, password, auth group, cookie, TLS
  CA/client certificate and key), OpenVPN (server, port, UDP/TCP,
  credentials, cipher, auth, TLS certificates) and IKEv2 (server,
  port, transport, EAP username/password, pre-shared key, local/
  remote ID, certificates), plus OpenVPN `.ovpn` import (file or
  paste): multiple `remote`s, inline `<ca>`/`<cert>`/`<key>`/
  `<tls-auth>`/`<tls-crypt>` blocks, inline credentials, cipher/
  data-ciphers/auth, compression, timers and `dhcp-option DNS` are
  converted; script hooks are never executed and external files are
  never read. Credentials and certificates stay in the encrypted
  vault and are never logged. Connect/cancel/disconnect/status work
  like other profiles; their delay test always uses the URL test
  through the tunnel. All labels and errors are translated in
  fa/ar/zh/ru/de/tr.
- File import auto-detects every format from the contents, whatever
  the extension: WireGuard `.conf`, OpenVPN `.ovpn`, `.txt` share
  links, sing-box JSON, Clash YAML/JSON, Base64 (including wrapped
  files) and SIP008, one file or several at once. The separate
  WireGuard tab/button is gone; pasted text is sniffed the same way.
- Local subscriptions: named groups with no URL (Add profile →
  Local). Add configs into one one by one or as a list from its
  Profiles row, or choose the destination — an existing local
  subscription, a new one created on the spot, or a standalone
  profile — when adding a local config. Existing profiles keep
  working unchanged.
- Manual WireGuard creation with a dedicated form (private key,
  address, DNS, MTU, peer public/preshared key, endpoint,
  AllowedIPs, keepalive), in both the VPN and Manual tabs.
- Every server row now has a pencil edit button for every protocol
  (VLESS, WireGuard, OpenConnect, Aether, …): the full form opens
  prefilled, and saving replaces the server in place, preserving
  its selection, favorite and profile/local-subscription/
  subscription assignment. Editing a subscription server lasts
  until the next refresh.

### Changed

- The core is named **sing-box (Hiddify) Core** in the READMEs, the
  About section and the sidebar, with Aether mentioned beside it.
- The bundled sing-box (Hiddify) core is updated to **v6.2.1**
  (SHA-256-verified at build time): the previous v6.1.1 release
  assets are no longer published upstream, so builds could not
  download it.

## [0.2.3] - 2026-12-22

### Added

- WireGuard `.conf` import in the Add profile flow: a dedicated WireGuard
  tab with a `.conf` file picker and paste area (the File tab and pasted
  text are auto-detected too). `[Interface]`/`[Peer]` — PrivateKey,
  Address, DNS, MTU, PublicKey, PresharedKey, Endpoint, AllowedIPs and
  PersistentKeepalive — are converted to a sing-box WireGuard endpoint;
  the Interface DNS becomes the tunnel resolver, script hooks such as
  `PostUp` are ignored, and all labels and errors are translated in
  fa/ar/zh/ru/de/tr.

## [0.2.2] - 2026-12-22

### Fixed

- The browser right-click menu no longer appears in the app; text fields
  keep their menu so paste still works.
- The dotted globe behind the connect button now visibly rotates when
  Motion is enabled, and stays still when it is off.

## [0.2.1] - 2026-12-22

### Fixed

- TUN mode on Windows no longer fails after the administrator prompt with
  `A non-blocking socket operation could not be completed immediately.
  (os error 10035)`: sockets accepted from the nonblocking loopback listener
  are switched back to blocking mode, and helper IPC reads/writes retry on
  WouldBlock instead of treating it as fatal.
- The "Get update" link in Settings > About now has proper spacing from the
  "Check updates" button instead of sitting against it.
- Release notes are generated in the Hiddify style: highlights from this
  changelog plus a per-platform download table with badges and download counts.

## [0.2.0] - 2026-12-22

### Added

- About developer section in Settings with labeled rows: Telegram, Email and
  GitHub, each named beside its value and translated in all interface languages.
- Close-to-tray: closing the window hides Veloce to the system tray near the
  clock and keeps the connection running in the background; clicking the tray
  icon reopens the window. Full exit is available from the tray menu and from a
  new Exit option in the sidebar, guarded by a confirmation dialog.
- Windows application manifest (`src-tauri/app.manifest`) embedded via tauri-build:
  Windows 10/11 supportedOS, PerMonitorV2 DPI awareness, long-path awareness, UTF-8
  active code page and Common Controls v6 visual styles. The app stays `asInvoker`;
  TUN elevates only the core helper through the UAC prompt.
- Documentation set matching the Android version: README in English, Persian, Chinese and
  Russian, `docs/` guides, issue/PR templates, SECURITY, PRIVACY, CONTRIBUTING and a
  third-party licenses page.

### Changed

- The native Windows title bar now follows the app theme (dark by default, synced
  live when the theme is toggled) instead of always being drawn white.
- The tray menu Connect/Disconnect item is a single entry whose label follows the
  connection state: Disconnect while connected, Connect while disconnected; the
  whole tray menu follows the selected interface language.
- Home page motion is now visible when the Animation/Motion setting is on: the
  globe floats gently, its light points pulse, the ring around the connect button
  rotates at a visible speed and the connect button has a soft glowing pulse.
  Turning Motion off still disables all animation.
- TUN mode asks for administrator permission only once per app session: the elevated
  core helper stays alive in the background and connect, disconnect and server
  switches are sent to it as commands, with no repeated UAC/polkit/macOS prompt.
  It exits with the app, and is re-elevated only if it died.

## [0.1.0] - 2026-12-22

### Added

- Initial Veloce Desktop source: Tauri 2 + Rust backend, React 19 + TypeScript interface,
  Hiddify Core v6.1.1 in a dedicated worker process.
- Subscription/link/file/QR/sing-box JSON import and a full manual form (15 outbound and
  7 endpoint types).
- URL / TCP / ICMP delay tests, selectable in Settings, URL test by default.
- System Proxy and TUN modes, region routing (Iran, China, Russia, Afghanistan, Indonesia,
  Turkey, Brazil, Other) with bundled GeoIP/GeoSite rule sets, per-process routing, LAN sharing.
- AES-GCM profile vault with optional Argon2id password, tray, autostart, update check,
  portable mode, 7 interface languages with RTL.
- GitHub Actions workflow building Windows, Linux and universal macOS packages with SHA-256
  checksums; publish only on explicit dispatch.
