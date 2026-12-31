<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="Veloce logo" />

# Veloce Desktop

**A fast, modern VPN client for Windows, Linux and macOS, powered by the Hiddify (x-ray, sing-box), Aether (WARP), Psiphon and Tor cores.**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64%20%2B%20x86-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[Download](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [Changelog](CHANGELOG.md) · [Documentation](docs/README.md) · [Features](#features) · [Protocols](#protocols) · [Build](#build-from-source) · [Developer](#developer) · [Android version](https://github.com/frank-vpl/Veloce)

</div>

---

## Overview

Veloce Desktop is the desktop companion to [Veloce for Android](https://github.com/frank-vpl/Veloce).
It is built with **Tauri 2 + Rust** and a **React 19 + TypeScript** interface, and runs the
[Hiddify (x-ray, sing-box) core](https://github.com/hiddify/hiddify-core) **v6.2.1** in a dedicated worker process,
plus the bundled [Aether core](https://github.com/CluvexStudio/Aether) **v2.5.0** for
Cloudflare WARP profiles, the Psiphon core, and the bundled Tor core **0.4.9.18** (official
Tor daemon, expert bundle) for Tor profiles. No separate core installation is needed; release
packages include all cores.

> **Status:** version **0.3.35** is published as a pre-release on GitHub Releases. Windows builds are unsigned and
> macOS builds are ad-hoc signed, not notarized.

## Features

- **Universal chain (all protocols)** — every Manual, VPN, Aether, Psiphon and Tor profile has a **Chain** select, default **Alone (no chain)**: **After partner** goes through the partner first and exits here, **Before partner** exits through the partner; the partner picker lists every other profile (any generic/endpoint protocol, Aether, Psiphon, Tor — including chained ones, labeled and used as a single alone hop, their own chain neither used nor changed) and the partner is resolved by id at connect time, so editing it updates the chain. Aether as the exit dials through the first hop (MASQUE/Gool/MASQUE-in-MASQUE over HTTP/2; WireGuard/Gool classic cannot ride an upstream proxy), Psiphon ↔ Aether runs inside the one bundled core, and Tor can sit on either side. Honest limits: Bond cannot chain (no detour field), two Aether or two Psiphon profiles cannot chain together, chains are exactly two hops with no cycles, and a Psiphon/Tor profile uses either its built-in chain mode or the universal chain, not both (picking one in the form visibly resets the other to Alone). Routing/settings changes that affect the tunnel now reconnect automatically while connected, Reset is also on the Routing page and works while connected (reconnecting with the defaults), and editing the connected profile or its chain partner reconnects with the edit
- **Free Psiphon + chaining** — the official [Psiphon tunnel core](https://github.com/psiphon-labs/psiphon-tunnel-core) (GPL-3.0) runs inside the bundled Aether core; chaining is chosen only in the Psiphon profile (Add profile → Psiphon, or its pencil) — any config (every protocol), Aether or Tor behind or before Psiphon (**Tor after Psiphon** / **Psiphon after Tor**), or Psiphon alone, for networks that filter one side, with a selectable exit region; connecting never asks about Psiphon
- **Embedded Hiddify (x-ray, sing-box) core v6.2.1 and Aether core v2.5.0** — downloaded and SHA-256-verified at build time, shipped in packages
- **Aether WARP profiles** — Add profile → Aether: connect through Cloudflare WARP with no server or config file; the bundled [Aether core](https://github.com/CluvexStudio/Aether) v2.5.0 (AGPL-3.0) registers a free identity and scans for a gateway (MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE), editable any time from the pencil on its server row
- **Subscriptions & import** — subscription URL, share links, QR image, and File import that detects WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`, `.txt` links, sing-box JSON, Clash YAML, Base64 and SIP008 from the contents, whatever the extension; `Ctrl/Cmd+N` opens import; servers with the same name are shown with their original name only, with no added number, and the server list opens on the selected config's subscription
- **Local subscriptions** — on the Profiles (sources) page the button is **New subscription**: **Local** creates a named group with no URL (add configs into it one by one or as a list, and choose the destination when adding a local config), while **External link** opens Add profile preset to the URL type
- **VPN protocols** — WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, custom sing-box MASQUE (CONNECT-IP, not Aether WARP) and Tailscale run inside the Hiddify (x-ray, sing-box) core (Add profile → VPN), with manual forms, pencil edit and delete confirmation, plus `.ovpn` import — an `auth-user-pass` file without credentials imports as-is and Veloce asks for the username/password when you connect (editable later from the pencil); no extra binary. Tailscale state is app-managed
- **Tor profiles** — Add profile → Tor: Tor alone, Tor → server, server → Tor, Aether (WARP) → Tor, Tor → Aether, Tor → Psiphon or Psiphon → Tor, with exit country and bridge lines (plain, obfs4, snowflake, meek_lite and webtunnel via the bundled lyrebird transport), editable from the pencil. The official Tor daemon (expert bundle, Tor 0.4.9.18) is bundled and driven by the Hiddify (x-ray, sing-box) core's tor outbound; Aether/Psiphon after Tor dial through Tor with the child core's `--upstream` support (Aether needs a MASQUE-family protocol), and connecting never asks about chaining. Bridges are optional — if Tor is filtered on your network, you can get free bridge lines from the Tor Project's Telegram bot [@GetBridgesBot](https://t.me/GetBridgesBot) (or the **Open @GetBridgesBot on Telegram** button in the Tor form) and paste them into the Tor profile, or fetch them automatically in the Tor profile from bridges.torproject.org (BridgeDB): pick plain, obfs4 or WebTunnel, toggle IPv6, and tap **Fetch bridges** — fetched lines are validated, de-duplicated and added to the profile. BridgeDB sometimes asks for a captcha, which Veloce never bypasses: then **Open BridgeDB**, solve it there, copy the lines and use **Paste bridges from clipboard** (snowflake/meek_lite stay manual-paste)
- **Manual servers & editing** — full form covering 27 outbound and 8 endpoint types, including a dedicated WireGuard form (Manual protocol list has a VPN section with WireGuard first, like Add profile → VPN); every server row has a pencil that edits any protocol (VLESS, WireGuard, …) in place, keeping its selection, favorite and group, and can delete that config after a confirmation
- **Three delay tests** — URL test (real request through each server, default; Warm unified delay like Android/Hiddify — the request runs twice on the same connection and only the second is reported), TCP and ICMP, selectable in Settings; WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE, Tailscale and Tor have no delay test in any mode (no Test button on their rows, and Test all skips them); tests measure up to 32 servers at once by default (Settings → Real Delay, 1–32); normal URL tests share a dedicated probe-only core; Overview shows the connected config's ping after connecting when it has a delay test — click the Latency metric to re-test
- **Core logs & manual form** — double-click the Veloce name/logo for the core log screen (latest 400 lines in RAM, Copy/Clear, level applies on reconnect); manual add/edit has ALPN presets + custom ALPN, transport header name/value rows (repeated values, raw JSON mode) and an explicit `allowInsecure` toggle (off by default); remote, bootstrap and direct DNS are separate in the real core config, with a Direct DNS address field
- **VPN / System Proxy / Proxy service modes** — VPN (TUN, the default) routes all traffic and needs administrator permission; System Proxy sets the OS proxy (WinINET on Windows, GNOME-compatible GSettings on Linux, active network service on macOS); Proxy only serves a local SOCKS5/HTTP mixed inbound on a custom, persisted port (default 10808) for apps you point at it by hand. Settings can be reset to defaults (with confirmation) without deleting servers or profiles
- **Region routing** — Iran, China, Russia, Afghanistan, Indonesia, Turkey, Brazil and Other; Off / Automatic / Custom with independent GeoSite and GeoIP toggles and bundled rule sets
- **Per-process proxy** — include/exclude by executable name in TUN mode
- **Custom routing rules** — ordered domain suffix/keyword, IP/CIDR, port/range and process rules → proxy/direct/block, enable/disable per rule, applied before region routing, persisted with full add/edit/delete/reorder UI
- **WebRTC route** — Settings → Network: **Through proxy** (default, WebRTC/STUN goes through the selected server/chain), **Direct (bypass)** or **Block** (reject), matched on the sniffed STUN/DTLS protocols plus the STUN/TURN ports, before custom/region/split rules; in VPN (TUN) mode on Windows, Linux and macOS a firewall guard also blocks browser WebRTC that tries to bypass the tunnel (per-interface STUN); in System Proxy mode apps that ignore the OS proxy are not covered
- **LAN/Wi-Fi sharing** — mixed/SOCKS5/HTTP protocol, custom port, bind choice (all interfaces or LAN address only), optional username/password authentication, LAN IP, copy link and QR code, live start/stop and status on a trusted LAN
- **Exit location** — the Home server card shows the exit flag and city/country (ipwho.is, with freeipapi.com fallback, through the tunnel/proxy; first try 2 seconds after connecting, up to 5 tries, otherwise only the globe icon; once received it stays for that connection — tab switches, the server list and window focus changes never reload it, only disconnect or a server switch resets it)
- **Encrypted vault** — profiles in an AES-GCM vault, optional Argon2id vault password
- **7 interface languages** — English, Persian, Arabic, Chinese, Russian, German, Turkish; RTL for Persian and Arabic
- **Tray, autostart, update check** — system tray icon, optional start on login, manual/automatic update check against GitHub releases
- **Connection status icon** — while connected, the tray (notification area / menu bar) and taskbar/window icon show a colored dot per service mode (green VPN/TUN, sky System Proxy, violet Proxy) with the mode in the tray tooltip; disconnected shows the plain icon (macOS: menu-bar icon; Dock keeps the bundle icon)
- **Portable mode** — `portable.flag` / `Veloce.portable` / matching `.portable` file next to the AppImage
- **Refresh Maps location** — Settings → General → GPS Spoofing: a short-lived local page in the ordinary browser requests a fresh position (zero cache age, stale samples rejected) and offers an explicit Maps link at that position, no extension needed. It does not erase Google site data or reset Maps' blue dot. [Guide (Persian)](docs/Maps-Location-Recovery.fa.md)
- **[GPS Spoofing](docs/GPS-Spoofing.md)** — off by default. In Settings → General, publish the approximate TUN exit to a temporary Chromium-based browser and local NMEA receivers. Linux supports an optional administrator-configured GeoClue socket. The switch leaves the VPN connected. [Verification status](docs/GPS-Verification.md)

## Protocols

| Category | Supported |
| --- | --- |
| Proxy outbounds | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat · Juicity · TrustTunnel · Sudoku · Mieru · ShadowQUIC · DNSTT · MasterDNS · GooseRelay · Soar · Call · Bond |
| VPN endpoints | WireGuard · AmneziaWG · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Psiphon | Psiphon (free, exit-country select, proxy chaining) |
| Tor | Tor (bundled daemon, exit country, obfs4/snowflake/webtunnel bridges, server/Aether/Psiphon chaining) |
| Bundled cores | Hiddify (x-ray, sing-box) Core v6.2.1 (proxy) · Aether v2.5.0 (Cloudflare WARP) · Psiphon Core v2.0.44 (GPL-3.0) |
| Transports | Raw (TCP) · WebSocket · HTTP · HTTPUpgrade · gRPC (custom path) · QUIC · XHTTP (Xray) · mKCP · XDrive · FinalMask · Multiplex (smux/yamux/h2mux/RMUX) · Shadowsocks obfs-local |
| Security | TLS · REALITY · uTLS fingerprinting · VLESS encryption (Xray) |
| Xray | XHTTP, FinalMask, mKCP, Raw, XDrive, custom gRPC paths and VLESS encryption for Xray-compatible servers, through the Hiddify (x-ray, sing-box) core |

Import uses Hiddify (x-ray, sing-box)'s parser. Veloce rebuilds routing from the selected node and its supported
dependencies; supplied inbounds and provider routing are ignored. Support for individual options
depends on the Hiddify (x-ray, sing-box) and Aether cores and the host operating system.

## Download

Packages are produced by the **Veloce desktop** GitHub Actions workflow and published on
[GitHub Releases](https://github.com/frank-vpl/Veloce-Desktop/releases) only after an explicit
publish run:

| Platform | Packages |
| --- | --- |
| Windows x64 | `Veloce-windows-setup.exe`, `Veloce-windows-portable.zip` |
| Windows x86 | `Veloce-windows-x86-setup.exe`, `Veloce-windows-x86-portable.zip` |
| Linux x86_64 | `Veloce-linux-x86_64.deb`, `Veloce-linux-x86_64.rpm`, `Veloce-linux-x86_64.AppImage`, `Veloce-linux.tar.gz` |
| macOS Intel + Apple Silicon | `Veloce-macos-universal.dmg`, `Veloce-macos-universal.zip` |

The [Windows x86 build](docs/Windows-x86.md) targets 32-bit Windows 10 with WebView2. NaiveProxy is unavailable on x86 because it needs Cronet.

Each release also includes `SHA256SUMS.txt`; source code is available from GitHub's
tag archives, so no source ZIP asset is published. Windows packages require
WebView2. Linux packages depend on WebKitGTK 4.1 and GTK 3; the workflow targets Ubuntu 22.04.
macOS requires macOS 11.0 or newer. Step-by-step install, update and uninstall instructions
for every package — including the Windows setup **Create desktop shortcut** checkbox,
AppImage `chmod +x`/FUSE notes and macOS Gatekeeper — are in
[docs/Installation.md](docs/Installation.md).

## Using the application

1. Add your own trusted subscription or import links, a local text file, QR image or sing-box JSON.
2. Select a server. Run URL, TCP or ICMP tests from Servers; URL tests use separate temporary Hiddify (x-ray, sing-box) processes.
3. Choose **VPN**, **System Proxy** or **Proxy** before connecting, then press the power button. Changing servers reconnects.
4. Configure region routing, custom routing rules, LAN bypass, per-process include/exclude and LAN/Wi-Fi sharing under **Routing**.
   DNS, FakeDNS, MTU, stack, multiplexing, TLS fragmentation, startup, appearance and update checks are under **Settings**.
   Network edits take effect on reconnect.

Important limitations — programs can ignore system proxy settings; there is no persistent
system-wide firewall kill switch after a core crash; direct routes reveal your local network
address to their destinations. Read [Getting Started](docs/Getting-Started.md) and the
[FAQ](docs/FAQ.md) before relying on this build, and verify routing, leak behavior and DNS yourself.

## Build from source

Install Rust stable (1.88+) with rustfmt, Node.js 24, Python 3.11+ and the
[Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your host.
On Windows use the MSVC Rust toolchain, Visual Studio C++ Build Tools and WebView2 Runtime.
On macOS install Xcode. On Ubuntu 22.04 the native packages are listed in the workflow.

```sh
npm ci
python3 scripts/core.py   # Windows: python scripts/core.py
npm run tauri dev
```

`scripts/core.py` downloads Hiddify (x-ray, sing-box)'s matching shared library and the Aether core binary and
checks the published archive digests before extracting only the expected files. For an offline
build, supply the original tarballs as `VELOCE_CORE_TAR` and `VELOCE_AETHER_ARCHIVE`. Running Vite alone does not provide the native bridge.

```sh
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
python3 scripts/smoke.py src-tauri/target/release/veloce
```

See [Building](docs/Building.md) and [Testing](docs/Testing.md) for details.

## Tech stack

| Layer | Technology |
| --- | --- |
| Desktop shell | Tauri 2 |
| Backend | Rust 2021 (rust-version 1.88) |
| Interface | React 19, TypeScript, Vite 7 |
| Cores | Hiddify (x-ray, sing-box) Core v6.2.1 (incl. Xray-compatible XHTTP/FinalMask/mKCP/Raw/XDrive transports) (separate worker process) · Tor 0.4.9.18 + lyrebird (bundled expert bundle, child of the core) · Aether v2.5.0 (Cloudflare WARP, child process) · Psiphon Core v2.0.44 |
| Storage | AES-GCM vault, optional Argon2id password |
| Packaging | NSIS (Windows), DEB/RPM/AppImage/tar.gz (Linux), universal DMG/ZIP (macOS) |

## Documentation

Full guides live in [docs/](docs/README.md): Installation, Getting Started, Profiles, Region Routing, DNS,
Per-Process Proxy, Building, Testing and FAQ. See also the
[Privacy Policy](PRIVACY.md), [Security Policy](SECURITY.md),
[Contributing guide](CONTRIBUTING.md) and [third-party licenses](licenses/README.md).

## Developer

**Hossein Pira**

- Telegram: [@h3dev](https://t.me/h3dev)
- Email: [h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com)
- GitHub: [@frank-vpl](https://github.com/frank-vpl)
- Android version: [frank-vpl/Veloce](https://github.com/frank-vpl/Veloce)

## Contributors

[![Contributors](https://contrib.rocks/image?repo=frank-vpl/Veloce-Desktop)](https://github.com/frank-vpl/Veloce-Desktop/graphs/contributors)

## License

GPL-3.0-only — see [LICENSE](LICENSE). Third-party components, including the Hiddify (x-ray, sing-box) and Aether cores,
region rule sets, fonts and flag artwork, are listed in [licenses/README.md](licenses/README.md).
