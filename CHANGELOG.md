# Changelog

All notable changes to Veloce Desktop are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- TUN mode asks for administrator permission only once per app session: the elevated
  core helper stays alive in the background and connect, disconnect and server
  switches are sent to it as commands, with no repeated UAC/polkit/macOS prompt.
  It exits with the app, and is re-elevated only if it died.

- Windows application manifest (`src-tauri/app.manifest`) embedded via tauri-build:
  Windows 10/11 supportedOS, PerMonitorV2 DPI awareness, long-path awareness, UTF-8
  active code page and Common Controls v6 visual styles. The app stays `asInvoker`;
  TUN elevates only the core helper through the UAC prompt.
- Documentation set matching the Android version: README in English, Persian, Chinese and
  Russian, `docs/` guides, issue/PR templates, SECURITY, PRIVACY, CONTRIBUTING and a
  third-party licenses page.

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
