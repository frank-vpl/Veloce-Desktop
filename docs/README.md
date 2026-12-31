<div align="center">

<img src="../public/veloce.svg" width="96" alt="Veloce logo" />

# Veloce Desktop Documentation

**Guides for using, configuring and building Veloce Desktop.**

[Back to Veloce Desktop](../README.md) · [Download](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [Changelog](../CHANGELOG.md) · [Android version](https://github.com/frank-vpl/Veloce)

</div>

---

This folder contains the full documentation for Veloce Desktop, the Windows / Linux / macOS
VPN client powered by the embedded Hiddify (x-ray, sing-box) and Aether cores. Start with
[Getting Started](Getting-Started.md) if you just installed the app.

## User guides

| Guide | What it covers |
| --- | --- |
| [Installation](Installation.md) | Detailed install, update and uninstall for Windows (setup + desktop-shortcut checkbox, portable), Linux (AppImage, .deb, .rpm, tar.gz) and macOS (.dmg/.zip, Gatekeeper) |
| [Getting Started](Getting-Started.md) | Install, import a subscription or link, first connection, VPN vs System Proxy vs Proxy |
| [Profiles and subscriptions](Profiles.md) | Every import format, protocol coverage, manual servers |
| [Chaining](Chaining.md) | Universal two-hop chain, Tor/Psiphon/Aether chain modes in both directions, alone-hop partners |
| [Region Routing](Region-Routing.md) | Iran, China, Russia, Afghanistan, Indonesia, Turkey, Brazil and Other; Off / Automatic / Custom, GeoSite and GeoIP; custom routing rules; WebRTC route (proxy / direct / block) |
| [Desktop update](Desktop-Update.md) | Core logs, manual ALPN/headers/allowInsecure and DNS separation |
| [DNS](DNS.md) | Resolver, bootstrap DNS, FakeDNS, direct DNS and IP strategy |
| [Per-Process Proxy](Per-Process-Proxy.md) | All / Exclude / Only modes by executable name in TUN mode |
| [FAQ](FAQ.md) | Common problems and quick answers |

## Developer guides

| Guide | What it covers |
| --- | --- |
| [Building](Building.md) | Build from source, core bootstrap, packaging and releases |
| [Testing](Testing.md) | Automated checks, smoke test and the release checklist |
| [Contributing](../CONTRIBUTING.md) | Code style, tests and pull request rules |

## Elsewhere

- [Privacy Policy](../PRIVACY.md) — what stays on your device
- [Security Policy](../SECURITY.md) — reporting vulnerabilities privately
- [Third-party licenses](../licenses/README.md) — Hiddify (x-ray, sing-box) and Aether cores, fonts and friends
- Support on Telegram: [@h3dev](https://t.me/h3dev)
