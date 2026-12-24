<div align="center">

<img src="../public/veloce.svg" width="96" alt="Veloce logo" />

# Third-Party Licenses

**Veloce Desktop is GPL-3.0-only. This page credits everything it builds on.**

[Back to Veloce Desktop](../README.md) · [Documentation](../docs/README.md)

</div>

---

## 🚀 The cores: sing-box (Hiddify), Aether and Psiphon

Veloce Desktop does not fork or modify its proxy core. At build time, `scripts/core.py`
downloads the official [sing-box (Hiddify) core](https://github.com/hiddify/hiddify-core) **v6.2.1**
shared library for the target platform, verifies the published archive digest, and extracts only
the expected files; release packages ship that library and run it in a dedicated worker process.
The sing-box (Hiddify) core is GPL-3.0 and is itself based on
[sing-box](https://github.com/sagernet/sing-box). WireGuard, OpenConnect,
OpenVPN, IKEv2, SSTP, MASQUE and Tailscale are endpoints inside this
same core — Veloce bundles no separate OpenConnect/OpenVPN/
strongSwan binary. Tor profiles drive the official Tor daemon from
the Tor Project expert bundle (Tor Browser 16.0.4, Tor 0.4.9.18),
pinned and SHA-256-verified in `scripts/core.py` and bundled with
its libraries, geoip data and the lyrebird pluggable transport
(obfs4/snowflake/meek_lite/webtunnel); its license notices ship in
`resources/tor/docs/` (macOS: `tor-arm64/docs`, `tor-x86_64/docs`).
Aether-after-Tor is not offered.

### The WARP core: Aether

Aether profiles run the bundled [Aether](https://github.com/CluvexStudio/Aether) core
**v2.5.0** by CluvexStudio — an unmodified, separate executable, downloaded and
SHA-256-verified at build time by `scripts/core.py` and spawned as a child process.
Aether is **AGPL-3.0**; the corresponding source is the upstream repository at the
[v2.5.0 tag](https://github.com/CluvexStudio/Aether/tree/v2.5.0). See
[Aether.txt](Aether.txt) and [AGPL-3.0-Aether.txt](AGPL-3.0-Aether.txt); the
third-party notices for Aether's own dependencies ship in
`resources/aether-licenses/` inside every package.

### The Psiphon core

Psiphon profiles run the official
[Psiphon tunnel core](https://github.com/psiphon-labs/psiphon-tunnel-core) —
unmodified, **GPL-3.0** — which the bundled Aether core drives as its
pluggable transport. The binary is taken unchanged from the `pt/` folder of
the pinned, SHA-256-verified Aether v2.5.0 release archive (so the same
archive checksum pinning covers it) and installed as
`resources/pt/psiphon-tunnel-core` (`.exe` on Windows; a universal binary on
macOS). Its license and third-party notices ship in
`resources/aether-licenses/` inside every package
(`psiphon-tunnel-core-LICENSE.txt` and
`psiphon-tunnel-core-THIRD-PARTY-NOTICES.txt`); the corresponding source is
the upstream repository above. The Tor helper (`lyrebird`) from the Aether
archive is not bundled.

## Components

| Component | Version | License | Upstream | Role | Local text |
| --- | --- | --- | --- | --- | --- |
| Psiphon tunnel core | via Aether v2.5.0 archive | GPL-3.0 | [psiphon-labs/psiphon-tunnel-core](https://github.com/psiphon-labs/psiphon-tunnel-core) | Free Psiphon core (driven by Aether) | notices in package `resources/aether-licenses/` |
| Aether Core | v2.5.0 | AGPL-3.0 | [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether/tree/v2.5.0) | Cloudflare WARP core (separate process) | [Aether.txt](Aether.txt) |
| sing-box (Hiddify) Core | v6.2.1 | GPL-3.0 | [hiddify/hiddify-core](https://github.com/hiddify/hiddify-core/tree/v6.2.1) | Proxy + VPN endpoint core (WireGuard/OpenConnect/OpenVPN/IKEv2/SSTP/MASQUE/Tailscale, Tor outbound) | [Hiddify-Core.txt](Hiddify-Core.txt) |
| Tor + lyrebird | Tor 0.4.9.18 (expert bundle 16.0.4) | BSD-3-Clause (Tor), GPL-3.0 (lyrebird) | [torproject.org](https://www.torproject.org/download/tor/) | Tor daemon + pluggable transports for Tor profiles | `resources/tor/docs/tor.txt`, `lyrebird.txt` in the installed app |
| sing-box | via sing-box (Hiddify) Core | GPL-3.0 | [SagerNet/sing-box](https://github.com/sagernet/sing-box) | Core engine | [GPL-3.0-sing-box.txt](GPL-3.0-sing-box.txt) |
| Region rule sets | bundled `.srs` | GPL-3.0 | [hiddify/hiddify-geo](https://github.com/hiddify/hiddify-geo/tree/rule-set) | GeoIP/GeoSite region routing | [GPL-3.0-Iran-sing-box-rules.txt](GPL-3.0-Iran-sing-box-rules.txt) |
| Tauri | 2 | MIT / Apache-2.0 | [tauri-apps/tauri](https://github.com/tauri-apps/tauri) | Desktop shell | — |
| React | 19.1 | MIT | [facebook/react](https://github.com/facebook/react) | Interface | — |
| Vite / TypeScript | 7 / 5.9 | MIT / Apache-2.0 | [vitejs/vite](https://github.com/vitejs/vite), [microsoft/TypeScript](https://github.com/microsoft/TypeScript) | Build tooling | — |
| lucide-react | 0.539 | ISC | [lucide-icons/lucide](https://github.com/lucide-icons/lucide) | Icons | — |
| jsQR / qrcode | 1.4 / 1.5 | Apache-2.0 / MIT | [cozmo/jsQR](https://github.com/cozmo/jsQR), [soldair/node-qrcode](https://github.com/soldair/node-qrcode) | QR import/export | — |
| flag-icons | 7.3 | MIT | [lipis/flag-icons](https://github.com/lipis/flag-icons) | Country flags | [flag-icons.txt](flag-icons.txt) |
| Vazirmatn | bundled | SIL OFL 1.1 | [rastikerdar/vazirmatn](https://github.com/rastikerdar/vazirmatn) | Persian/Arabic font | [OFL-Vazirmatn.txt](OFL-Vazirmatn.txt) |
| Inter | variable | SIL OFL 1.1 | [rsms/inter](https://github.com/rsms/inter) | Latin font | [Inter.txt](Inter.txt) |
| Natural Earth | — | Public domain | [naturalearthdata.com](https://www.naturalearthdata.com/) | Map data | — |

Rust crates (serde, reqwest, aes-gcm, argon2, and friends) keep their own MIT/Apache-2.0
licenses; see `src-tauri/Cargo.toml` and `src-tauri/Cargo.lock` for the exact set. The original
Android logo, typography, translations, flag artwork and manual protocol schema come from
[Veloce Android](https://github.com/frank-vpl/Veloce) by Hossein Pira, also GPL-3.0.
