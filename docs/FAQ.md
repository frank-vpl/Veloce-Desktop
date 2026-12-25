# FAQ

**Is there a downloadable release?**
Yes — version 0.3.20 packages are published on
[GitHub Releases](https://github.com/frank-vpl/Veloce-Desktop/releases).

**System Proxy or TUN?**
System Proxy needs no administrator rights but only covers programs that honor system proxy
settings. TUN captures traffic at the interface level, supports per-process routing, and needs
administrator permission. Set the mode before connecting.

**Why does my IP still show my own country for some sites?**
Region routing sends your region's domains/IPs direct — that is intended. Turn it Off under
Routing if you want everything through the server. Also check per-process Exclude rules and LAN
bypass.

**Which delay test should I use?**
URL test (default, target `http://captive.apple.com/hotspot-detect.html` like the Android
app, changeable in Settings) measures a real request through each server. TCP only connects to the server
port. ICMP pings the server. Pick the type in Settings; stopping a batch cancels queued tests.
WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE, Tailscale and Tor have no delay test in any mode: their rows have no Test button and Test all skips them.

**Can WebRTC leak my real IP?**
By default, no — **Settings → Network → WebRTC route** is **Through proxy**, so
WebRTC/STUN goes through the selected server. In VPN (TUN) mode on Windows, Linux and
macOS a firewall guard also blocks the per-interface STUN browsers try to send outside the tunnel (with
Tor or a TCP-only server WebRTC then fails instead of leaking your real IP). You can
switch the route to **Direct (bypass)** (destinations see your real IP) or **Block**
(rejected). In System Proxy mode, apps that ignore the OS proxy never reach Veloce and
are not covered — use VPN (TUN) mode for full coverage.
See [Region Routing](Region-Routing.md#webrtc-route).

**Is there a kill switch?**
Strict routing applies while TUN is up, and the WebRTC firewall guard (above)
blocks off-tunnel UDP while connected, but there is no persistent system-wide firewall kill
switch after a core crash. Verify leak behavior yourself.

**Windows/macOS warnings?**
Windows builds are unsigned and macOS builds are ad-hoc signed, not notarized, so the OS may
warn on first run. Verify `SHA256SUMS.txt` before installing.

**Where are my profiles stored?**
In an AES-GCM vault in the app data directory (or `Veloce-Data` in portable mode). Set a vault
password in Settings → Security for Argon2id-based protection. See the
[Privacy Policy](../PRIVACY.md).

**Which languages does the interface support?**
English, Persian, Arabic, Chinese, Russian, German and Turkish, with RTL layout for Persian and
Arabic. Some desktop-only labels and errors remain in English.

**Does it work with Xray servers?**
Yes — Xray-compatible XHTTP, FinalMask, mKCP, Raw, XDrive, custom gRPC paths and VLESS
encryption are supported through the Hiddify (x-ray, sing-box) core, in manual add, pencil edit and
imported configs. Newer Hiddify protocols (AmneziaWG, Juicity, TrustTunnel, Sudoku, Mieru,
ShadowQUIC, DNSTT, MasterDNS, GooseRelay, Soar, Call, Bond) have manual forms too.

**How is this different from Veloce for Android?**
Same developer, same Hiddify (x-ray, sing-box) and Aether cores and protocol coverage, but a Tauri/Rust desktop app with
System Proxy/TUN modes and per-process routing instead of Android's per-app VPN. Android:
[frank-vpl/Veloce](https://github.com/frank-vpl/Veloce).
