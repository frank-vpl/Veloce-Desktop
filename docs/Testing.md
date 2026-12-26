# Testing

## Automated checks

```sh
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo build --manifest-path src-tauri/Cargo.toml --release --features custom-protocol --locked
python3 scripts/smoke.py src-tauri/target/release/veloce
```

The smoke test creates a short-lived loopback HTTP target, checks the authenticated controller
and requests HTTP 204 through the local proxy. It needs a regular network namespace. CI runs the
interface tests, Rust format check and Rust tests on every build, and the smoke test on Linux.

## Manual checklist

- Import a subscription, share links, a QR image and files of every format
  (WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`, `.txt`, sing-box JSON, Clash YAML, Base64, SIP008),
  including a file whose extension lies about its contents
- On Profiles, the button reads only **New subscription**; **Local** opens
  the local-subscription creation flow and **External link** opens Add
  profile preset to the URL type, in every interface language
- Create a local subscription, add configs into it one by one and as a list,
  and add a local config choosing it (or a new one) as the destination
- Add WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and
  Tailscale profiles with the manual forms (the Manual Protocol list's
  VPN section starts with WireGuard, like Add profile → VPN); connect,
  cancel while connecting, disconnect; check none of the eight has a
  Test button in any delay mode and Test all skips them
- Add Juicity, TrustTunnel, Sudoku, Mieru, ShadowQUIC, DNSTT, MasterDNS,
  GooseRelay, Soar, Call and Bond profiles manually and by import; edit
  each with the pencil and check unknown fields survive. Add a VLESS
  Xray server with XHTTP (host/path/mode/xmux), FinalMask, mKCP, Raw,
  XDrive, a custom gRPC path, RMUX multiplex and VLESS encryption;
  check the delay test for Bond/Call/DNSTT/MasterDNS/GooseRelay/Soar
  always uses the URL test
- Add Tor profiles in all four modes (alone, Tor → server, server →
  Tor, Aether → Tor) with exit country and a bridge line; edit and
  delete one with the pencil; check connecting never asks about
  chaining and no Tor row has a Test button in any delay mode
  (Test all skips Tor)
- Edit a VLESS and a WireGuard server with the pencil; check the selection,
  favorite and group survive, and the new settings connect
- Run URL, TCP and ICMP tests, single and all; stop a batch mid-run
- Connect in VPN (TUN, default), System Proxy and Proxy mode (custom
  proxy port); switch servers while connected; reset settings to
  default and check servers/profiles survive
- Region routing Off / Automatic / Custom with GeoSite and GeoIP toggles
- Per-process Exclude/Only in TUN mode; custom routing rules
  (domain/IP/port/process → proxy/direct/block, order, enable/disable)
  before region routing
- LAN/Wi-Fi sharing: mixed/SOCKS5/HTTP, custom port, bind choice,
  optional auth, copy link/QR, live start/stop and status
- Exit flag/city on the Home card after connecting — including over
  Tor, first try 2 seconds after connecting, up to 5 tries (and
  globe-only when the lookup fails); disconnect/switch clears
  stale results
- Vault password set/remove; portable mode; autostart; tray; update check
- Every interface language, including RTL Persian and Arabic

## Release checklist

1. Dispatch **Veloce desktop** with the version and publish **disabled**; verify all eight
   packages and `SHA256SUMS.txt` (no source ZIP asset — GitHub provides tag archives).
2. Install each package on a clean machine/VM for its platform.
3. Only then dispatch again with publish enabled. Existing tags are never overwritten.
