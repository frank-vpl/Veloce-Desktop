# Getting Started

## Install

Download a package for your platform from
[GitHub Releases](https://github.com/frank-vpl/Veloce-Desktop/releases) when a release is
published, and verify it against `SHA256SUMS.txt`. The full step-by-step guide for every
package — Windows setup (including the **Create desktop shortcut** checkbox) and portable
ZIP, Linux AppImage/.deb/.rpm/tar.gz, macOS .dmg/.zip and Gatekeeper — is in
[Installation](Installation.md).

| Platform | Package | Requirements |
| --- | --- | --- |
| Windows x64 | `Veloce-windows-setup.exe` or portable ZIP | WebView2 Runtime; build is unsigned |
| Linux x86_64 | DEB, RPM, AppImage or tar.gz | WebKitGTK 4.1, GTK 3; workflow targets Ubuntu 22.04 |
| macOS universal | DMG or ZIP (Intel + Apple Silicon) | macOS 11.0+; ad-hoc signed, not notarized |

Portable mode: a `portable.flag` beside the binary, `Veloce.portable` next to `Veloce.app`, or a
matching `.portable` file next to the AppImage selects a `Veloce-Data` folder. This applies to
Veloce data, not OS-managed WebView caches.

## First connection

1. Press `Ctrl/Cmd+N` and add your own trusted subscription, import share links or a file
   (WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`, `.txt`, sing-box JSON, Clash YAML, Base64 and SIP008 are
   detected from the contents), create a local subscription, or add a WireGuard/OpenConnect/
   OpenVPN/IKEv2/SSTP/MASQUE/Tailscale profile manually in the VPN tab, or a Tor profile. See [Profiles](Profiles.md).
2. Select a server. Optionally run a delay test from **Servers** — URL test (default, Warm unified delay like Android/Hiddify: the request runs twice on the same connection and only the second is reported; real request
   through the server), TCP or ICMP; the type is selectable in **Settings**. WireGuard,
   OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE, Tailscale and Tor have no delay test in any mode:
   their rows have no Test button and Test all skips them. Tests measure up to 32 servers at
   the same time by default ("Servers tested at once" in Settings → Real Delay takes
   1-32). Ordinary URL probes share a dedicated core prepared when the server list opens.
   After connecting, Overview shows the connected config's ping in the Latency metric
   when that config has a delay test; click it to measure again.
3. Choose the mode **before** connecting:
   - **VPN** (TUN, default) — captures traffic through a virtual interface and needs
     administrator permission (UAC, polkit or macOS authorization), asked once per app
     session: disconnecting or switching servers does not prompt again. Linux requires
     `/dev/net/tun` and `pkexec`. Approve only a build in a trusted directory.
   - **System Proxy** — sets WinINET (Windows), GNOME-compatible GSettings (Linux) or the
     active macOS network service. Programs that ignore system proxy settings are not covered.
     Disable existing PAC scripts first. A snapshot enables restoration on normal shutdown and
     next startup.
   - **Proxy** — only serves a local SOCKS5/HTTP mixed inbound on the custom proxy port
     (Settings → Service mode, default 10808, persisted and validated), for apps you point
     at `127.0.0.1:<port>` by hand; the OS proxy and TUN are untouched.
4. Press the power button. Changing servers while connected reconnects automatically.
   The active status means the local core and controller are ready; the tray (notification
   area / menu bar) and taskbar/window icon gain a colored dot for the service mode
   (green VPN/TUN, sky System Proxy, violet Proxy) while connected. Use a URL test to check the
   remote server. WebRTC/STUN goes through the selected server by default
   (**Settings → Network → WebRTC route**: Through proxy / Direct (bypass) / Block);
   in VPN (TUN) mode on Windows, Linux and macOS a firewall guard also blocks browser
   WebRTC that tries to bypass the tunnel.

## Honest limitations

- Strict routing applies while the TUN interface is up. There is **no persistent, system-wide
  firewall kill switch** after a core crash. Keeping the local proxy configured on failure affects
  proxy-aware apps only.
- Direct routes reveal your local network address to their destinations.
- Verify routing, leak behavior and DNS before relying on this build.

Network edits in Settings/Routing take effect on reconnect, except LAN/Wi-Fi sharing,
which can start/stop and be re-applied live while connected. Settings → Reset to default
(with confirmation) resets every setting without deleting servers, profiles or favorites
(the interface language is kept). While connected, the Home server card shows the exit
flag and city/country from ipwho.is (freeipapi.com fallback) through the tunnel/proxy:
first try 2 seconds after connecting, up to 5 tries, otherwise only the globe icon.
Once received it stays for that connection: switching tabs/pages, opening the
server list, or losing/regaining window focus never reloads it; only disconnect
or a server/profile switch (a new connection) resets it.
