<div align="center">

<img src="public/veloce.svg" width="96" alt="Veloce logo" />

# Privacy Policy

**What Veloce Desktop stores, and what it never sends.**

[Back to Veloce Desktop](README.md) · [Security Policy](SECURITY.md) · [Documentation](docs/README.md)

</div>

---

## Short version

Veloce Desktop has **no accounts, no analytics and no tracking**. Your profiles stay on your
computer. Network activity, including exit lookup and optional checks, is described below.

## Stored on your device

- Subscriptions, servers and settings in an AES-GCM encrypted vault in the app data directory
  (or `Veloce-Data` in portable mode). Optional Argon2id vault password.
- A local event log of user operations. It does not record packets and does not forward raw core
  logs.
- A system-proxy snapshot, so your previous proxy settings can be restored.
- App-managed Tor and Tailscale state directories under the data directory.
- OS-managed WebView caches, outside Veloce's data folder.

## Network traffic the app itself makes

- Fetching subscription URLs you add, and connecting to servers you select.
- Delay tests: URL tests send a real request through each tested server; TCP/ICMP contact the
  server directly.
- Optional update check against the `frank-vpl/Veloce-Desktop` GitHub release tag (off by
  default; manual check in Settings). It opens the official release page; it does not
  auto-install.
- LAN/Wi-Fi sharing, only if you enable it: a local proxy (mixed/SOCKS5/HTTP, optional
  username/password) on your trusted LAN. Connections to it are not encrypted by Veloce.
- Exit location while connected: once per connection, the app asks ipwho.is (falling
  back to freeipapi.com) through the tunnel/proxy which country/city your exit IP is
  in, to show the flag on the Home card; the result is kept for that connection and
  is not re-asked on tab switches or window focus changes. The same responses provide approximate coordinates. GPS Settings offers an explicit retry if they are missing. Those services see the exit IP, like any site you visit through the tunnel.
- Tor, Psiphon and Aether profiles contact their respective networks when you connect
  with them; Tailscale contacts your coordination server.

## GPS Spoofing

The switch is off by default. While enabled with a valid VPN exit, the local NMEA stream is readable by other processes on this computer. An optional Linux GeoClue socket can feed the system location service when separately configured. The local browser check reads location only on request, may display a real position if emulation fails, and does not transmit the sample. Sites you grant permission can read location. The temporary browser may make its own network requests and cache browsing data on disk. A forced exit can leave temporary files behind. Veloce does not store coordinates in the vault or forward the check result to its own server. Selecting **Open Google Maps** in the temporary window requests Google Maps. The link includes neither the check result nor a referrer. The site can request its own location permission. See [GPS and cleanup](docs/GPS-Spoofing.md).

The **Google sign-in** and **Maps in default browser** controls open fixed Google HTTPS pages through the system URL handler only on a click. Veloce does not pass credentials, cookies, redirect URLs or coordinates. The regular browser uses its own account, network settings and location permissions. Permitting location there may reveal your real position.

## Caveats

- Your VPN server operator can see your traffic metadata like with any VPN client — choose
  providers you trust.
- Region routing and direct routes reveal your local network address to those destinations.
- Exported links/QR images contain credentials; share them only privately. Other apps may read
  the clipboard.
- Hiddify's parser uses a short-lived plaintext temp file; a crash can leave it on disk.

Questions: Telegram [@h3dev](https://t.me/h3dev) or
[h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com).
