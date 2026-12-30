# Profiles and Subscriptions

## Import formats

Press `Ctrl/Cmd+N` to open the import dialog. It starts with no type
chosen: pick one from the **Profile type** select box first, then the
form for that type appears. On the **Profiles** (sources) page the
button is only **New subscription**: tapping it offers **Local** (the
local-subscription creation flow below) or **External link**, which
opens the same Add profile dialog preset to the URL type. Veloce
Desktop accepts:

- **Subscription URL** — fetched and parsed; changing the URL keeps saved servers until refresh. A trailing `#label` fragment (as many providers append, e.g. `.../sub.txt#(Provider.t.me)`, or a bare `#`) is accepted and ignored — the fragment is never sent to the server and the stored URL is kept without it
- **Share links** — pasted links for the supported protocols
- **File** — one or more files, detected from their contents, never from the
  extension alone: WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`, `.txt`
  share links,
  sing-box JSON, Clash YAML/JSON, Base64 (including Base64-wrapped files) and
  SIP008. A QR image is decoded locally too
- **Text** — the same formats pasted; content sniffing decides
- **Local** — create a local subscription (below)
- **VPN** — manual WireGuard, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE
  and Tailscale forms, plus OpenVPN `.ovpn` file/paste import (below)
- **Manual form** — full inputs for 16 outbound and 7 endpoint types,
  including a dedicated WireGuard form and a **DNS** section for **Smart DNS**
  (normal DNS and DoH/DoH3/DoT/DoQ, with a masked credential path and IP
  verification note); its Protocol list has a **VPN**
  section with WireGuard first (then OpenConnect, OpenVPN, IKEv2,
  Tailscale, SSTP and MASQUE), like Add profile → VPN
- **Smart DNS (`dns://`)** — imported from subscription URLs, pasted text or
  files (including Base64-encoded subscriptions alongside proxy links); see
  [DNS](DNS.md#smart-dns-dns)
- **Aether** — Add profile → Aether: a named Cloudflare WARP profile with no server,
  link or config file (see below)
- **Psiphon** — Add profile → Psiphon: free Psiphon alone or chained with a
  server or Aether (see below)
- **Tor** — Add profile → Tor: Tor alone, Tor → server, server → Tor, or
  Aether (WARP) → Tor, with exit country and bridge lines (see below)

There is no separate WireGuard import button: the File tab (and pasted text)
auto-detects every format above. WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`
and SIP008 are converted locally. A `.conf` carrying any AmneziaWG key —
Jc/Jmin/Jmax, S1-S4, H1-H4 (single values or ranges), I1-I5,
HeaderProtectionKey (base64 or hex), ContentPaddingAddition, the 3.0 timers
and the 3.1 RandomTrailers/DisableCookies switches, in `[Interface]` or the
3.x `[Device]` section — imports as an AmneziaWG (`awg`) endpoint with every
obfuscation value kept (a `# Name = ...` comment names the server; a
PersistentKeepalive range uses its lower bound); a plain file stays
WireGuard. The manual AmneziaWG form now shows the full 3.1 field set,
including Keepalive Timeout, Max Handshake Attempts, Random Trailers and
Disable Cookies. share links, sing-box JSON and Clash use the
Hiddify (x-ray, sing-box) parser. The application rebuilds routing from the selected
node and its supported dependencies; it ignores supplied inbounds and provider
routing. No arbitrary commands or custom file paths are supported: script hooks
such as WireGuard `PostUp` or OpenVPN `up`/`plugin` are ignored and never
executed, and external certificate/key files referenced by a config are never
read — use inline blocks. Import limits: 4 MiB per file/feed, 3,000 servers total.

Servers are shown with their original name only: the core's own
trailing " § N" tag suffix is stripped and no number is added, so
servers that share one name inside a subscription (or local
subscription) show the identical name on import, refresh, merge
into a local subscription and load of stored data; ids, the
selection and favorites do not change. Opening the **Servers** list filters it
to the subscription (or local subscription/group) of the currently
selected config; switch the filter by hand any time after that, or
choose **All profiles**. With nothing selected it opens on all
profiles.

## Local subscriptions

A local subscription is a named group with no URL, for configs you add
yourself. Create one with Profiles → **New subscription** → **Local**
(or Add profile → Local; it can start empty), then add
configs into it one by one or as a list with the **+** button on its row in
Profiles, or by choosing it as the destination in the import dialog when
adding a local config (Text, File, VPN, Aether or Manual). If none exists
yet, the dialog offers to create one on the spot. Local subscriptions are
never refreshed from the network, and profiles saved before this feature
keep working unchanged as standalone profiles.

## WireGuard, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE and Tailscale

All seven run inside the bundled Hiddify (x-ray, sing-box) core as endpoints, on
Windows, Linux and macOS alike — there is no extra binary or subprocess, so
TUN mode needs no process loop guard for them; the core dials their servers
on the physical interface like any endpoint. Add profile → VPN offers:

- **WireGuard** — manual form: private key, address, DNS, MTU, peer public
  key, preshared key, endpoint host/port, AllowedIPs and keepalive. The
  `.conf` import (File/Text) produces the same profile.
- **OpenConnect** — server (host or gateway URL), flavor (AnyConnect,
  GlobalProtect, Fortinet, F5, Pulse, Juniper NC), username, password, auth
  group, session cookie, no-UDP and TLS options (CA/client certificate and
  key as inline PEM).
- **OpenVPN** — manual form (server, port, UDP/TCP, username, password,
  cipher, auth, TLS certificate/client certificate/key), or import a
  provider `.ovpn` file: `remote` (multiple remotes included), `proto`,
  inline `<ca>`/`<cert>`/`<key>`/`<tls-auth>`/`<tls-crypt>` blocks, inline
  `<auth-user-pass>` credentials, cipher/data-ciphers/auth, compression,
  MTU/fragment/MSS, ping/renegotiation timers and `dhcp-option DNS` are
  converted. A file with bare `auth-user-pass` and no inline credentials
  imports successfully as-is: type the username/password in the VPN tab,
  or leave them empty and Veloce asks for them at connect time, saves
  them with the profile, and keeps them editable from the pencil (Edit)
  form. Profiles imported before this was remembered (no credentials,
  no client certificate) prompt the same way.
  TAP (`dev tap`) profiles are rejected; use TUN. Static-key profiles are
  supported via inline `<secret>`.
- **IKEv2** — server, port, transport (UDP, UDP encapsulation, TCP),
  username/password (EAP-MSCHAPv2), pre-shared key, local/remote ID and
  inline CA/client certificate and key.
- **SSTP** — server, port (default 443), HTTP Host header, username,
  password, outer EAP identity, PPP auth methods, MPPE, MTU and TLS
  options (server name, CA/client certificate and key as inline PEM).
- **MASQUE** — a custom sing-box MASQUE (CONNECT-IP) server of your own,
  not Aether WARP: server, port (default 443), username, password, URI
  template path, HTTP version (1/2/3) with optional fallback disable,
  tunnel addresses, advertised routes, MTU and TLS options.
- **Tailscale** — joins a tailnet with an auth key (or the state saved
  from an earlier login): control URL (for Headscale), hostname,
  ephemeral, accept routes, exit node (with LAN access), advertised
  routes/exit node. State is app-managed under the Veloce data
  directory; an imported `state_directory` is never honored.

Credentials and certificates live in the encrypted profile vault with the
rest of the profile and are never logged. Connecting, cancelling (tap the
power button again), disconnecting and status work like every other
profile. None of WireGuard, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE,
Tailscale or Tor has a delay test in any mode (URL, TCP or ICMP) —
the VPN protocols are endpoints in the core, not urltest outbounds,
and testing them does not work — so their server rows have no Test
button, **Test all** skips them, and the probe refuses them
(including a Psiphon profile chained with one).

## Tor

Add profile → Tor creates a Tor profile. The official Tor daemon
(Tor 0.4.9.18 from the Tor Project expert bundle, pinned and
SHA-256-verified at build time) is bundled with Veloce and driven
by the Hiddify (x-ray, sing-box) core's `tor` outbound; its data directory
is app-managed under the Veloce data directory. In TUN mode the
tor/lyrebird processes are routed direct so they cannot loop into
the tunnel they feed. Modes (traffic order, exit last):

- **Tor alone** — free Tor with no server or config file; the first
  connection can take a while while Tor bootstraps.
- **Server after Tor** — Tor → your selected server (any protocol,
  picked from your profiles or pasted as a link/config). Use it when
  the server itself is filtered; Tor carries TCP, so UDP-based
  servers (WireGuard, Hysteria, TUIC, IKEv2) may not work here.
- **Tor after server** — your selected server → Tor. Use it when Tor
  itself is filtered.
- **Tor after Aether** — Aether (WARP) → Tor, so the exit is Tor's.
- **Aether after Tor** — Tor → Aether (WARP), so the exit is WARP's
  (MASQUE-family Aether dialing through Tor with `--upstream`;
  WireGuard/Gool classic cannot ride Tor).
- **Psiphon after Tor** — Tor → Psiphon, so the exit is Psiphon's.
  Use it when Psiphon itself is filtered. The Psiphon exit region is
  chosen in the Tor form.
- **Tor after Psiphon** — Psiphon → Tor, so the exit is Tor's. Use
  it when Tor itself is filtered.

An exit country can be requested (Automatic lets Tor choose), and
bridge lines can be pasted one per line. Bridges are optional —
if Tor is filtered on your network, free bridge lines are available
from the Tor Project's Telegram bot
[@GetBridgesBot](https://t.me/GetBridgesBot) (or the **Open @GetBridgesBot on Telegram** button in the Tor form), or fetched automatically in
the Tor profile from
[bridges.torproject.org](https://bridges.torproject.org/options)
(BridgeDB): choose the bridge type (plain/vanilla, obfs4 or WebTunnel —
the types BridgeDB offers), toggle **IPv6 bridges**, and press
**Fetch bridges**; fetched lines are validated, de-duplicated against
the lines already there, and added to the bridges field. BridgeDB
sometimes answers with a captcha instead of bridges, and Veloce never
bypasses it: in that case press **Open BridgeDB** (opens BridgeDB with
your chosen type and IPv6 setting), solve the captcha there, copy the
bridge lines, and press **Paste bridges from clipboard** — only valid,
new bridge lines are added. Manual pasting into the bridges field keeps
working as before, and snowflake/meek_lite lines (not offered by
BridgeDB) are manual-paste only. Supported: plain bridges plus
**obfs4, snowflake, meek_lite and webtunnel** pluggable transports,
which run through the bundled lyrebird binary (also from the
expert bundle, on Windows, Linux and macOS alike). Chaining is chosen only in the
profile form (Add profile → Tor, or its pencil); connecting never asks
about it, and the pencil edits or deletes (with confirmation) the profile.

## Editing servers

Every server row has a pencil button. It opens the full form for that
protocol — VLESS, WireGuard, OpenConnect, Aether and everything else —
prefilled with the current settings. Saving replaces the server in place:
its selection, favorite star and profile/local-subscription/subscription
assignment are preserved. The Name field always starts from the
config's own saved name, never the subscription or local-group name,
and a local subscription keeps its own name when one of its configs
is edited. Editing a server that came from a subscription
lasts until the next refresh replaces it. The edit dialog also has a
**Delete config** button: after a confirmation it removes that config
(and its profile too when it was the only one); the config behind the
live connection cannot be deleted until you disconnect.

## Aether (Cloudflare WARP)

An Aether profile needs nothing from a provider. Veloce bundles the
[Aether core](https://github.com/CluvexStudio/Aether) v2.5.0 (AGPL-3.0, unmodified,
SHA-256-verified at build time) and runs it as a separate, unelevated child process:
it registers a free WARP identity, scans for a reachable Cloudflare gateway, and
serves SOCKS5 on a random loopback port that sing-box then dials as the selected
outbound. The first connection can take a while — the status line says Aether is
scanning — and a thorough/ironclad scan on a filtered network can take minutes.

The form (Add profile → Aether, and the pencil button on the Aether server row to
edit it later with everything prefilled) covers: protocol — MASQUE (recommended),
WireGuard, Gool (WireGuard in MASQUE), Gool classic (WireGuard in WireGuard) or
MASQUE-in-MASQUE; gateway scan mode (turbo / balanced / thorough / verified /
ironclad); IP version; MASQUE transport HTTP/3 or HTTP/2; noize obfuscation profile;
ECH; ClientHello fragmentation; a manual peer (`ip:port`, or `outer,inner` for the
nested modes — empty scans automatically); exit location (`DE,SE` to allow only
those countries, `!IR` to block); NAT64 for Gool (`auto`, `off`, a country list, or
your own `/96` prefix); tunnel DNS resolvers; and WireGuard keepalive. Changes apply
on reconnect; editing the connected profile (or its chain partner) while
online reconnects automatically with the edit. Delay tests for Aether always run the URL test through the tunnel, since
there is no fixed server to ping.

The form also has two tools, like PattNG's Aether editor. **Scan endpoint** runs
the core with the form's current settings, lets it scan for and validate a
gateway, and fills the manual peer with the endpoint it selected — save the
profile to keep it, and later connections skip the scan. **Generate WARP keys**
registers fresh WARP identities (WireGuard/MASQUE keys, per protocol or all
five) through the core's `--register` run; registration happens in a scratch
folder and the new identity files replace the old ones only once it succeeds,
so a failed or cancelled run leaves the keys in use untouched. Both tools are
cancellable and refuse to run while an Aether session is connected. Connecting
itself is cancellable too: while a connection is in flight the power button
stays clickable, and tapping it again stops the attempt.

In TUN mode sing-box routes the `aether` process itself direct, before sniffing and
DNS hijack, so Aether's gateway traffic never loops into its own tunnel; in System
Proxy mode Aether starts before the proxy is set, with a cleaned proxy environment.
It is killed on disconnect, server switch and app exit (job object on Windows,
process group + watchdog on Linux/macOS). The WARP identity Aether registers is
stored in the app data directory (`aether/` beside the profile vault), so it
survives updates; use Generate WARP keys in the form to register fresh identities. Aether is not
affiliated with Cloudflare, and WARP use is subject to Cloudflare's terms.

## Psiphon and chaining

Veloce bundles the official Psiphon tunnel core
([psiphon-labs/psiphon-tunnel-core](https://github.com/psiphon-labs/psiphon-tunnel-core),
GPL-3.0, unmodified, taken from the SHA-256-verified Aether archive) and the
bundled Aether core runs it as its pluggable transport, serving SOCKS5 on a
loopback port that sing-box chains through its detour/chain inbound. Psiphon is
free and needs no server or config file; the **Exit region** select box
asks for an exit in a chosen country, or Automatic lets Psiphon choose.
The first connection can take a while — around a minute is normal.

Chaining is chosen **only in the Psiphon profile** (Add profile → Psiphon,
or the pencil on its row): pressing Connect never asks about Psiphon, it
dials the selected profile exactly as saved. In the profile you choose
Psiphon alone, or a config (every sing-box protocol, picked from your
servers or pasted as a link/config), Aether or Tor, plus a direction —

- **Server after Psiphon** (Psiphon → server): use when the server itself is
  filtered. Psiphon carries TCP, so UDP-based servers (WireGuard, Hysteria,
  TUIC, IKEv2) may not work in this direction.
- **Psiphon after server** (server → Psiphon): use when Psiphon itself is
  filtered.
- **Aether after Psiphon** (Psiphon → WARP, MASQUE over HTTP/2; WireGuard and
  Gool classic cannot ride Psiphon) and **Psiphon after Aether** (WARP →
  Psiphon).
- **Tor after Psiphon** (Psiphon → Tor, exit is Tor's; use when Tor
  itself is filtered) and **Psiphon after Tor** (Tor → Psiphon, exit
  is Psiphon's; use when Psiphon itself is filtered). The Tor exit
  country and bridge lines for these modes are set in the Psiphon
  form. A Psiphon profile chained with Tor has no delay test, like
  Tor itself.

There is no connect-time chaining dialog and no ask-on-connect setting;
to change a chain, edit the Psiphon profile from the pencil on its row.

## Universal chain (all protocols)

Every Manual, VPN, Aether, Psiphon and Tor profile form has a **Chain**
select, default **Alone (no chain)** — manual add starts alone. **After
partner** dials this profile through the partner (partner first, this
profile is the exit); **Before partner** dials the partner through this
profile (this first, the partner is the exit). The partner picker lists
**every** other profile: any generic outbound or VPN endpoint
protocol, Aether, Psiphon and Tor — including profiles that carry
their own chain. A chained partner is labeled
**alone hop (its own chain is not used)** and contributes exactly
one hop (its core alone, with its Psiphon region / Tor exit country
and bridges kept); its saved chain is neither used nor changed.
The chain stores the partner id (not a
copy), resolved at connect time, so editing the partner updates the chain;
if the partner is deleted, connecting fails with a
clear message instead of silently connecting alone. The server row shows
the chain partner. Editing the connected profile or its partner while
online reconnects with the edit.

Wiring: the exit hop is always the selected outbound; the first hop is a
detour target, except a child-core exit (Aether/Psiphon), which dials out
through the first hop served on a loopback chain inbound (the Aether
core's `--upstream` SOCKS5 support, TCP only — so Aether as the exit needs
MASQUE, Gool or MASQUE-in-MASQUE forced to HTTP/2, and WireGuard/Gool
classic are blocked in the form). Psiphon ↔ Aether runs inside the one
bundled core (the legacy internal modes above). Tor can be either hop,
including Aether after Tor and Tor after Psiphon/Aether/generic.

Honest limits: **Bond cannot chain** (it has no detour field); **two
Aether or two Psiphon profiles cannot chain together** (one bundled child
identity); chains are exactly two hops
with no cycles (a chained partner is used as a single alone hop, see
above); a partner carrying selector/urltest dependencies or its
own detour is not offered; and a Psiphon/Tor profile uses **either** its
built-in chain mode **or** the universal chain, not both — picking
one in the form visibly resets the other to Alone (the legacy
embedded modes keep working unchanged). Psiphon/Tor as the first hop carry
TCP, so UDP-based exit servers (WireGuard, Hysteria, TUIC, IKEv2) may not
work in that direction. Chained profiles are delay-tested through both
hops (URL test on the per-profile probe path); a chained endpoint/Tor hop
has no delay test, like the profile itself. In TUN mode the `aether` and `psiphon-tunnel-core`
processes are routed direct before sniff/DNS hijack so they cannot loop into
their own tunnel; both are killed on disconnect, switch and exit. Delay tests
for Psiphon always use the URL test.

## Protocols

| Category | Supported |
| --- | --- |
| Proxy outbounds | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat · Juicity · TrustTunnel · Sudoku · Mieru · ShadowQUIC · DNSTT · MasterDNS · GooseRelay · Soar · Call · Bond |
| VPN endpoints | WireGuard · AmneziaWG · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Bundled cores | Aether (Cloudflare WARP: MASQUE · WireGuard · Gool · Gool classic · MASQUE-in-MASQUE) · Psiphon tunnel core (free Psiphon, chainable with any config, Aether or Tor in either direction) |
| Transports | Raw (TCP) · WebSocket · HTTP · HTTPUpgrade · gRPC (custom path) · QUIC · XHTTP (Xray) · mKCP · XDrive · FinalMask · Multiplex (smux/yamux/h2mux/RMUX) · Shadowsocks obfs-local |
| Security | TLS · REALITY · uTLS fingerprinting · VLESS encryption (Xray) |
| Xray | XHTTP, FinalMask, mKCP, Raw, XDrive, custom gRPC paths and VLESS encryption for Xray-compatible servers, through the Hiddify (x-ray, sing-box) core |

Support for individual options depends on the Hiddify (x-ray, sing-box) core v6.2.1, the Aether core v2.5.0 and the host.

## Storage and sharing

Profiles are stored in an AES-GCM vault. By default the local key sits in the same data
directory; set a separate vault password in **Settings → Security** for Argon2id-based protection,
especially in portable mode, and keep a backup. Hiddify's parser requires a short-lived plaintext
input file on disk; a process crash can leave a temporary file. Only share exported links or QR
images privately — a subscription link contains its token, and other apps may read the clipboard.
