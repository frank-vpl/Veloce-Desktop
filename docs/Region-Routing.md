# Region Routing

Region routing sends traffic for your own region directly, outside the tunnel, while everything
else goes through the selected server. It is **off by default**; choosing a region alone does not
enable it.

## Regions

Iran (`ir`), China (`cn`), Russia (`ru`), Afghanistan (`af`), Indonesia (`id`), Turkey (`tr`),
Brazil (`br`) and Other. The region is sent to the Hiddify core settings, which builds the DNS
and routing rules for it.

## Modes

| Mode | Behavior |
| --- | --- |
| Off | Everything goes through the selected server (except LAN bypass if enabled) |
| Automatic | Region domains and IPs go direct using the bundled rule sets |
| Custom | Same, but GeoSite (domains) and GeoIP (addresses) can be toggled independently |

## Bundled rule sets

Unlike the Android version, which downloads rule sets, the desktop packages **bundle** them from
[hiddify-geo](https://github.com/hiddify/hiddify-geo/tree/rule-set) (`country/`):

- GeoIP `.srs` for all seven regions: `ir`, `cn`, `ru`, `af`, `id`, `tr`, `br`
- GeoSite `.srs` for Iran, China and Russia

Afghanistan and Brazil had the same upstream GeoSite blob as Iran, and Indonesia and Turkey
shared one blob, so for those four regions only the country domain suffix is used for domain
bypass. Use the actual region and service name when reviewing connection settings.

Direct routes reveal your local network address to their destinations — that is the point of
region routing, but keep it in mind.

## Custom routing rules

Under **Routing → Custom routing rules** you can add your own ordered
rules. Each rule matches on domain suffixes, domain keywords, IP/CIDR
ranges, ports or port ranges (`8000:9000`) and process names, with an
optional TCP/UDP restriction, and decides **proxy**, **direct** or
**block**. Rules are checked top to bottom — the first enabled rule
that matches wins — and they apply **before** region routing, LAN
bypass and split tunneling. Rules can be enabled/disabled, edited,
deleted and reordered; they are persisted with the other settings.
Process-name rules apply in TUN (VPN) mode. Direct and block rules
reveal or drop traffic exactly as configured, so review them before
relying on them.

## WebRTC route

**Settings → Network → WebRTC route** decides where WebRTC traffic (browser calls, screen
sharing, peer-to-peer media) goes. It is persisted with the other settings and takes
effect on reconnect:

| Value | Behavior |
| --- | --- |
| Through proxy (default) | WebRTC/STUN goes through the selected server or chain |
| Direct (bypass) | WebRTC/STUN leaves outside the tunnel; destinations see your real IP |
| Block | WebRTC/STUN is rejected |

Matching uses the Hiddify (x-ray, sing-box) core's protocol sniffing: UDP flows sniffed as
`stun` or `dtls` (the protocols ICE and WebRTC media use), plus the well-known STUN/TURN
ports 3478, 5349, 19302 and 19305 over TCP and UDP for flows the sniffer cannot classify.
The WebRTC rules are evaluated before custom routing rules, LAN bypass, region routing and
split tunneling, so the chosen route wins over all of them; the TUN loop guard for the
bundled Aether/Psiphon/Tor child processes still comes first.

In VPN (TUN) mode on Windows, Linux and macOS, **Through proxy** and **Block** also
install a firewall guard in the elevated helper while connected: dynamic WFP filters on
Windows, an nftables table (iptables/ip6tables fallback) on Linux, and a pf anchor under
`com.apple` on macOS. The guard is removed on disconnect, server switch or app exit, and
on Linux/macOS a watchdog removes it if the helper itself dies. Browsers gather ICE
candidates per interface and bind a UDP socket to the physical adapter; that socket's
STUN can leave outside the TUN default route, so it never reaches the core and no route
rule can see it — that is how a leak test could still show the real public IP. The guard
blocks outbound UDP (all ports, so ICE media to arbitrary peer ports is covered) and TCP
to the STUN/TURN ports, except traffic from the TUN or loopback addresses, the bundled
Veloce/Aether/Psiphon/Tor/lyrebird processes, DHCP, and — with LAN bypass on — private
remote addresses. On Linux/macOS the core and Tor run as root in the helper and are
exempt by user, while Aether/Psiphon (started before the TUN from the unelevated app) are
exempt by the local source ports of their already-open sockets. If the guard cannot be
installed, the connect fails closed with a clear error instead of leaking. STUN from the
TUN candidate still enters the core and follows the route above; with Tor or a TCP-only
server it fails closed instead of leaking. **Direct** installs no guard. Local host
candidates (private LAN or TUN addresses) can still be enumerated by the browser; the
guard stops the public address from leaking, it does not hide local candidates.

Honest limits:

- Outside VPN (TUN) mode, the setting applies to traffic that **reaches Veloce**:
  in Proxy mode only apps pointed at the local SOCKS5/HTTP inbound; in System Proxy mode
  only apps that honor the OS proxy — a browser or app that ignores the system proxy
  sends WebRTC outside Veloce and cannot be covered by any of the three values. Use VPN
  (TUN) mode for the firewall guard.
- In **Through proxy** mode the selected server/chain must support UDP. With a TCP-only
  server or a Tor profile, WebRTC fails instead of leaking outside the tunnel; choose
  Direct or Block, or a UDP-capable server, if calls must work.
- DTLS is also used by a few non-WebRTC applications; those flows follow the same route.
  TURN over TLS on other ports, and WebRTC media to arbitrary peer ports that the sniffer
  cannot classify as STUN/DTLS, follow the normal routing rules.
