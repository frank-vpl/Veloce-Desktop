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
