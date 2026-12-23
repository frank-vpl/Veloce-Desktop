//! Core configuration building and validation.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as V};
use std::{
    net::{IpAddr, UdpSocket},
    path::Path,
};

#[derive(Clone, Deserialize, Serialize)]
pub struct Request {
    pub node: V,
    pub settings: V,
    // Set by the main process after it spawns the bundled Aether core:
    // the loopback SOCKS5 port sing-box should dial. Never sent by the
    // frontend; the elevated TUN helper only receives the finished
    // port, Aether itself always runs unelevated.
    #[serde(default)]
    pub aether_port: Option<u16>,
    // Psiphon "after-server" chain: loopback port of the extra mixed
    // inbound sing-box serves the embedded server outbound on, which
    // Psiphon then dials through (--upstream). Set by the main
    // process only, like aether_port.
    #[serde(default)]
    pub chain_port: Option<u16>,
}
pub fn lan() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v) if v.is_private() => Some(v.to_string()),
        _ => None,
    }
}
pub fn check(v: &V) -> Result<()> {
    match v {
        V::Object(obj) => {
            for (key, value) in obj {
                let k = key.to_lowercase().replace('-', "_");
                if k.ends_with("_path")
                    || k.ends_with("_directory")
                    || matches!(
                        k.as_str(),
                        "directory"
                            | "command"
                            | "executable"
                            | "file_descriptor"
                            | "system"
                            | "system_interface"
                            | "platform"
                            | "listen"
                            | "plugin_path"
                            | "external_ui"
                            | "output"
                            | "inbounds"
                            | "services"
                            | "experimental"
                            | "script"
                            | "environment"
                            | "include"
                            | "download_detour"
                            | "certificate_provider"
                    )
                    || (k == "plugin"
                        && !matches!(value.as_str(), Some("obfs-local" | "v2ray-plugin" | "")))
                {
                    return Err(format!("Unsupported profile field: {key}"));
                }
                check(value)?;
            }
        }
        V::Array(items) => {
            for item in items {
                check(item)?
            }
        }
        _ => (),
    }
    Ok(())
}
pub fn proxy_kind(kind: &str) -> bool {
    matches!(
        kind,
        "socks"
            | "http"
            | "shadowsocks"
            | "vless"
            | "vmess"
            | "trojan"
            | "ssh"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "shadowtls"
            | "snell"
            | "anytls"
            | "naive"
            | "tailcat"
            | "wireguard"
            | "tailscale"
            | "openconnect"
            | "openvpn-client"
            | "ikev2-client"
            | "sstp-client"
            | "masque-client"
            | "shadowquic"
            | "sudoku"
            | "mieru"
    )
}
pub fn endpoint_kind(kind: &str) -> bool {
    matches!(
        kind,
        "wireguard"
            | "tailscale"
            | "openconnect"
            | "openvpn-client"
            | "ikev2-client"
            | "sstp-client"
            | "masque-client"
    )
}
pub fn dns(raw: &str) -> Result<V> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(json!({"type":"udp","server":ip.to_string()}));
    }
    let url = url::Url::parse(raw).map_err(|_| "Invalid DNS")?;
    if !matches!(
        url.scheme(),
        "tls" | "https" | "tcp" | "udp" | "quic" | "h3"
    ) || url.username() != ""
        || url.password().is_some()
    {
        return Err("Invalid DNS".into());
    }
    let host = url
        .host_str()
        .ok_or("Missing DNS host")?
        .trim_matches(['[', ']']);
    let mut server = json!({"type":url.scheme(),"server":host});
    if let Some(port) = url.port() {
        server["server_port"] = json!(port)
    }
    if !url.path().is_empty() && url.path() != "/" && matches!(url.scheme(), "https" | "h3") {
        server["path"] = json!(url.path())
    }
    if host.parse::<IpAddr>().is_err() {
        server["domain_resolver"] = json!("v-bootstrap")
    }
    Ok(server)
}
pub fn number(s: &V, key: &str, min: u64, max: u64) -> Result<u64> {
    s[key]
        .as_u64()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(|| format!("{key} must be {min}–{max}"))
}
// The app-only auth_user_pass marker an imported `auth-user-pass`
// .ovpn carries (so the UI can ask for the username/password at
// connect time) must never reach the core, which knows no such
// field. Strip it here, and fail clearly instead of a core
// authentication error when the credentials are still missing.
fn openvpn_credentials(server: &mut V) -> Result<()> {
    let required = server
        .as_object_mut()
        .and_then(|o| o.remove("auth_user_pass"))
        .is_some_and(|v| v == json!(true));
    if required
        && (server["username"]
            .as_str()
            .is_none_or(|v| v.trim().is_empty())
            || server["password"].as_str().is_none_or(|v| v.is_empty()))
    {
        return Err("OpenVPN username and password are required".into());
    }
    Ok(())
}
pub fn build(
    req: &Request,
    root: &Path,
    port: u16,
    api: u16,
    secret: &str,
    probe: bool,
) -> Result<V> {
    let s = &req.settings;
    let n = &req.node;
    let tun = !probe && s["mode"] == "tun";
    let mut selected = n["raw"].clone();
    check(n)?;
    let kind = selected["type"]
        .as_str()
        .ok_or("Missing outbound")?
        .to_owned();
    // The protocol sing-box actually dials as v-selected; for a
    // Psiphon server-after profile that is the chained server.
    let mut selected_kind = kind.clone();
    let psiphon_mode = if kind == "psiphon" {
        crate::aether::psiphon_mode(n)
    } else {
        String::new()
    };
    if kind == "psiphon" {
        // Validate again here; the helper must not trust the request.
        let settings = crate::aether::PsiphonSettings::parse(n)?;
        let port = req
            .aether_port
            .filter(|p| *p != 0)
            .ok_or("Psiphon core is not running")?;
        let psiphon_socks = json!({
            "type": "socks",
            "tag": "v-psiphon",
            "server": "127.0.0.1",
            "server_port": port,
            "version": "5",
        });
        match settings.mode.as_str() {
            // Server after Psiphon: any sing-box server (outbound or
            // endpoint) dialed through the Psiphon SOCKS listener
            // (detour). Psiphon carries TCP, so UDP-based servers
            // may not work in this direction.
            "server-after" => {
                let mut server = crate::aether::psiphon_server(n);
                let server_kind = server["type"].as_str().unwrap_or("").to_owned();
                if !proxy_kind(&server_kind) {
                    return Err(
                        "Choose a server or paste its link or config for this Psiphon chain mode"
                            .into(),
                    );
                }
                check(&server)?;
                server["tag"] = json!("v-selected");
                server["detour"] = json!("v-psiphon");
                selected_kind = server_kind;
                selected = server;
                // Stashed for the outbound list below.
                selected["__psiphon_socks"] = psiphon_socks;
            }
            // Psiphon after server and the Aether/Psiphon modes serve
            // the finished chain on the SOCKS listener itself; the
            // embedded server is added as a chain outbound below.
            _ => {
                selected = psiphon_socks;
                selected["tag"] = json!("v-selected");
            }
        }
    } else if kind == "aether" {
        // Validate the profile again here: the helper/supervisor that
        // builds this config must not trust the request blindly.
        crate::aether::Settings::parse(n)?;
        let port = req
            .aether_port
            .filter(|p| *p != 0)
            .ok_or("Aether core is not running")?;
        selected = json!({
            "type": "socks",
            "tag": "v-selected",
            "server": "127.0.0.1",
            "server_port": port,
            "version": "5",
        });
    } else if !proxy_kind(&kind) {
        return Err("Unsupported proxy type".into());
    }
    selected["tag"] = json!("v-selected");
    // WireGuard .conf and OpenVPN .ovpn import store their DNS list
    // on the endpoint (sing-box endpoints have no DNS field). Consume
    // it here as the remote resolver and strip it before the core
    // sees it.
    let wg_dns = if matches!(selected_kind.as_str(), "wireguard" | "openvpn-client") {
        selected.as_object_mut().and_then(|o| o.remove("dns"))
    } else {
        None
    };
    // OpenConnect/OpenVPN/IKEv2 run inside the core as endpoints, so
    // there is no subprocess to loop through the TUN and no process
    // rule to add; the core dials their servers on the physical
    // interface like a WireGuard endpoint. Validate the fields the
    // core requires so a bad profile fails with a clear message
    // instead of a core startup error. Credentials and certificates
    // are only ever passed through this config, never logged.
    match selected_kind.as_str() {
        "openconnect" | "ikev2-client" => {
            if selected["server"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Missing server".into());
            }
        }
        "openvpn-client" => {
            let has_server = selected["server"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty());
            let has_servers = selected["servers"]
                .as_array()
                .is_some_and(|v| !v.is_empty());
            if !has_server && !has_servers {
                return Err("Missing server".into());
            }
            openvpn_credentials(&mut selected)?;
        }
        _ => {}
    }
    if selected_kind == "openvpn-client" && selected["mode"] != "static_key" {
        // The core rejects `cipher` in TLS mode; it is the negotiated
        // fallback there (data_ciphers_fallback).
        if let Some(cipher) = selected.as_object_mut().and_then(|o| o.remove("cipher")) {
            selected
                .as_object_mut()
                .unwrap()
                .entry("data_ciphers_fallback")
                .or_insert(cipher);
        }
    }
    if let Some(port) = selected.get("server_port") {
        if !port.as_u64().is_some_and(|v| (1..=65535).contains(&v)) {
            return Err("Invalid server port".into());
        }
    }
    if s["mux"] != "off"
        && matches!(
            selected_kind.as_str(),
            "shadowsocks" | "vless" | "vmess" | "trojan"
        )
    {
        selected["multiplex"] = json!({"enabled":true,"protocol":s["mux"],"max_streams":number(s,"streams",1,256)?,"padding":s["padding"]});
    }
    if s["fragment"] != "off" && selected["tls"]["enabled"] == true {
        let tls = &mut selected["tls"];
        tls["record_fragment"] = json!(s["fragment"] == "record");
        tls["fragment"] = json!(s["fragment"] == "segment");
        if s["fragment"] == "segment" {
            tls["fragment_fallback_delay"] =
                json!(format!("{}ms", number(s, "fragmentDelay", 1, 5000)?))
        }
    }
    let mut out = vec![json!({"type":"direct","tag":"v-direct"})];
    if let Some(socks) = selected
        .as_object_mut()
        .and_then(|o| o.remove("__psiphon_socks"))
    {
        out.push(socks);
    }
    let mut chain_server = None;
    if psiphon_mode == "after-server" {
        let mut server = crate::aether::psiphon_server(n);
        let server_kind = server["type"].as_str().unwrap_or("").to_owned();
        if !proxy_kind(&server_kind) {
            return Err(
                "Choose a server or paste its link or config for this Psiphon chain mode".into(),
            );
        }
        // Endpoint DNS/cipher handling mirrors the selected server.
        if matches!(server_kind.as_str(), "wireguard" | "openvpn-client") {
            if let Some(obj) = server.as_object_mut() {
                obj.remove("dns");
            }
        }
        if server_kind == "openvpn-client" {
            openvpn_credentials(&mut server)?;
        }
        if server_kind == "openvpn-client" && server["mode"] != "static_key" {
            if let Some(cipher) = server.as_object_mut().and_then(|o| o.remove("cipher")) {
                server
                    .as_object_mut()
                    .unwrap()
                    .entry("data_ciphers_fallback")
                    .or_insert(cipher);
            }
        }
        check(&server)?;
        server["tag"] = json!("v-chain");
        chain_server = Some(server);
    }
    let mut ep = vec![];
    if endpoint_kind(&selected_kind) {
        ep.push(selected)
    } else {
        out.push(selected)
    }
    if let Some(server) = chain_server {
        if endpoint_kind(server["type"].as_str().unwrap_or("")) {
            ep.push(server);
        } else {
            out.push(server);
        }
    }
    let mut ins =
        vec![json!({"type":"mixed","tag":"v-in","listen":"127.0.0.1","listen_port":port})];
    if psiphon_mode == "after-server" {
        let chain = req
            .chain_port
            .filter(|p| *p != 0)
            .ok_or("Psiphon chain inbound is not running")?;
        ins.push(
            json!({"type":"mixed","tag":"v-chain-in","listen":"127.0.0.1","listen_port":chain}),
        );
    }
    if tun {
        let addr = vec!["172.28.239.1/30", "fdfe:dcba:9876::1/126"];
        ins.push(json!({"type":"tun","tag":"v-tun","address":addr,"mtu":number(s,"mtu",1280,9000)?,"auto_route":true,"strict_route":true,"stack":s["stack"]}));
    }
    if !probe && s["share"] == true {
        let pass = s["password"].as_str().unwrap_or("");
        if !(12..=128).contains(&pass.chars().count()) {
            return Err("LAN password must contain 12–128 characters".into());
        }
        let lport = number(s, "lanPort", 1024, 65535)?;
        ins.push(json!({"type":"mixed","tag":"v-lan","listen":lan().ok_or("No private IPv4 address")?,"listen_port":lport,"users":[{"username":"veloce","password":pass}]}));
    }
    let bootstrap = s["bootstrap"]
        .as_str()
        .unwrap_or("")
        .parse::<IpAddr>()
        .map_err(|_| "Invalid bootstrap DNS")?;
    let mut remote = dns(s["dns"].as_str().unwrap_or(""))?;
    if let Some(list) = wg_dns {
        let servers = list
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 8)
            .ok_or("Invalid tunnel DNS")?;
        let mut parsed = Vec::new();
        for value in servers {
            parsed.push(
                value
                    .as_str()
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .ok_or("Invalid tunnel DNS")?,
            );
        }
        // The first Interface DNS becomes the remote resolver; it is
        // reached through the tunnel (detour below) unless the user
        // explicitly chose Direct DNS. Endpoint hostnames still resolve
        // via the bootstrap resolver, so tunnel-only DNS cannot deadlock.
        remote = json!({"type":"udp","server":parsed[0].to_string()});
    }
    remote["tag"] = json!("v-dns");
    if s["dnsDirect"] != true {
        remote["detour"] = json!("v-selected")
    }
    let mut servers = vec![
        json!({"type":"udp","tag":"v-bootstrap","server":bootstrap.to_string()}),
        remote,
    ];
    for (key, target) in [
        ("outbounds", &mut out),
        ("endpoints", &mut ep),
        ("dns", &mut servers),
    ] {
        if let Some(deps) = n["deps"][key].as_array() {
            for dep in deps {
                let t = dep["type"].as_str().unwrap_or("");
                if (key != "dns"
                    && !proxy_kind(t)
                    && !matches!(t, "direct" | "selector" | "urltest"))
                    || (key == "dns"
                        && !matches!(
                            t,
                            "tls" | "udp" | "tcp" | "https" | "h3" | "quic" | "local" | ""
                        ))
                {
                    return Err("Unsupported dependency".into());
                }
                if !dep["tag"].as_str().is_some_and(|x| !x.starts_with("v-")) {
                    return Err("Invalid dependency tag".into());
                }
                target.push(dep.clone());
            }
        }
    }
    let mut rules = vec![
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
    ];
    if psiphon_mode == "after-server" {
        // Psiphon's own dials arrive on the chain inbound and must
        // leave through the embedded server outbound, never back
        // through Psiphon itself.
        rules.insert(0, json!({"inbound":["v-chain-in"],"outbound":"v-chain"}));
    }
    if tun && (kind == "aether" || kind == "psiphon") {
        // Critical loop guard, before sniff/hijack-dns and every other
        // rule: Aether's own gateway traffic must leave directly, or
        // the TUN would capture it and feed it back into the tunnel
        // Aether itself provides.
        rules.insert(
            0,
            json!({"process_name":["aether","aether.exe","psiphon-tunnel-core","psiphon-tunnel-core.exe"],"outbound":"v-direct"}),
        );
    }
    let mut dr = vec![];
    let mut sets = vec![];
    if !probe {
        if s["bypassLan"] == true {
            rules.push(json!({"ip_is_private":true,"outbound":"v-direct"}))
        }
        let region = s["region"].as_str().unwrap_or("other");
        if s["regional"] != "off"
            && matches!(region, "ir" | "cn" | "ru" | "af" | "id" | "tr" | "br")
        {
            for (name, key) in [("geosite", "geoSite"), ("geoip", "geoIp")] {
                if s["regional"] == "auto" || s[key] == true {
                    let tag = format!("{name}-{region}");
                    if name == "geosite" {
                        dr.push(
                            json!({"domain_suffix":[format!(".{region}")],"server":"v-bootstrap"}),
                        );
                        rules.push(
                            json!({"domain_suffix":[format!(".{region}")],"outbound":"v-direct"}),
                        );

                        // Do not install duplicated country lists as direct routes.
                        if matches!(region, "af" | "br" | "tr" | "id") {
                            continue;
                        }
                        dr.push(json!({"rule_set":tag,"server":"v-bootstrap"}));
                    } else {
                        rules.push(json!({"action":"resolve"}))
                    }
                    let path = root.join("geo").join(format!("{tag}.srs"));
                    if !path.is_file() {
                        return Err(format!("Missing {tag}"));
                    }
                    sets.push(json!({"type":"local","tag":tag,"format":"binary","path":path}));
                    rules.push(json!({"rule_set":tag,"outbound":"v-direct"}));
                }
            }
        }
        if tun && s["apps"] != "all" {
            let list: Vec<&str> = s["processes"]
                .as_str()
                .unwrap_or("")
                .split([',', '\n'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if list.is_empty() {
                return Err("Specify at least one process name".into());
            }
            rules.push(
                json!({"process_name":list,"invert":s["apps"]=="only","outbound":"v-direct"}),
            );
        }
        if s["fakeDns"] == true && tun {
            servers.push(json!({"type":"fakeip","tag":"v-fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}));
            dr.push(json!({"query_type":["A","AAAA"],"server":"v-fake"}));
        }
    }
    let mut cfg = json!({
    "log":{"level":s["log"],"disabled":probe},
    "inbounds":ins,"outbounds":out,"endpoints":ep,
    "route":{"auto_detect_interface":tun,"rules":rules,"rule_set":sets,"default_domain_resolver":"v-bootstrap","final":"v-selected"},
    "dns":{"servers":servers,"rules":dr,"final":"v-dns","strategy":s["strategy"],"disable_cache":s["noCache"]},
    "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{api}"),"secret":secret}}
    });
    if (s["strategy"] == "ipv4_only" || s["strategy"] == "ipv6_only") && tun {
        // Keep the Aether process rule first so its gateway traffic
        // is never rejected by the IP-version guard either.
        let at = usize::from(tun && (kind == "aether" || kind == "psiphon"))
            + usize::from(psiphon_mode == "after-server");
        cfg["route"]["rules"].as_array_mut().unwrap().insert(
            at,
            json!({"ip_version":if s["strategy"]=="ipv4_only" {6}else{4},"action":"reject"}),
        );
    }
    Ok(cfg)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request {
        Request {
            settings: json!({"mode":"tun","dns":"https://dns.example/dns-query","stack":"mixed","bootstrap":"1.1.1.1","mtu":1500,"strategy":"prefer_ipv6","apps":"only","processes":"foo.exe, bar","regional":"custom","region":"ir","geoIp":true,"geoSite":false,"fakeDns":true,"mux":"off","fragment":"off","noCache":false,"log":"warn"}),
            node: json!({"raw":{"type":"socks","tag":"foo","server":"127.0.0.1","server_port":9889}}),
            aether_port: None,
            chain_port: None,
        }
    }
    #[test]
    fn strict_tunnel_and_selective_routing() {
        let r = request();
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(cfg["route"]["final"], "v-selected");
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["route"]["rule_set"][0]["tag"], "geoip-ir");
        assert_eq!(cfg["inbounds"][1]["strict_route"], true);
        assert_eq!(
            cfg["route"]["rules"].as_array().unwrap().last().unwrap()["invert"],
            true
        );
        assert_eq!(cfg["dns"]["servers"][1]["domain_resolver"], "v-bootstrap");
        if let Ok(path) = std::env::var("VELOCE_TEST_EXPORT") {
            std::fs::write(path, cfg.to_string()).unwrap();
        }
    }
    #[test]
    fn wireguard_dns_becomes_tunnel_resolver_and_is_stripped() {
        let mut r = request();
        r.node = json!({"endpoint":true,"raw":{"type":"wireguard","tag":"wg","address":["10.2.0.2/32"],"private_key":"x","dns":["10.2.0.1","1.1.1.1"],"peers":[{"address":"wg.example","port":51820,"public_key":"y","allowed_ips":["0.0.0.0/0"]}]}});
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let endpoint = &cfg["endpoints"][0];
        assert_eq!(endpoint["type"], "wireguard");
        assert!(endpoint.get("dns").is_none());
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "v-dns")
            .unwrap();
        assert_eq!(remote["server"], "10.2.0.1");
        assert_eq!(remote["detour"], "v-selected");
        r.node["raw"]["dns"] = json!(["not-an-ip"]);
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
    }
    #[test]
    fn aether_becomes_loopback_socks_with_tun_loop_guard() {
        let mut r = request();
        r.node = json!({"raw":{"type":"aether","tag":"Warp","aether":{"protocol":"masque","scan":"balanced"}}});
        // Without a running Aether core there is nothing to dial.
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        r.aether_port = Some(18199);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let selected = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "v-selected")
            .unwrap();
        assert_eq!(selected["type"], "socks");
        assert_eq!(selected["server"], "127.0.0.1");
        assert_eq!(selected["server_port"], 18199);
        // The process rule is first: before sniff and hijack-dns.
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0]["process_name"],
            json!([
                "aether",
                "aether.exe",
                "psiphon-tunnel-core",
                "psiphon-tunnel-core.exe"
            ])
        );
        assert_eq!(rules[0]["outbound"], "v-direct");
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["action"], "hijack-dns");
        // A probe never creates a TUN, so it needs no process rule.
        let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert!(probe["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("process_name").is_none()));
        // Invalid profile settings are rejected even with a port.
        r.node["raw"]["aether"]["protocol"] = json!("warp");
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
    }
    #[test]
    fn vpn_endpoints_pass_through_with_tunnel_dns() {
        for (kind, extra) in [
            (
                "openconnect",
                json!({"auth_group":"staff","flavor":"anyconnect"}),
            ),
            ("ikev2-client", json!({"remote_id":"vpn.example.com"})),
            (
                "openvpn-client",
                json!({"network":"udp","dns":["10.8.0.1"],"auth_user_pass":true,"tls":{"certificate":"ca"}}),
            ),
        ] {
            let mut r = request();
            let mut raw = json!({"type":kind,"tag":"vpn","server":"vpn.example.com","server_port":443,"username":"u","password":"p"});
            raw.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            r.node = json!({"endpoint":true,"raw":raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let endpoint = &cfg["endpoints"][0];
            assert_eq!(endpoint["type"], kind);
            assert_eq!(endpoint["tag"], "v-selected");
            assert!(endpoint.get("dns").is_none());
            // The app-only auth_user_pass marker never reaches the core.
            assert!(endpoint.get("auth_user_pass").is_none());
            if kind == "openvpn-client" {
                let remote = cfg["dns"]["servers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["tag"] == "v-dns")
                    .unwrap();
                assert_eq!(remote["server"], "10.8.0.1");
            }
            // An auth-user-pass profile without credentials is
            // rejected with a clear message, not a core auth failure.
            if kind == "openvpn-client" {
                r.node["raw"].as_object_mut().unwrap().remove("password");
                assert_eq!(
                    build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap_err(),
                    "OpenVPN username and password are required"
                );
                r.node["raw"]["password"] = json!("p");
            }
            // A missing server is rejected before the core starts.
            r.node["raw"].as_object_mut().unwrap().remove("server");
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn psiphon_chain_modes_build_expected_outbounds() {
        // Any sing-box protocol chains, not only VLESS: exercise a
        // Trojan outbound and a WireGuard endpoint as the server.
        for server in [
            json!({"type":"trojan","tag":"T","server":"t.example.com","server_port":443,"password":"secret"}),
            json!({"type":"wireguard","tag":"W","address":["10.0.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"w.example.com","port":51820,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["0.0.0.0/0"]}]}),
        ] {
            for mode in [
                "alone",
                "server-after",
                "after-server",
                "aether-after",
                "after-aether",
            ] {
                let mut r = request();
                r.node = json!({"raw":{"type":"psiphon","tag":"P","psiphon":{"mode":mode,"region":"DE","server":server,"aether":{"protocol":"masque"}}}});
                r.aether_port = Some(18231);
                r.chain_port = Some(18232);
                let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
                let outbounds = cfg["outbounds"].as_array().unwrap();
                let endpoints = cfg["endpoints"].as_array().unwrap();
                let selected = outbounds
                    .iter()
                    .chain(endpoints.iter())
                    .find(|o| o["tag"] == "v-selected")
                    .unwrap();
                match mode {
                    "server-after" => {
                        assert_eq!(selected["type"], server["type"]);
                        assert_eq!(selected["detour"], "v-psiphon");
                        assert!(outbounds
                            .iter()
                            .any(|o| o["tag"] == "v-psiphon" && o["server_port"] == 18231));
                    }
                    "after-server" => {
                        assert_eq!(selected["type"], "socks");
                        assert_eq!(selected["server_port"], 18231);
                        assert!(outbounds
                            .iter()
                            .chain(endpoints.iter())
                            .any(|o| o["tag"] == "v-chain" && o["type"] == server["type"]));
                        assert!(cfg["inbounds"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|i| i["tag"] == "v-chain-in" && i["listen_port"] == 18232));
                        assert!(cfg["route"]["rules"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|rule| rule["outbound"] == "v-chain"));
                    }
                    _ => {
                        assert_eq!(selected["type"], "socks");
                        assert_eq!(selected["server_port"], 18231);
                    }
                }
                // TUN loop guard covers both child processes, first rule.
                let rules = cfg["route"]["rules"].as_array().unwrap();
                assert_eq!(rules[0]["outbound"], "v-direct");
                assert!(rules[0]["process_name"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n == "psiphon-tunnel-core"));
            }
        }
    }
    #[test]
    fn probes_never_change_tun_or_enable_sharing() {
        let mut r = request();
        r.settings["share"] = json!(true);
        let cfg = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["route"]["rule_set"], json!([]));
        assert!(build(&r, Path::new("resources"), 2345, 3456, "secret", false).is_err());
    }
}
