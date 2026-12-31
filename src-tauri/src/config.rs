/*!
 * Core configuration building and validation.
 *
 * Turns the frontend's selected node plus settings into the sing-box
 * (Hiddify) configuration the worker runs: routing, DNS, TUN and
 * system-proxy inbounds, and the chained Aether/Psiphon/Tor outbounds.
 * Everything arriving from the webview is re-validated here; the
 * frontend's own checks are only for fast feedback.
 */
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
    /*
     * Universal chain partner, resolved by id in the frontend and
     * sent beside the selected node (node.chain says alone/after/
     * before). Re-validated here like everything else; absent or
     * alone means the profile connects by itself.
     */
    #[serde(default, rename = "chainNode")]
    pub chain_node: Option<V>,
    /*
     * Set by the main process after it spawns the bundled Aether core:
     * the loopback SOCKS5 port sing-box should dial. Never sent by the
     * frontend; the elevated TUN helper only receives the finished
     * port, Aether itself always runs unelevated.
     */
    #[serde(default)]
    pub aether_port: Option<u16>,
    /*
     * Psiphon "after-server" chain: loopback port of the extra mixed
     * inbound sing-box serves the embedded server outbound on, which
     * Psiphon then dials through (--upstream). Set by the main
     * process only, like aether_port.
     */
    #[serde(default)]
    pub chain_port: Option<u16>,
    /*
     * App data directory, set by the main process only: Tor and
     * Tailscale state lives under it (the resources directory the
     * core runs from may be read-only). Never sent by the frontend.
     */
    #[serde(default)]
    pub data_dir: Option<String>,
}
impl Request {
    /*
     * Accept the chain partner wherever the frontend put it: the
     * contract is chainNode beside node, but 0.3.23/0.3.24 sent it
     * inside node, which silently broke every universal chain.
     * Move an inside-node partner out so both shapes work.
     */
    pub fn normalize(&mut self) {
        if self.chain_node.is_none() {
            if let Some(obj) = self.node.as_object_mut() {
                if let Some(partner) = obj.remove("chainNode") {
                    if partner.is_object() {
                        self.chain_node = Some(partner);
                    }
                }
            }
        }
    }
}
/// This machine's private LAN address, if it has one.
pub fn lan() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v) if v.is_private() => Some(v.to_string()),
        _ => None,
    }
}
/// Reject config keys that could point the core at local files.
pub fn check(v: &V) -> Result<()> {
    match v {
        V::Object(obj) => {
            #[cfg(all(windows, target_arch = "x86"))]
            if obj.get("type").and_then(V::as_str) == Some("naive") {
                return Err("NaiveProxy requires a Cronet-enabled build.".into());
            }
            for (key, value) in obj {
                let k = key.to_lowercase().replace('-', "_");
                if k.ends_with("_path")
                    || (k.ends_with("_directory")
                        && !matches!(k.as_str(), "state_directory" | "data_directory"))
                    || matches!(
                        k.as_str(),
                        "directory"
                            | "command"
                            | "executable"
                            | "file_descriptor"
                            | "system"
                            | "system_interface"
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
                    // `platform` is the Call outbound's service
                    // field; anywhere else it stays rejected.
                    || (k == "platform"
                        && obj.get("type").and_then(V::as_str) != Some("call"))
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
pub use crate::smartdns::is_smart_dns;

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
            | "tor"
            | "shadowquic"
            | "sudoku"
            | "mieru"
            | "juicity"
            | "trusttunnel"
            | "dnstt"
            | "masterdns"
            | "gooserelay"
            | "soar"
            | "call"
            | "bond"
            | "awg"
    )
}
pub fn endpoint_kind(kind: &str) -> bool {
    matches!(
        kind,
        "wireguard"
            | "awg"
            | "tailscale"
            | "openconnect"
            | "openvpn-client"
            | "ikev2-client"
            | "sstp-client"
            | "masque-client"
    )
}
/// Parse and validate one DNS server setting into a sing-box server.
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
/*
 * The app-only auth_user_pass marker an imported `auth-user-pass`
 * .ovpn carries (so the UI can ask for the username/password at
 * connect time) must never reach the core, which knows no such
 * field. Strip it here, and fail clearly instead of a core
 * authentication error when the credentials are still missing.
 */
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

pub fn is_tor_profile(node: &V) -> bool {
    node["raw"]["type"] == "tor" && node["raw"]["tor"].is_object()
}
pub fn tor_mode(node: &V) -> String {
    match node["raw"]["tor"]["mode"].as_str().unwrap_or("alone") {
        mode @ ("alone" | "server-after" | "tor-after" | "tor-aether" | "aether-after"
        | "psiphon-after" | "tor-after-psiphon") => mode.to_owned(),
        _ => "alone".to_owned(),
    }
}
fn state_name(raw: &V, fallback: &str) -> String {
    /*
     * Deterministic per-profile state directory name: sanitized tag
     * plus a short hash of the profile, so two profiles that share
     * a name never share Tor/Tailscale state.
     */
    let tag = raw["tag"].as_str().unwrap_or(fallback);
    let clean: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let clean = clean.trim_matches('-');
    let mut hash = 2166136261u32;
    for byte in raw.to_string().bytes() {
        hash = (hash ^ byte as u32).wrapping_mul(16777619);
    }
    format!(
        "{}-{:08x}",
        if clean.is_empty() { fallback } else { clean },
        hash
    )
}
fn state_dir(req: &Request, kind: &str, raw: &V) -> String {
    let name = state_name(raw, kind);
    match &req.data_dir {
        Some(base) if !base.is_empty() => Path::new(base)
            .join(kind)
            .join(name)
            .to_string_lossy()
            .into_owned(),
        _ => format!("{kind}/{name}"),
    }
}
/*
 * Validate a Tor profile and build its sing-box tor outbound.
 * Bridges go through extra_args so several lines keep their order;
 * the exit country is a torrc option. Aether/Psiphon after Tor run
 * as child cores dialing through Tor via --upstream (built-in
 * modes, like the universal chain), and obfs4/snowflake pluggable
 * transports run through the bundled lyrebird.
 */
pub fn tor_dir(root: &Path) -> std::path::PathBuf {
    // macOS ships both arches side by side; elsewhere one tree.
    #[cfg(target_os = "macos")]
    {
        root.join(if cfg!(target_arch = "aarch64") {
            "tor-arm64"
        } else {
            "tor-x86_64"
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        root.join("tor")
    }
}
pub fn tor_executable(root: &Path) -> std::path::PathBuf {
    /*
     * Windows execs the GUI-subsystem veloce-tor launcher instead
     * of tor.exe itself: the core worker has no console to inherit
     * (it is the GUI Veloce.exe), so exec'ing the console tor.exe
     * directly made Windows open a visible Tor console window.
     * The launcher starts the real tor.exe beside itself with
     * CREATE_NO_WINDOW; see tor-launcher/src/main.rs.
     */
    tor_dir(root).join(if cfg!(windows) {
        "veloce-tor.exe"
    } else {
        "tor"
    })
}
fn tor_outbound(
    req: &Request,
    root: &Path,
    node: &V,
    tag: &str,
    detour: Option<&str>,
) -> Result<V> {
    let t = &node["raw"]["tor"];
    let mode = tor_mode(node);
    if t["mode"].as_str().is_some_and(|m| m != mode) {
        return Err("Invalid Tor mode".into());
    }
    let country = t["exitCountry"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_uppercase();
    if !country.is_empty()
        && !(country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err("Invalid Tor exit country".into());
    }
    let bridges: Vec<&str> = t["bridges"]
        .as_str()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    for bridge in &bridges {
        let has_addr = bridge.split_whitespace().any(|part| {
            part.rsplit_once(':').is_some_and(|(_, port)| {
                !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
            })
        });
        if bridge.chars().any(|c| c.is_control()) || !has_addr {
            return Err("Invalid Tor bridge line".into());
        }
    }
    /*
     * The desktop core library execs a tor binary despite the
     * with_embedded_tor tag, so Veloce bundles the official Tor
     * daemon (expert bundle) and points the outbound at it. A
     * missing bundle fails clearly instead of a core exec error.
     */
    let executable = tor_executable(root);
    if root.is_dir() && !executable.is_file() {
        return Err(
            "Bundled Tor executable was not found. Reinstall Veloce or rebuild with scripts/core.py."
                .into(),
        );
    }
    let mut out = json!({
        "type": "tor",
        "tag": tag,
        "executable_path": executable.to_string_lossy(),
        "data_directory": state_dir(req, "tor", &node["raw"]),
    });
    if let Some(detour) = detour {
        out["detour"] = json!(detour);
    }
    if !bridges.is_empty() {
        let mut args = vec![json!("--UseBridges"), json!("1")];
        // Pluggable transports (obfs4/snowflake/meek_lite/webtunnel)
        // run through the bundled lyrebird binary.
        let lyrebird = tor_dir(root)
            .join("pluggable_transports")
            .join(if cfg!(windows) {
                "lyrebird.exe"
            } else {
                "lyrebird"
            });
        let mut transports: Vec<&str> = vec![];
        for bridge in &bridges {
            if let Some(transport) = bridge.split_whitespace().next() {
                if matches!(transport, "obfs4" | "snowflake" | "meek_lite" | "webtunnel")
                    && !transports.contains(&transport)
                {
                    transports.push(transport);
                }
            }
        }
        for transport in transports {
            args.push(json!("--ClientTransportPlugin"));
            args.push(json!(format!(
                "{transport} exec {}",
                lyrebird.to_string_lossy()
            )));
        }
        for bridge in bridges {
            args.push(json!("--Bridge"));
            args.push(json!(bridge));
        }
        out["extra_args"] = json!(args);
    }
    let mut torrc = json!({});
    if !country.is_empty() {
        torrc["ExitNodes"] = json!(format!("{{{country}}}"));
        torrc["StrictNodes"] = json!("1");
    }
    // Bundled geoip data so ExitNodes country selection works
    // without a system Tor installation.
    let geoip = tor_dir(root).join("geoip");
    if geoip.is_file() {
        torrc["GeoIPFile"] = json!(geoip.to_string_lossy());
    }
    let geoip6 = tor_dir(root).join("geoip6");
    if geoip6.is_file() {
        torrc["GeoIPv6File"] = json!(geoip6.to_string_lossy());
    }
    if torrc.as_object().is_some_and(|o| !o.is_empty()) {
        out["torrc"] = torrc;
    }
    let _ = mode;
    Ok(out)
}
fn cidr_ok(value: &str) -> bool {
    let (ip, prefix) = match value.trim().split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (value.trim(), None),
    };
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => prefix
            .parse::<u32>()
            .is_ok_and(|bits| bits <= if addr.is_ipv6() { 128 } else { 32 }),
    }
}
fn cidr_of(value: &str) -> String {
    let value = value.trim();
    if value.contains('/') {
        value.to_owned()
    } else if value.contains(':') {
        format!("{value}/128")
    } else {
        format!("{value}/32")
    }
}
fn csv(value: &V) -> Vec<String> {
    value
        .as_str()
        .unwrap_or("")
        .split([',', '\n'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}
// User routing rules, evaluated top to bottom before region
// routing. Re-validated here; the helper must not trust settings.
fn custom_rules(s: &V) -> Result<Vec<V>> {
    let Some(list) = s["customRules"].as_array() else {
        return Ok(vec![]);
    };
    if list.len() > 200 {
        return Err("Too many routing rules".into());
    }
    let mut rules = Vec::new();
    for rule in list {
        if rule["enabled"] == false {
            continue;
        }
        let action = rule["action"].as_str().unwrap_or("proxy");
        if !matches!(action, "proxy" | "direct" | "block") {
            return Err("Invalid routing rule action".into());
        }
        let network = rule["network"].as_str().unwrap_or("");
        if !matches!(network, "" | "tcp" | "udp") {
            return Err("Invalid routing rule network".into());
        }
        let suffixes = csv(&rule["domainSuffixes"]);
        let keywords = csv(&rule["domainKeywords"]);
        let cidrs = csv(&rule["ipCidrs"]);
        let ports = csv(&rule["ports"]);
        let processes = csv(&rule["processNames"]);
        if suffixes.is_empty()
            && keywords.is_empty()
            && cidrs.is_empty()
            && ports.is_empty()
            && processes.is_empty()
        {
            return Err("Add at least one condition to the rule".into());
        }
        for domain in suffixes.iter().chain(keywords.iter()) {
            if domain.chars().any(char::is_whitespace) || domain.contains("://") {
                return Err("Invalid domain in routing rule".into());
            }
        }
        for cidr in &cidrs {
            if !cidr_ok(cidr) {
                return Err("Invalid IP or CIDR in routing rule".into());
            }
        }
        let mut port_list = Vec::new();
        let mut ranges = Vec::new();
        for port in &ports {
            let parts: Vec<&str> = port.split([':', '-']).map(str::trim).collect();
            let numbers: Vec<u32> = parts
                .iter()
                .filter_map(|part| part.parse::<u32>().ok())
                .collect();
            if parts.len() > 2
                || numbers.len() != parts.len()
                || numbers.iter().any(|n| !(1..=65535).contains(n))
                || (numbers.len() == 2 && numbers[0] > numbers[1])
            {
                return Err("Invalid port in routing rule".into());
            }
            if numbers.len() == 2 {
                ranges.push(format!("{}:{}", numbers[0], numbers[1]));
            } else {
                port_list.push(numbers[0]);
            }
        }
        let mut out = json!({});
        if !suffixes.is_empty() {
            out["domain_suffix"] = json!(suffixes
                .iter()
                .map(|v| v.trim_start_matches('.').to_lowercase())
                .collect::<Vec<_>>());
        }
        if !keywords.is_empty() {
            out["domain_keyword"] = json!(keywords
                .iter()
                .map(|v| v.to_lowercase())
                .collect::<Vec<_>>());
        }
        if !cidrs.is_empty() {
            out["ip_cidr"] = json!(cidrs.iter().map(|v| cidr_of(v)).collect::<Vec<_>>());
        }
        if !port_list.is_empty() {
            out["port"] = json!(port_list);
        }
        if !ranges.is_empty() {
            out["port_range"] = json!(ranges);
        }
        if !processes.is_empty() {
            out["process_name"] = json!(processes);
        }
        if !network.is_empty() {
            out["network"] = json!([network]);
        }
        if action == "block" {
            out["action"] = json!("reject");
        } else {
            out["outbound"] = json!(if action == "direct" {
                "v-direct"
            } else {
                "v-selected"
            });
        }
        rules.push(out);
    }
    Ok(rules)
}
// Endpoint validation shared by the selected server and a chained
// partner (Psiphon/Tor): clear messages instead of core errors.
fn validate_endpoint(selected: &mut V, kind: &str) -> Result<()> {
    match kind {
        "openconnect" | "ikev2-client" | "sstp-client" | "masque-client" => {
            let server = selected["server"].as_str().unwrap_or("");
            if server.trim().is_empty()
                || (matches!(kind, "sstp-client" | "masque-client")
                    && server.chars().any(char::is_whitespace))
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
            openvpn_credentials(selected)?;
        }
        _ => {}
    }
    if kind == "sstp-client" {
        let methods = match &selected["auth_methods"] {
            V::Array(items) => items
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_lowercase())
                .collect::<Vec<_>>(),
            V::String(one) => vec![one.to_lowercase()],
            _ => vec![],
        };
        if methods.iter().any(|m| {
            !matches!(
                m.as_str(),
                "mschapv2"
                    | "mschap"
                    | "chap"
                    | "pap"
                    | "eap-mschapv2"
                    | "eap-md5"
                    | "eap-tls"
                    | "peap"
            )
        }) {
            return Err("Invalid SSTP authentication method".into());
        }
    }
    if kind == "masque-client" {
        if let Some(version) = selected.get("version") {
            if !matches!(version.as_u64(), Some(1..=3)) {
                return Err("Invalid MASQUE HTTP version".into());
            }
        }
        if let Some(path) = selected["path"].as_str() {
            if !path.trim().is_empty() && !path.trim().starts_with('/') {
                return Err("Invalid MASQUE path".into());
            }
        }
        for key in ["address", "advertise_routes"] {
            let list = match &selected[key] {
                V::Array(items) => items.clone(),
                V::String(one) => vec![json!(one)],
                _ => vec![],
            };
            if list
                .iter()
                .any(|v| v.as_str().is_none_or(|text| !cidr_ok(text)))
            {
                return Err("Invalid MASQUE address or route".into());
            }
        }
    }
    if matches!(kind, "sstp-client" | "masque-client") {
        if let Some(mtu) = selected.get("mtu") {
            if !mtu.as_u64().is_some_and(|v| (576..=9000).contains(&v)) {
                return Err("Invalid MTU".into());
            }
        }
        // TLS is the transport itself for both endpoints.
        if selected["tls"].is_object() {
            selected["tls"]["enabled"] = json!(true);
        } else {
            selected["tls"] = json!({"enabled": true});
        }
    }
    // Newer Hiddify outbounds/endpoints: clear required-field
    // errors here instead of a core startup failure. The core
    // still validates every option value itself.
    match kind {
        "awg" => {
            if selected["private_key"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["public_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["address"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["peers"][0]["port"].as_u64().is_none()
            {
                return Err("Invalid AmneziaWG endpoint".into());
            }
        }
        "juicity" | "trusttunnel" | "sudoku" | "shadowquic" => {
            if selected["server"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Missing server".into());
            }
        }
        "mieru" => {
            if selected["server"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["portBindings"]
                    .as_array()
                    .is_none_or(|v| v.is_empty())
            {
                return Err("Mieru needs a server and port bindings".into());
            }
        }
        "dnstt" => {
            if selected["domain"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["pubkey"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
                || selected["resolvers"]
                    .as_array()
                    .is_none_or(|v| v.is_empty())
            {
                return Err("DNSTT needs a domain, public key and resolver".into());
            }
        }
        "masterdns" => {
            let domains_ok = selected["domains"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
                || selected["domains"]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty());
            let resolvers_ok = selected["resolvers"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
                || selected["resolvers"]
                    .as_str()
                    .is_some_and(|v| !v.trim().is_empty());
            if !domains_ok
                || !resolvers_ok
                || selected["key"].as_str().is_none_or(|v| v.trim().is_empty())
            {
                return Err("MasterDNS needs a domain, key and resolver".into());
            }
        }
        "gooserelay" => {
            if selected["script_keys"]
                .as_array()
                .is_none_or(|v| v.is_empty())
                || selected["tunnel_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
            {
                return Err("GooseRelay needs script keys and a tunnel key".into());
            }
        }
        "soar" => {
            if selected["domain"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
                || selected["public_key"]
                    .as_str()
                    .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Soar needs a domain and public key".into());
            }
        }
        "call" => {
            if !matches!(
                selected["platform"].as_str(),
                Some("vk" | "telemost" | "dion" | "wbstream" | "bitrix")
            ) || selected["join_link"]
                .as_str()
                .is_none_or(|v| v.trim().is_empty())
            {
                return Err("Call needs a platform and a join link".into());
            }
        }
        "bond" => {
            let legs = selected["outbounds"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if legs.len() < 2 {
                return Err("Bond needs at least two legs".into());
            }
            for key in ["download_ratio", "upload_ratio"] {
                let total: u64 = legs
                    .iter()
                    .map(|leg| leg[key].as_u64().unwrap_or(0) * leg["count"].as_u64().unwrap_or(1))
                    .sum();
                if total != 100 {
                    return Err("Bond ratios must add up to 100".into());
                }
            }
            for leg in &legs {
                let leg_kind = leg["outbound"]["type"].as_str().unwrap_or("");
                if !proxy_kind(leg_kind)
                    || matches!(leg_kind, "bond" | "tor" | "aether" | "psiphon" | "smartdns")
                {
                    return Err("Bond legs must be supported server outbounds".into());
                }
                check(&leg["outbound"])?;
            }
        }
        _ => {}
    }
    if kind == "tailscale" {
        if selected["auth_key"]
            .as_str()
            .is_some_and(|v| v.chars().any(char::is_whitespace))
        {
            return Err("Invalid Tailscale auth key".into());
        }
        let control = selected["control_url"].as_str().unwrap_or("").trim();
        if !control.is_empty()
            && (!(control.starts_with("https://") || control.starts_with("http://"))
                || control.chars().any(char::is_whitespace))
        {
            return Err("Invalid Tailscale control URL".into());
        }
        for key in ["hostname", "exit_node"] {
            if selected[key]
                .as_str()
                .is_some_and(|v| v.chars().any(char::is_whitespace))
            {
                return Err("Invalid Tailscale hostname or exit node".into());
            }
        }
        let routes = match &selected["advertise_routes"] {
            V::Array(items) => items.clone(),
            V::String(one) => vec![json!(one)],
            _ => vec![],
        };
        if routes
            .iter()
            .any(|v| v.as_str().is_none_or(|text| !cidr_ok(text)))
        {
            return Err("Invalid Tailscale advertised route".into());
        }
    }
    Ok(())
}

/*
 * ---- Universal chain ----
 * node.chain {mode, partnerId} plus the resolved partner in
 * req.chain_node. "after" = partner -> this (this exits),
 * "before" = this -> partner (partner exits). The exit hop is
 * always v-selected; the first hop is v-chain. When the exit is
 * a child core (Aether/Psiphon) it dials out through the first
 * hop: sing-box serves v-chain on the v-chain-in inbound and the
 * child is started after the core with --upstream pointing at
 * it (Aether 2.5.0 supports --upstream for WARP; TCP only, so
 * MASQUE-family protocols forced to HTTP/2). Otherwise the exit
 * outbound/endpoint simply detours through v-chain. Psiphon <->
 * Aether runs as the legacy single-process internal modes.
 * Bond (no detour), two Aether and two Psiphon profiles (one
 * child identity), a partner with its own chain/deps/detour and
 * combining with a built-in Psiphon/Tor chain mode are rejected.
 */
pub struct ChainInfo {
    pub mode: String,
    pub partner: V,
    pub first_kind: String,
    pub exit_kind: String,
    pub synthetic: Option<V>,
}
pub fn chain_mode(node: &V) -> String {
    match node["chain"]["mode"].as_str().unwrap_or("alone") {
        mode @ ("after" | "before") => mode.to_owned(),
        _ => "alone".to_owned(),
    }
}
fn node_kind(node: &V) -> String {
    node["raw"]["type"].as_str().unwrap_or("").to_owned()
}
fn internal_alone(node: &V) -> bool {
    match node_kind(node).as_str() {
        "psiphon" => crate::aether::psiphon_mode(node) == "alone",
        "tor" if is_tor_profile(node) => tor_mode(node) == "alone",
        _ => true,
    }
}
/*
 * The partner as a single alone hop: its own universal chain and
 * Psiphon/Tor built-in mode are set aside (region, exit country
 * and bridges kept), so a chained partner contributes exactly one
 * hop and its saved profile is never modified.
 */
pub fn alone_partner(mut node: V) -> V {
    node["chain"] = json!({"mode": "alone", "partnerId": "", "partnerName": ""});
    match node_kind(&node).as_str() {
        "psiphon" if node["raw"]["psiphon"].is_object() => {
            node["raw"]["psiphon"]["mode"] = json!("alone");
        }
        "tor" if node["raw"]["tor"].is_object() => {
            node["raw"]["tor"]["mode"] = json!("alone");
        }
        _ => {}
    }
    node
}
fn has_deps(node: &V) -> bool {
    node["deps"].as_object().is_some_and(|deps| {
        deps.values()
            .any(|items| items.as_array().is_some_and(|a| !a.is_empty()))
    })
}
pub fn chain_info(req: &Request) -> Result<Option<ChainInfo>> {
    let mode = chain_mode(&req.node);
    if mode == "alone" {
        return Ok(None);
    }
    let partner = req.chain_node.clone().ok_or(
        "The chain partner no longer exists. Pick another partner or set the chain to Alone.",
    )?;
    let partner_id = req.node["chain"]["partnerId"].as_str().unwrap_or("");
    if !partner_id.is_empty() && partner["id"].as_str() != Some(partner_id) {
        return Err(
            "The chain partner no longer exists. Pick another partner or set the chain to Alone."
                .into(),
        );
    }
    if partner["id"] == req.node["id"] && req.node["id"].is_string() {
        return Err("A profile cannot chain with itself".into());
    }
    let self_kind = node_kind(&req.node);
    let partner_kind = node_kind(&partner);
    if is_smart_dns(&req.node) || is_smart_dns(&partner) {
        return Err("Smart DNS cannot be chained".into());
    }
    for kind in [&self_kind, &partner_kind] {
        if kind == "bond" {
            return Err("Bond cannot be chained: it has no detour field".into());
        }
        if !proxy_kind(kind) && !matches!(kind.as_str(), "aether" | "psiphon") {
            return Err("This partner cannot be chained".into());
        }
    }
    if !req.node["raw"]["detour"].is_null() && req.node["raw"]["detour"] != "" {
        return Err("This profile already has its own detour".into());
    }
    if !partner["raw"]["detour"].is_null() && partner["raw"]["detour"] != "" {
        return Err("This partner cannot be chained".into());
    }
    if has_deps(&partner) {
        return Err("This partner cannot be chained".into());
    }
    /*
     * A partner carrying its own chain is used as a single alone
     * hop: the frontend sends it already normalized, and this
     * normalizes again so no caller can chain further than two
     * hops or overwrite the partner's saved mode.
     */
    let partner = alone_partner(partner);
    if !internal_alone(&req.node) {
        return Err("Use either the built-in chain mode or the universal chain, not both".into());
    }
    if self_kind == partner_kind && matches!(self_kind.as_str(), "aether" | "psiphon") {
        return Err(if self_kind == "aether" {
            "Two Aether profiles cannot chain together".into()
        } else {
            "Two Psiphon profiles cannot chain together".into()
        });
    }
    let (first_kind, exit_kind) = if mode == "after" {
        (partner_kind.clone(), self_kind.clone())
    } else {
        (self_kind.clone(), partner_kind.clone())
    };
    if exit_kind == "aether" {
        let exit_node = if mode == "after" { &req.node } else { &partner };
        let settings = crate::aether::Settings::parse(exit_node)?;
        if matches!(settings.protocol.as_str(), "wg" | "gool-classic") {
            return Err("Aether after another hop needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride an upstream proxy".into());
        }
    }
    /*
     * Psiphon <-> Aether: one bundled core process drives both
     * (legacy aether-after / after-aether), so synthesize that
     * profile from the two alone profiles instead of spawning
     * two children over one identity directory.
     */
    let synthetic = if matches!(
        (self_kind.as_str(), partner_kind.as_str()),
        ("psiphon", "aether") | ("aether", "psiphon")
    ) {
        let (psiphon_node, aether_node) = if self_kind == "psiphon" {
            (&req.node, &partner)
        } else {
            (&partner, &req.node)
        };
        crate::aether::Settings::parse(aether_node)?;
        crate::aether::PsiphonSettings::parse(psiphon_node)?;
        Some(json!({"raw": {
            "type": "psiphon",
            "tag": psiphon_node["raw"]["tag"],
            "psiphon": {
                "mode": if first_kind == "psiphon" { "aether-after" } else { "after-aether" },
                "region": psiphon_node["raw"]["psiphon"]["region"],
                "serverLink": "",
                "server": null,
                "aether": aether_node["raw"]["aether"],
            },
        }}))
    } else {
        None
    };
    Ok(Some(ChainInfo {
        mode,
        partner,
        first_kind,
        exit_kind,
        synthetic,
    }))
}
/// The child-core hop of a universal chain, if any: (kind, node, is-exit).
pub fn chain_child(req: &Request, info: &ChainInfo) -> Option<(String, V, bool)> {
    if info.synthetic.is_some() {
        return None;
    }
    let (first, exit) = if info.mode == "after" {
        (&info.partner, &req.node)
    } else {
        (&req.node, &info.partner)
    };
    if matches!(info.exit_kind.as_str(), "aether" | "psiphon") {
        Some((info.exit_kind.clone(), exit.clone(), true))
    } else if matches!(info.first_kind.as_str(), "aether" | "psiphon") {
        Some((info.first_kind.clone(), first.clone(), false))
    } else {
        None
    }
}
/*
 * Materialize one universal-chain hop as a sing-box outbound or
 * endpoint. Returns the object, its kind and the WireGuard/
 * OpenVPN DNS list when this hop is the exit (the tunnel
 * resolver); a first hop's DNS list is stripped and dropped.
 */
fn chain_hop(
    req: &Request,
    root: &Path,
    node: &V,
    tag: &str,
    detour: Option<&str>,
    exit: bool,
) -> Result<(V, String, Option<V>)> {
    let kind = node_kind(node);
    check(node)?;
    match kind.as_str() {
        "aether" | "psiphon" => {
            if kind == "aether" {
                crate::aether::Settings::parse(node)?;
            } else {
                crate::aether::PsiphonSettings::parse(node)?;
            }
            let port = req
                .aether_port
                .filter(|p| *p != 0)
                .ok_or(if kind == "aether" {
                    "Aether core is not running"
                } else {
                    "Psiphon core is not running"
                })?;
            Ok((
                json!({
                    "type": "socks",
                    "tag": tag,
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                }),
                kind,
                None,
            ))
        }
        "tor" if is_tor_profile(node) => {
            Ok((tor_outbound(req, root, node, tag, detour)?, kind, None))
        }
        _ => {
            if !proxy_kind(&kind) {
                return Err("This partner cannot be chained".into());
            }
            let mut hop = node["raw"].clone();
            if kind == "tailscale" {
                hop["state_directory"] = json!(state_dir(req, "tailscale", &node["raw"]));
            }
            if kind == "tor" {
                // Plain imported tor outbound: bundled executable
                // and app-managed data dir, like the selected hop.
                hop["executable_path"] = json!(tor_executable(root).to_string_lossy());
                hop["data_directory"] = json!(state_dir(req, "tor", &node["raw"]));
                if let Some(obj) = hop.as_object_mut() {
                    obj.remove("tor_id");
                }
            }
            let wg_dns = if matches!(kind.as_str(), "wireguard" | "awg" | "openvpn-client") {
                hop.as_object_mut().and_then(|o| o.remove("dns"))
            } else {
                None
            };
            if kind == "openvpn-client" {
                openvpn_credentials(&mut hop)?;
            }
            validate_endpoint(&mut hop, &kind)?;
            if kind == "openvpn-client" && hop["mode"] != "static_key" {
                if let Some(cipher) = hop.as_object_mut().and_then(|o| o.remove("cipher")) {
                    hop.as_object_mut()
                        .unwrap()
                        .entry("data_ciphers_fallback")
                        .or_insert(cipher);
                }
            }
            if let Some(port) = hop.get("server_port") {
                if !port.as_u64().is_some_and(|v| (1..=65535).contains(&v)) {
                    return Err("Invalid server port".into());
                }
            }
            hop["tag"] = json!(tag);
            if let Some(detour) = detour {
                hop["detour"] = json!(detour);
            }
            Ok((hop, kind, if exit { wg_dns } else { None }))
        }
    }
}
/// Build the full sing-box configuration for one connection or probe.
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
    if is_smart_dns(n) {
        return crate::smartdns::build_config(req, api, secret);
    }
    let kind = selected["type"]
        .as_str()
        .ok_or("Missing outbound")?
        .to_owned();
    // The protocol sing-box actually dials as v-selected; for a
    // Psiphon server-after profile that is the chained server.
    let mut selected_kind = kind.clone();
    let mut extra_out: Vec<V> = vec![];
    let mut extra_ep: Vec<V> = vec![];
    /*
     * Universal chain (node.chain + resolved partner): when set,
     * it replaces the legacy selected-kind handling below; the
     * exit hop becomes v-selected and the first hop v-chain.
     */
    let chain = chain_info(req)?;
    let mut chain_inbound = false;
    let mut chain_wg_dns: Option<V> = None;
    let psiphon_mode = if kind == "psiphon" && chain.is_none() {
        crate::aether::psiphon_mode(n)
    } else {
        String::new()
    };
    if let Some(info) = &chain {
        if info.synthetic.is_some() {
            // Psiphon <-> Aether inside the one bundled core: the
            // finished chain is served on its SOCKS listener.
            let port = req
                .aether_port
                .filter(|p| *p != 0)
                .ok_or("Psiphon core is not running")?;
            selected = json!({
                "type": "socks",
                "tag": "v-selected",
                "server": "127.0.0.1",
                "server_port": port,
                "version": "5",
            });
            selected_kind = info.exit_kind.clone();
        } else {
            let (first, exit) = if info.mode == "after" {
                (&info.partner, n)
            } else {
                (n, &info.partner)
            };
            let exit_child = matches!(info.exit_kind.as_str(), "aether" | "psiphon");
            /*
             * Child exit: it dials through the first hop via the
             * chain inbound (--upstream), so v-selected carries no
             * detour. Every other exit detours through v-chain.
             */
            let (exit_hop, exit_kind, wg_dns) = chain_hop(
                req,
                root,
                exit,
                "v-selected",
                if exit_child { None } else { Some("v-chain") },
                true,
            )?;
            let (first_hop, first_kind, _) = chain_hop(req, root, first, "v-chain", None, false)?;
            selected = exit_hop;
            selected_kind = exit_kind;
            chain_wg_dns = wg_dns;
            chain_inbound = exit_child;
            if endpoint_kind(&first_kind) {
                extra_ep.push(first_hop);
            } else {
                extra_out.push(first_hop);
            }
        }
    } else if kind == "psiphon" {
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
            /*
             * Server after Psiphon: any sing-box server (outbound or
             * endpoint) dialed through the Psiphon SOCKS listener
             * (detour). Psiphon carries TCP, so UDP-based servers
             * may not work in this direction.
             */
            "server-after" => {
                let mut server = crate::aether::psiphon_server(n);
                let server_kind = server["type"].as_str().unwrap_or("").to_owned();
                if !proxy_kind(&server_kind) || matches!(server_kind.as_str(), "tor" | "bond") {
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
            /*
             * Tor after Psiphon: the Tor outbound detours through
             * the Psiphon SOCKS listener, so Tor is the exit. The
             * Tor hop settings are embedded in the Psiphon profile.
             */
            "tor-after" => {
                let tor_node = json!({"raw": {
                    "type": "tor",
                    "tag": n["raw"]["tag"],
                    "tor": {
                        "mode": "alone",
                        "exitCountry": n["raw"]["psiphon"]["torExitCountry"],
                        "bridges": n["raw"]["psiphon"]["torBridges"],
                    },
                }});
                selected = tor_outbound(req, root, &tor_node, "v-selected", Some("v-psiphon"))?;
                selected_kind = "tor".to_owned();
                selected["__psiphon_socks"] = psiphon_socks;
            }
            /*
             * Psiphon after server/Tor and the Aether/Psiphon modes
             * serve the finished chain on the SOCKS listener itself;
             * the embedded server (or Tor) is added as the v-chain
             * outbound below and Psiphon dials through it.
             */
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
    } else if is_tor_profile(n) {
        // Tor embedded in the core; the partner (server or Aether)
        // is embedded in the profile like Psiphon's chain server.
        let mode = tor_mode(n);
        let partner = |req: &Request| -> Result<(V, String)> {
            let mut server = n["raw"]["tor"]["server"].clone();
            let server_kind = server["type"].as_str().unwrap_or("").to_owned();
            if !proxy_kind(&server_kind)
                || matches!(server_kind.as_str(), "tor" | "aether" | "psiphon" | "bond")
            {
                return Err("Choose the other hop for this Tor chain".into());
            }
            check(&server)?;
            if matches!(server_kind.as_str(), "wireguard" | "awg" | "openvpn-client") {
                if let Some(obj) = server.as_object_mut() {
                    // Server-after keeps the WireGuard/AmneziaWG/OpenVPN DNS
                    // for the tunnel resolver below.
                    if mode != "server-after" {
                        obj.remove("dns");
                    }
                }
            }
            validate_endpoint(&mut server, &server_kind)?;
            if server_kind == "openvpn-client" && server["mode"] != "static_key" {
                if let Some(cipher) = server.as_object_mut().and_then(|o| o.remove("cipher")) {
                    server
                        .as_object_mut()
                        .unwrap()
                        .entry("data_ciphers_fallback")
                        .or_insert(cipher);
                }
            }
            if server_kind == "tailscale" {
                server["state_directory"] = json!(state_dir(req, "tailscale", &server));
            }
            if let Some(port) = server.get("server_port") {
                if !port.as_u64().is_some_and(|v| (1..=65535).contains(&v)) {
                    return Err("Invalid server port".into());
                }
            }
            Ok((server, server_kind))
        };
        match mode.as_str() {
            "server-after" => {
                let (mut server, server_kind) = partner(req)?;
                server["tag"] = json!("v-selected");
                server["detour"] = json!("v-tor");
                selected_kind = server_kind;
                selected = server;
                extra_out.push(tor_outbound(req, root, n, "v-tor", None)?);
            }
            "tor-after" => {
                let (mut server, server_kind) = partner(req)?;
                server["tag"] = json!("v-chain");
                if endpoint_kind(&server_kind) {
                    extra_ep.push(server);
                } else {
                    extra_out.push(server);
                }
                selected = tor_outbound(req, root, n, "v-selected", Some("v-chain"))?;
                selected_kind = "tor".to_owned();
            }
            "tor-after-psiphon" => {
                // Psiphon first, Tor exit: Psiphon runs as the
                // usual child process and Tor dials through its
                // SOCKS listener.
                let synthetic = json!({"raw": {
                    "type": "psiphon",
                    "tag": n["raw"]["tag"],
                    "psiphon": {"mode": "alone", "region": n["raw"]["tor"]["psiphonRegion"]},
                }});
                crate::aether::PsiphonSettings::parse(&synthetic)?;
                let port = req
                    .aether_port
                    .filter(|p| *p != 0)
                    .ok_or("Psiphon core is not running")?;
                extra_out.push(json!({
                    "type": "socks",
                    "tag": "v-psiphon",
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                }));
                selected = tor_outbound(req, root, n, "v-selected", Some("v-psiphon"))?;
                selected_kind = "tor".to_owned();
            }
            "psiphon-after" | "aether-after" => {
                /*
                 * Tor first, Psiphon/Aether exit: the child core
                 * dials out through Tor, served on the chain
                 * inbound (--upstream), exactly like a universal
                 * chain child exit. v-selected is the child's SOCKS
                 * listener with no detour; Tor is v-chain.
                 */
                if mode == "psiphon-after" {
                    let synthetic = json!({"raw": {
                        "type": "psiphon",
                        "tag": n["raw"]["tag"],
                        "psiphon": {"mode": "alone", "region": n["raw"]["tor"]["psiphonRegion"]},
                    }});
                    crate::aether::PsiphonSettings::parse(&synthetic)?;
                } else {
                    let synthetic =
                        json!({"raw": {"type": "aether", "aether": n["raw"]["tor"]["aether"]}});
                    let settings = crate::aether::Settings::parse(&synthetic)?;
                    if matches!(settings.protocol.as_str(), "wg" | "gool-classic") {
                        return Err("Aether after another hop needs MASQUE, Gool or MASQUE-in-MASQUE; WireGuard cannot ride an upstream proxy".into());
                    }
                }
                let port =
                    req.aether_port
                        .filter(|p| *p != 0)
                        .ok_or(if mode == "psiphon-after" {
                            "Psiphon core is not running"
                        } else {
                            "Aether core is not running"
                        })?;
                selected = json!({
                    "type": "socks",
                    "tag": "v-selected",
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                });
                selected_kind = if mode == "psiphon-after" {
                    "psiphon".to_owned()
                } else {
                    "aether".to_owned()
                };
                extra_out.push(tor_outbound(req, root, n, "v-chain", None)?);
                chain_inbound = true;
            }
            "tor-aether" => {
                // Aether (WARP) first, Tor exit: Aether runs as the
                // usual child process and Tor dials through it.
                let synthetic =
                    json!({"raw": {"type": "aether", "aether": n["raw"]["tor"]["aether"]}});
                crate::aether::Settings::parse(&synthetic)?;
                let port = req
                    .aether_port
                    .filter(|p| *p != 0)
                    .ok_or("Aether core is not running")?;
                extra_out.push(json!({
                    "type": "socks",
                    "tag": "v-aether",
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                }));
                selected = tor_outbound(req, root, n, "v-selected", Some("v-aether"))?;
                selected_kind = "tor".to_owned();
            }
            _ => {
                selected = tor_outbound(req, root, n, "v-selected", None)?;
                selected_kind = "tor".to_owned();
            }
        }
    } else if !proxy_kind(&kind) {
        return Err("Unsupported proxy type".into());
    }
    selected["tag"] = json!("v-selected");
    if chain.is_none() && selected_kind == "tailscale" {
        /*
         * App-managed state: an imported state_directory is never
         * honored, so a profile cannot point the core at arbitrary
         * paths.
         */
        selected["state_directory"] = json!(state_dir(req, "tailscale", &n["raw"]));
    }
    if chain.is_none() && kind == "tor" && !is_tor_profile(n) {
        /*
         * A plain imported tor outbound: same bundled executable
         * and app-managed data dir; an imported executable_path is
         * never honored.
         */
        selected["executable_path"] = json!(tor_executable(root).to_string_lossy());
        selected["data_directory"] = json!(state_dir(req, "tor", &n["raw"]));
        if let Some(obj) = selected.as_object_mut() {
            obj.remove("tor_id");
        }
    }
    /*
     * WireGuard/AmneziaWG .conf and OpenVPN .ovpn import store their
     * DNS list
     * on the endpoint (sing-box endpoints have no DNS field). Consume
     * it here as the remote resolver and strip it before the core
     * sees it.
     */
    let wg_dns = if chain.is_some() {
        chain_wg_dns
    } else if matches!(
        selected_kind.as_str(),
        "wireguard" | "awg" | "openvpn-client"
    ) {
        selected.as_object_mut().and_then(|o| o.remove("dns"))
    } else {
        None
    };
    /*
     * OpenConnect/OpenVPN/IKEv2 run inside the core as endpoints, so
     * there is no subprocess to loop through the TUN and no process
     * rule to add; the core dials their servers on the physical
     * interface like a WireGuard endpoint. Validate the fields the
     * core requires so a bad profile fails with a clear message
     * instead of a core startup error. Credentials and certificates
     * are only ever passed through this config, never logged.
     */
    validate_endpoint(&mut selected, &selected_kind)?;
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
    if s["mux"] != "off" && !matches!(s["mux"].as_str(), Some("smux" | "yamux" | "h2mux" | "rmux"))
    {
        return Err("Invalid multiplex protocol".into());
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
    // Reuse the proven bootstrap resolver when no dedicated Direct DNS
    // is requested (and always in probes). The extra resolver and
    // outbound override exist only when that live feature is enabled.
    let direct_dns = !probe && s["dnsDirect"] == true;
    let direct_tag = if direct_dns {
        "v-direct-dns"
    } else {
        "v-bootstrap"
    };
    let mut out = vec![if direct_dns {
        json!({"type":"direct","tag":"v-direct","domain_resolver":direct_tag})
    } else {
        json!({"type":"direct","tag":"v-direct"})
    }];
    if let Some(socks) = selected
        .as_object_mut()
        .and_then(|o| o.remove("__psiphon_socks"))
    {
        out.push(socks);
    }
    let mut chain_server = None;
    if psiphon_mode == "after-tor" {
        // Tor first, Psiphon exit: Tor is the v-chain outbound the
        // chain inbound serves to the Psiphon child (--upstream).
        let tor_node = json!({"raw": {
            "type": "tor",
            "tag": n["raw"]["tag"],
            "tor": {
                "mode": "alone",
                "exitCountry": n["raw"]["psiphon"]["torExitCountry"],
                "bridges": n["raw"]["psiphon"]["torBridges"],
            },
        }});
        chain_server = Some(tor_outbound(req, root, &tor_node, "v-chain", None)?);
    }
    if psiphon_mode == "after-server" {
        let mut server = crate::aether::psiphon_server(n);
        let server_kind = server["type"].as_str().unwrap_or("").to_owned();
        if !proxy_kind(&server_kind) || matches!(server_kind.as_str(), "tor" | "bond") {
            return Err(
                "Choose a server or paste its link or config for this Psiphon chain mode".into(),
            );
        }
        // Endpoint DNS/cipher handling mirrors the selected server.
        if matches!(server_kind.as_str(), "wireguard" | "awg" | "openvpn-client") {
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
        validate_endpoint(&mut server, &server_kind)?;
        if server_kind == "tailscale" {
            server["state_directory"] = json!(state_dir(req, "tailscale", &server));
        }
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
    out.extend(extra_out);
    ep.extend(extra_ep);
    let mut ins =
        vec![json!({"type":"mixed","tag":"v-in","listen":"127.0.0.1","listen_port":port})];
    if matches!(psiphon_mode.as_str(), "after-server" | "after-tor") || chain_inbound {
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
    /*
     * LAN/Wi-Fi sharing is an app-owned forwarder in the main
     * process (see lan.rs) in front of the mixed inbound, so it can
     * start/stop live and offer protocol/bind/auth choices; the
     * core config never binds a LAN address itself.
     */
    let bootstrap = s["bootstrap"]
        .as_str()
        .unwrap_or("")
        .parse::<IpAddr>()
        .map_err(|_| "Invalid bootstrap DNS")?;
    let mut remote = dns(s["dns"].as_str().unwrap_or(""))?;
    // The toggle affects direct destinations only, never the default DNS
    // path. The bootstrap IP is also used to resolve the proxy endpoint.
    let direct = if direct_dns {
        let address = s["directResolver"].as_str().unwrap_or("").trim();
        let mut direct = if address.is_empty() {
            dns(s["dns"].as_str().unwrap_or(""))?
        } else if address == "local" {
            json!({"type":"local"})
        } else {
            dns(address)?
        };
        direct["tag"] = json!(direct_tag);
        Some(direct)
    } else {
        None
    };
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
        /*
         * The first Interface DNS becomes the remote resolver; it is
         * reached exclusively through the tunnel. Endpoint hostnames still
         * resolve via the bootstrap resolver, so tunnel-only DNS cannot deadlock.
         */
        remote = json!({"type":"udp","server":parsed[0].to_string()});
    }
    remote["tag"] = json!("v-dns");
    remote["detour"] = json!("v-selected");
    let mut servers = vec![
        json!({"type":"udp","tag":"v-bootstrap","server":bootstrap.to_string()}),
        remote,
    ];
    // Leave remote DNS on the tested tunnel even when Direct DNS is
    // enabled. Do not add a redundant bootstrap DNS server otherwise.
    if let Some(direct) = direct {
        servers.push(direct);
    }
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
                let mut dep = dep.clone();
                if t == "tailscale" {
                    dep["state_directory"] = json!(state_dir(req, "tailscale", &dep));
                }
                if t == "tor" {
                    dep["executable_path"] = json!(tor_executable(root).to_string_lossy());
                    dep["data_directory"] = json!(state_dir(req, "tor", &dep));
                }
                target.push(dep);
            }
        }
    }
    let mut rules = vec![
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
    ];
    if matches!(psiphon_mode.as_str(), "after-server" | "after-tor") || chain_inbound {
        /*
         * The child core's own dials arrive on the chain inbound
         * and must leave through the first-hop outbound, never
         * back through the child itself.
         */
        rules.insert(0, json!({"inbound":["v-chain-in"],"outbound":"v-chain"}));
    }
    let chain_child = chain.as_ref().is_some_and(|info| {
        matches!(info.first_kind.as_str(), "aether" | "psiphon")
            || matches!(info.exit_kind.as_str(), "aether" | "psiphon")
    });
    let chain_tor = chain
        .as_ref()
        .is_some_and(|info| info.first_kind == "tor" || info.exit_kind == "tor");
    let child_process = chain_child
        || kind == "aether"
        || kind == "psiphon"
        || (is_tor_profile(n)
            && matches!(
                tor_mode(n).as_str(),
                "tor-aether" | "aether-after" | "psiphon-after" | "tor-after-psiphon"
            ));
    let tor_process = chain_tor
        || kind == "tor"
        || is_tor_profile(n)
        || (kind == "psiphon" && matches!(psiphon_mode.as_str(), "tor-after" | "after-tor"));
    if tun && (child_process || tor_process) {
        /*
         * Critical loop guard, before sniff/hijack-dns and every other
         * rule: Aether/Psiphon/Tor child-process traffic must leave
         * directly, or the TUN would capture it and feed it back into
         * the tunnel it feeds. (Tor chained after a server/Aether
         * dials that hop over loopback, which direct still reaches.)
         */
        let mut names = vec![];
        if child_process {
            names.extend([
                "aether",
                "aether.exe",
                "psiphon-tunnel-core",
                "psiphon-tunnel-core.exe",
            ]);
        }
        if tor_process {
            names.extend([
                "tor",
                "tor.exe",
                "veloce-tor.exe",
                "lyrebird",
                "lyrebird.exe",
            ]);
        }
        rules.insert(0, json!({"process_name":names,"outbound":"v-direct"}));
    }
    let mut dr = vec![];
    let mut sets = vec![];
    let fake = !probe && tun && s["fakeDns"] == true;
    // Hiddify v6.2.1 uses legacy DNS rules with bypass_if_failed.
    // A fake-IP resolver fails non-address queries, which then use real
    // DNS through the selected outbound. query_type would change DNS
    // rule mode and conflict with legacy strategy.
    let fake_rule = |mut rule: V| {
        rule["action"] = json!("route");
        rule["server"] = json!("v-fake");
        rule["disable_cache"] = json!(true);
        // Keep OS caches short: fake mappings are intentionally in memory.
        rule["rewrite_ttl"] = json!(30);
        rule["bypass_if_failed"] = json!(true);
        rule
    };
    if !probe {
        /*
         * WebRTC route (Settings -> Network, default proxy): the
         * sniff action above already ran, so the core can match the
         * sniffed STUN/DTLS protocols WebRTC media and ICE use; the
         * well-known STUN/TURN ports are matched too, for flows the
         * sniffer cannot classify. These rules sit after the TUN
         * loop guard and Psiphon chain inbound (inserted at the
         * front) and before custom rules, LAN bypass, region
         * routing and split tunneling, so the chosen route wins
         * over all of them: proxy = the selected outbound/chain
         * (v-selected), direct = bypass, block = reject. They apply
         * in every service mode to traffic that reaches the core;
         * in System Proxy mode, apps that ignore the OS proxy never
         * reach it and cannot be covered. A selected server without
         * UDP support (or Tor) cannot carry WebRTC in proxy mode:
         * it fails instead of leaking outside the tunnel.
         */
        let webrtc = match s["webrtc"].as_str() {
            None | Some("proxy") => "proxy",
            Some(mode @ ("direct" | "block")) => mode,
            Some(_) => return Err("Invalid WebRTC route".into()),
        };
        let webrtc_action = |rule: &mut V| {
            if webrtc == "block" {
                rule["action"] = json!("reject");
            } else {
                rule["outbound"] = json!(if webrtc == "direct" {
                    "v-direct"
                } else {
                    "v-selected"
                });
            }
        };
        let mut by_protocol = json!({"protocol":["stun","dtls"],"network":["udp"]});
        webrtc_action(&mut by_protocol);
        rules.push(by_protocol);
        let mut by_port = json!({"port":[3478,5349,19302,19305],"network":["tcp","udp"]});
        webrtc_action(&mut by_port);
        rules.push(by_port);
        // A tunnel that silently loses QUIC can leave HTTP/3 sites
        // waiting for a long time. Opt-in. Reject
        // recognised QUIC on the TUN only, without rerouting TCP, DNS,
        // other UDP, the core's own transport, or changing the leak guard.
        if tun && s["blockWebQuic"] == true {
            rules.push(json!({
                "inbound":["v-tun"], "network":["udp"], "protocol":["quic"],
                "port":[443], "action":"reject"
            }));
        }
        // Custom rules next, ahead of bypass-LAN, region routing
        // and split tunneling; first enabled match wins.
        let custom = custom_rules(s)?;
        for rule in &custom {
            // Mirror only rules whose full conditions can be evaluated
            // by DNS. Never broaden IP/port/network/process rules into
            // domain-only rules (desktop OS DNS can hide process identity).
            let Some(obj) = rule.as_object() else {
                continue;
            };
            if !obj.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "domain_suffix" | "domain_keyword" | "outbound" | "action"
                )
            }) {
                continue;
            }
            let mut query = rule.clone();
            query.as_object_mut().unwrap().remove("outbound");
            if rule["action"] == "reject" {
                dr.push(query);
            } else if rule["outbound"] == "v-direct" {
                query["server"] = json!(direct_tag);
                dr.push(query);
            } else {
                if fake {
                    dr.push(fake_rule(query.clone()));
                }
                query["server"] = json!("v-dns");
                dr.push(query);
            }
        }
        rules.extend(custom);
        if s["bypassLan"] == true {
            // FakeIP's IPv6 range is ULA, not an ordinary LAN address.
            if fake {
                rules.push(json!({"type":"logical","mode":"and","rules":[
                    {"ip_is_private":true},
                    {"ip_cidr":["198.18.0.0/15","fc00::/18"],"invert":true}
                ],"outbound":"v-direct"}));
            } else {
                rules.push(json!({"ip_is_private":true,"outbound":"v-direct"}));
            }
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
                            json!({"domain_suffix":[format!(".{region}")],"server":direct_tag}),
                        );
                        rules.push(
                            json!({"domain_suffix":[format!(".{region}")],"outbound":"v-direct"}),
                        );

                        // Do not install duplicated country lists as direct routes.
                        if matches!(region, "af" | "br" | "tr" | "id") {
                            continue;
                        }
                        dr.push(json!({"rule_set":tag,"server":direct_tag}));
                    } else {
                        rules.push(json!({"action":"resolve","server":"v-dns"}))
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
        if fake {
            servers.push(json!({"type":"fakeip","tag":"v-fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}));
            dr.push(fake_rule(json!({})));
            dr.push(json!({"action":"route","server":"v-dns"}));
        }
    }
    let log_level = match s["log"].as_str() {
        Some(level @ ("trace" | "debug" | "info" | "warn" | "error" | "fatal" | "panic")) => level,
        Some("off") => "fatal",
        _ => "warn",
    };
    /*
     * Only fields the bundled Hiddify (sing-box) core accepts may
     * appear here: it rejects unknown fields outright
     * (log.disable_color killed every connect and delay test in
     * 0.3.22-0.3.24) and refuses deprecated ones without an env
     * opt-in (dns.independent_cache). ANSI colours in core output
     * are stripped when logs are captured (worker::drain_logs),
     * and the DNS cache is separated per server by the core.
     */
    let mut cfg = json!({
    "log":{"level":log_level,"disabled":probe || s["log"] == "off","timestamp":true},
    "inbounds":ins,"outbounds":out,"endpoints":ep,
    "route":{"auto_detect_interface":tun,"rules":rules,"rule_set":sets,"default_domain_resolver":"v-bootstrap","final":"v-selected"},
    "dns":{"servers":servers,"rules":dr,"final":"v-dns","strategy":s["strategy"],"disable_cache":s["noCache"]},
    "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{api}"),"secret":secret}}
    });
    if (s["strategy"] == "ipv4_only" || s["strategy"] == "ipv6_only") && tun {
        // Keep the Aether process rule first so its gateway traffic
        // is never rejected by the IP-version guard either.
        let at = usize::from(tun && (child_process || tor_process))
            + usize::from(
                matches!(psiphon_mode.as_str(), "after-server" | "after-tor") || chain_inbound,
            );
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

    #[cfg(all(windows, target_arch = "x86"))]
    #[test]
    fn win32_explains_unsupported_naive_profiles() {
        let nested = json!({"raw": {"type": "naive", "server": "example.net"}});
        assert_eq!(
            check(&nested).unwrap_err(),
            "NaiveProxy requires a Cronet-enabled build."
        );
        assert!(check(&json!({"raw": {"type": "socks"}})).is_ok());
    }

    fn request() -> Request {
        Request {
            settings: json!({"mode":"tun","dns":"https://dns.example/dns-query","stack":"mixed","bootstrap":"1.1.1.1","mtu":1500,"strategy":"prefer_ipv6","apps":"only","processes":"foo.exe, bar","regional":"custom","region":"ir","geoIp":true,"geoSite":false,"fakeDns":true,"mux":"off","fragment":"off","noCache":false,"log":"warn"}),
            node: json!({"raw":{"type":"socks","tag":"foo","server":"127.0.0.1","server_port":9889}}),
            aether_port: None,
            chain_port: None,
            data_dir: None,
            chain_node: None,
        }
    }
    #[test]
    fn web_quic_is_an_independent_tun_only_opt_in() {
        for (mode, probe, enabled, active) in [
            ("tun", false, json!(true), true),
            ("tun", false, json!(false), false),
            ("tun", false, json!("true"), false),
            ("tun", true, json!(true), false),
            ("system", false, json!(true), false),
            ("proxy", false, json!(true), false),
        ] {
            let mut r = request();
            r.settings["mode"] = json!(mode);
            r.settings["regional"] = json!("off");
            r.settings["blockWebQuic"] = enabled;
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", probe).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let web = rules.iter().position(|v| v["protocol"] == json!(["quic"]));
            assert_eq!(web.is_some(), active);
            if let Some(i) = web {
                assert!(rules[..i].iter().any(|r| r["action"] == "sniff"));
                assert_eq!(
                    rules[i],
                    json!({
                        "inbound":["v-tun"],"network":["udp"],"protocol":["quic"],
                        "port":[443],"action":"reject"
                    })
                );
                assert_eq!(cfg["route"]["final"], "v-selected");
                assert_eq!(cfg["dns"]["final"], "v-dns");
            }
        }
    }
    #[test]
    fn fake_and_direct_dns_are_independent() {
        let mut r = request();
        r.settings["regional"] = json!("off");
        r.settings["dnsDirect"] = json!(true);
        r.settings["directResolver"] = json!("tls://direct.example");
        r.settings["customRules"] = json!([
            {"enabled":true,"action":"direct","domainSuffixes":"direct.example"},
            {"enabled":true,"action":"proxy","domainSuffixes":"proxied.example"},
            {"enabled":true,"action":"block","domainSuffixes":"blocked.example"},
            {"enabled":true,"action":"direct","domainSuffixes":"conditional.example","ports":"443"}
        ]);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[1]["tag"], "v-dns");
        assert_eq!(servers[1]["detour"], "v-selected");
        assert_eq!(servers[2]["tag"], "v-direct-dns");
        assert_eq!(servers[2]["server"], "direct.example");
        assert!(servers[2]["detour"].is_null());
        assert_eq!(servers[2]["domain_resolver"], "v-bootstrap");
        assert_eq!(servers[3]["type"], "fakeip");
        let rules = cfg["dns"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["server"], "v-direct-dns");
        assert_eq!(rules[1]["server"], "v-fake");
        assert_eq!(rules[1]["bypass_if_failed"], true);
        assert_eq!(rules[2]["server"], "v-dns");
        assert_eq!(rules[3]["action"], "reject");
        assert_eq!(rules[4]["server"], "v-fake");
        assert_eq!(rules[5]["server"], "v-dns");
        assert!(rules.iter().all(|rule| rule["query_type"].is_null()));
        assert!(rules
            .iter()
            .all(|rule| rule["domain_suffix"] != json!(["conditional.example"])));
        assert!(cfg["dns"].get("independent_cache").is_none());
        assert_eq!(cfg["dns"]["final"], "v-dns");
        r.settings["dnsDirect"] = json!(false);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert!(cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|server| server["tag"] != "v-direct-dns"));
        assert_eq!(
            cfg["outbounds"][0],
            json!({"type":"direct","tag":"v-direct"})
        );
        assert_eq!(cfg["dns"]["rules"][0]["server"], "v-bootstrap");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "v-selected");
        r.settings["mode"] = json!("proxy");
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert!(cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["type"] != "fakeip"));
        let probe = build(&r, Path::new("resources"), 12334, 12335, "secret", true).unwrap();
        assert!(probe["dns"]["rules"].as_array().unwrap().is_empty());
        assert_eq!(probe["log"]["disabled"], true);
    }
    #[test]
    fn core_config_has_no_rejected_fields() {
        // Regression: log.disable_color (unknown field) and
        // dns.independent_cache (deprecated, env-gated) made the
        // bundled core exit on every config in 0.3.22-0.3.24:
        // "Hiddify Core stopped" on connect, Test failed on ping.
        let r = request();
        for probe in [false, true] {
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", probe).unwrap();
            assert!(cfg["log"].get("disable_color").is_none());
            assert!(cfg["dns"].get("independent_cache").is_none());
        }
    }
    #[test]
    fn chain_partner_inside_node_is_accepted() {
        // 0.3.23/0.3.24 frontend shape: chainNode inside node.
        let mut r = request();
        r.node = json!({"id":"a","raw":{"type":"vless","tag":"A","server":"a.example","server_port":443,"uuid":"00000000-0000-0000-0000-000000000001"},
            "chain":{"mode":"after","partnerId":"b","partnerName":"B"},
            "chainNode":{"id":"b","raw":{"type":"vless","tag":"B","server":"b.example","server_port":443,"uuid":"00000000-0000-0000-0000-000000000002"}}});
        r.normalize();
        assert_eq!(r.chain_node.as_ref().unwrap()["id"], "b");
        assert!(r.node.get("chainNode").is_none());
        assert!(chain_info(&r).unwrap().is_some());
    }
    #[test]
    fn selected_log_level_controls_core() {
        let mut r = request();
        for level in [
            "trace", "debug", "info", "warn", "error", "fatal", "panic", "off",
        ] {
            r.settings["log"] = json!(level);
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            assert_eq!(cfg["log"]["disabled"], level == "off");
            assert_eq!(
                cfg["log"]["level"],
                if level == "off" { "fatal" } else { level }
            );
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
    fn webrtc_route_modes_and_default() {
        // Missing setting (stored before the option existed) and an
        // explicit proxy both route WebRTC through v-selected.
        for (setting, outbound, action) in [
            (None, Some("v-selected"), None),
            (Some("proxy"), Some("v-selected"), None),
            (Some("direct"), Some("v-direct"), None),
            (Some("block"), None, Some("reject")),
        ] {
            let mut r = request();
            if let Some(mode) = setting {
                r.settings["webrtc"] = json!(mode);
            }
            // A custom rule that would match everything must not win
            // over the WebRTC route.
            r.settings["customRules"] = json!([{
                "enabled": true, "action": "direct",
                "domainSuffixes": "example.com"
            }]);
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            let by_protocol = rules
                .iter()
                .find(|rule| rule["protocol"] == json!(["stun", "dtls"]))
                .unwrap();
            let by_port = rules
                .iter()
                .find(|rule| rule["port"] == json!([3478, 5349, 19302, 19305]))
                .unwrap();
            for rule in [by_protocol, by_port] {
                assert_eq!(rule["outbound"].as_str(), outbound, "{setting:?}");
                assert_eq!(rule["action"].as_str(), action, "{setting:?}");
            }
            // WebRTC rules precede the custom rule.
            let webrtc_at = rules
                .iter()
                .position(|rule| rule["protocol"] == json!(["stun", "dtls"]))
                .unwrap();
            let custom_at = rules
                .iter()
                .position(|rule| rule["domain_suffix"] == json!(["example.com"]))
                .unwrap();
            assert!(webrtc_at < custom_at);
            // Delay probes get no WebRTC rules.
            let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
            assert!(probe["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|rule| rule["protocol"] != json!(["stun", "dtls"])));
        }
        let mut r = request();
        r.settings["webrtc"] = json!("sideways");
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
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
        // An AmneziaWG .conf import carries the same DNS list; it is
        // consumed and stripped exactly like WireGuard's.
        r.node = json!({"endpoint":true,"raw":{"type":"awg","tag":"awg","address":["10.8.0.2/32"],"private_key":"x","dns":["10.8.0.1"],"awg":{"jc":4,"s1":15,"h1":"1111111","random_trailers":true},"peers":[{"address":"wg.example","port":51820,"public_key":"y","preshared_key":"z","allowed_ips":["0.0.0.0/0"]}]}});
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let endpoint = &cfg["endpoints"][0];
        assert_eq!(endpoint["type"], "awg");
        assert!(endpoint.get("dns").is_none());
        assert_eq!(endpoint["awg"]["jc"], 4);
        assert_eq!(endpoint["awg"]["random_trailers"], true);
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "v-dns")
            .unwrap();
        assert_eq!(remote["server"], "10.8.0.1");
        assert_eq!(remote["detour"], "v-selected");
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
                "tor-after",
                "after-tor",
            ] {
                let mut r = request();
                // No downloaded cores/geo data needed for this test.
                r.settings["regional"] = json!("off");
                r.node = json!({"raw":{"type":"psiphon","tag":"P","psiphon":{"mode":mode,"region":"DE","server":server,"aether":{"protocol":"masque"},"torExitCountry":"NL","torBridges":""}}});
                r.aether_port = Some(18231);
                r.chain_port = Some(18232);
                let cfg = build(
                    &r,
                    Path::new("no-such-resources"),
                    12334,
                    12335,
                    "secret",
                    false,
                )
                .unwrap();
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
                    "tor-after" => {
                        // Tor exits, detouring through Psiphon socks.
                        assert_eq!(selected["type"], "tor");
                        assert_eq!(selected["detour"], "v-psiphon");
                        assert_eq!(selected["torrc"]["ExitNodes"], "{NL}");
                        assert!(outbounds
                            .iter()
                            .any(|o| o["tag"] == "v-psiphon" && o["server_port"] == 18231));
                    }
                    "after-tor" => {
                        // Psiphon exits; Tor is the v-chain first hop
                        // served on the chain inbound.
                        assert_eq!(selected["type"], "socks");
                        assert_eq!(selected["server_port"], 18231);
                        assert!(outbounds
                            .iter()
                            .any(|o| o["tag"] == "v-chain" && o["type"] == "tor"));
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
        assert_eq!(
            cfg["outbounds"][0],
            json!({"type":"direct","tag":"v-direct"})
        );
        assert_eq!(cfg["dns"]["servers"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["dns"]["servers"][0]["tag"], "v-bootstrap");
        assert_eq!(cfg["dns"]["servers"][1]["tag"], "v-dns");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "v-selected");
        // Even a broken live-only direct DNS input cannot break a probe.
        r.settings["dnsDirect"] = json!(true);
        r.settings["directResolver"] = json!("invalid direct DNS");
        let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert_eq!(probe["dns"]["servers"], cfg["dns"]["servers"]);
        r.settings["directResolver"] = json!("local");
        // Sharing is a main-process forwarder now: even a live
        // build never binds a LAN inbound in the core config.
        let live = build(&r, Path::new("resources"), 2345, 3456, "secret", false).unwrap();
        assert!(live["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["tag"] != "v-lan"));
    }
    #[test]
    fn sstp_masque_tailscale_endpoints_validate() {
        for (kind, raw) in [
            (
                "sstp-client",
                json!({"type":"sstp-client","tag":"S","server":"sstp.example.com","server_port":443,"username":"u","password":"p","auth_methods":["mschapv2"],"tls":{"server_name":"sstp.example.com"}}),
            ),
            (
                "masque-client",
                json!({"type":"masque-client","tag":"M","server":"masque.example.com","server_port":443,"version":3,"path":"/.well-known/masque/ip","address":["10.0.0.2/32"],"tls":{}}),
            ),
            (
                "tailscale",
                json!({"type":"tailscale","tag":"T","auth_key":"tskey-example","hostname":"veloce","accept_routes":true,"state_directory":"/tmp/evil"}),
            ),
        ] {
            let mut r = request();
            r.data_dir = Some("/data".into());
            r.node = json!({"endpoint":true,"raw":raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
            let endpoint = &cfg["endpoints"][0];
            assert_eq!(endpoint["type"], kind);
            assert_eq!(endpoint["tag"], "v-selected");
            if kind == "tailscale" {
                // Imported state paths are replaced app-managed.
                let dir = endpoint["state_directory"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/");
                assert!(dir.starts_with("/data/tailscale/"), "{dir}");
            } else {
                assert_eq!(endpoint["tls"]["enabled"], true);
            }
        }
        // Invalid values fail clearly before the core starts.
        for raw in [
            json!({"type":"sstp-client","tag":"S","server":"s.example.com","auth_methods":["bogus"]}),
            json!({"type":"masque-client","tag":"M","server":"m.example.com","version":9}),
            json!({"type":"masque-client","tag":"M","server":"m.example.com","path":"no-slash"}),
            json!({"type":"tailscale","tag":"T","control_url":"ftp://example.com"}),
            json!({"type":"sstp-client","tag":"S"}),
        ] {
            let mut r = request();
            r.node = json!({"endpoint":true,"raw":raw});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn hiddify_protocols_and_transports_build() {
        // Every newly added manual type builds into the right
        // list (awg is an endpoint, the rest outbounds), XHTTP /
        // FinalMask / RMUX fields pass through untouched, and
        // Bond/Call validation rejects bad shapes clearly.
        let cases: Vec<(V, bool)> = vec![
            (
                json!({"type":"awg","tag":"A","private_key":"k","address":["10.8.0.2/32"],"awg":{"jc":4,"h1":"1111111"},"peers":[{"address":"203.0.113.10","port":51820,"public_key":"p","allowed_ips":["0.0.0.0/0"]}]}),
                true,
            ),
            (
                json!({"type":"juicity","tag":"J","server":"j.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true}}),
                false,
            ),
            (
                json!({"type":"trusttunnel","tag":"T","server":"t.example.com","server_port":443,"username":"u","password":"p","tls":{"enabled":true}}),
                false,
            ),
            (
                json!({"type":"sudoku","tag":"S","server":"s.example.com","server_port":443,"key":"k","http_mask":{"enabled":true,"mode":"stream"}}),
                false,
            ),
            (
                json!({"type":"mieru","tag":"M","server":"m.example.com","portBindings":[{"protocol":"TCP","port":443}],"username":"u","password":"p"}),
                false,
            ),
            (
                json!({"type":"shadowquic","tag":"Q","server":"q.example.com","server_port":443,"username":"u","password":"p"}),
                false,
            ),
            (
                json!({"type":"dnstt","tag":"D","domain":"t.example.com","pubkey":"ab","resolvers":["8.8.8.8"]}),
                false,
            ),
            (
                json!({"type":"masterdns","tag":"MD","domains":["t.example.com"],"key":"k","resolvers":["8.8.8.8"]}),
                false,
            ),
            (
                json!({"type":"gooserelay","tag":"G","script_keys":["x"],"tunnel_key":"ab"}),
                false,
            ),
            (
                json!({"type":"soar","tag":"SO","domain":"t.example.com","public_key":"ab"}),
                false,
            ),
            (
                json!({"type":"call","tag":"C","platform":"vk","join_link":"https://vk.com/call/join/x"}),
                false,
            ),
            (
                json!({"type":"bond","tag":"B","outbounds":[{"outbound":{"type":"socks","server":"127.0.0.1","server_port":1080},"download_ratio":50,"upload_ratio":50},{"outbound":{"type":"socks","server":"127.0.0.1","server_port":1081},"download_ratio":50,"upload_ratio":50}]}),
                false,
            ),
            (
                json!({"type":"vless","tag":"X","server":"x.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","encryption":"none","transport":{"type":"xhttp","mode":"auto","host":"x.example.com","path":"/x","xmux":{"max_concurrency":"16-32"}},"multiplex":{"enabled":true,"protocol":"rmux"},"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}}),
                false,
            ),
        ];
        for (raw, endpoint) in cases {
            let kind = raw["type"].as_str().unwrap().to_owned();
            let mut r = request();
            r.node = json!({"raw": raw});
            let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", true)
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            let list = if endpoint {
                &cfg["endpoints"]
            } else {
                &cfg["outbounds"]
            };
            let selected = list
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "v-selected")
                .unwrap_or_else(|| panic!("{kind} missing"));
            assert_eq!(selected["type"], kind);
            if kind == "vless" {
                assert_eq!(selected["transport"]["type"], "xhttp");
                assert_eq!(selected["multiplex"]["protocol"], "rmux");
                assert!(selected["finalmask"]["tcp"].is_array());
            }
        }
        for raw in [
            json!({"type":"bond","tag":"B","outbounds":[{"outbound":{"type":"socks"},"download_ratio":10,"upload_ratio":10},{"outbound":{"type":"socks"},"download_ratio":10,"upload_ratio":10}]}),
            json!({"type":"call","tag":"C","platform":"bogus","join_link":"x"}),
            json!({"type":"dnstt","tag":"D","domain":"t.example.com"}),
            json!({"type":"socks","tag":"S","server":"127.0.0.1","server_port":1080,"platform":"vk"}),
        ] {
            let mut r = request();
            r.node = json!({"raw": raw});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", true).is_err());
        }
    }
    #[test]
    fn tor_modes_build_expected_outbounds() {
        let server = json!({"type":"trojan","tag":"T","server":"t.example.com","server_port":443,"password":"secret"});
        for mode in [
            "alone",
            "server-after",
            "tor-after",
            "tor-aether",
            "aether-after",
            "psiphon-after",
            "tor-after-psiphon",
        ] {
            let mut r = request();
            r.settings["regional"] = json!("off");
            r.data_dir = Some("/data".into());
            r.aether_port = Some(18241);
            r.chain_port = Some(18242);
            r.node = json!({"raw":{"type":"tor","tag":"Tor","tor_id":"id-1","tor":{"mode":mode,"exitCountry":"DE","bridges":"bridge.example.com:443 0123456789ABCDEF0123456789ABCDEF01234567","server":server,"aether":{"protocol":"masque"},"psiphonRegion":"NL"}}});
            let cfg = build(
                &r,
                Path::new("no-such-resources"),
                12334,
                12335,
                "secret",
                false,
            )
            .unwrap();
            let outbounds = cfg["outbounds"].as_array().unwrap();
            let tor = outbounds.iter().find(|o| o["type"] == "tor").unwrap();
            assert!(tor["executable_path"]
                .as_str()
                .unwrap()
                .ends_with(if cfg!(windows) {
                    "veloce-tor.exe"
                } else {
                    "tor"
                }));
            assert!(tor["data_directory"]
                .as_str()
                .unwrap()
                .replace('\\', "/")
                .starts_with("/data/tor/"));
            assert_eq!(tor["torrc"]["ExitNodes"], "{DE}");
            assert_eq!(tor["extra_args"][0], "--UseBridges");
            let selected = outbounds.iter().find(|o| o["tag"] == "v-selected").unwrap();
            match mode {
                "alone" => assert_eq!(selected["type"], "tor"),
                "server-after" => {
                    assert_eq!(selected["type"], "trojan");
                    assert_eq!(selected["detour"], "v-tor");
                }
                "tor-after" => {
                    assert_eq!(selected["type"], "tor");
                    assert_eq!(selected["detour"], "v-chain");
                    assert!(outbounds.iter().any(|o| o["tag"] == "v-chain"));
                }
                "psiphon-after" | "aether-after" => {
                    // Child exits via its socks; Tor is v-chain and
                    // the chain inbound serves it to the child.
                    assert_eq!(selected["type"], "socks");
                    assert_eq!(selected["server_port"], 18241);
                    assert!(selected.get("detour").is_none());
                    assert!(outbounds
                        .iter()
                        .any(|o| o["tag"] == "v-chain" && o["type"] == "tor"));
                    assert!(cfg["inbounds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|i| i["tag"] == "v-chain-in" && i["listen_port"] == 18242));
                    assert!(cfg["route"]["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|rule| rule["outbound"] == "v-chain"));
                }
                "tor-after-psiphon" => {
                    assert_eq!(selected["type"], "tor");
                    assert_eq!(selected["detour"], "v-psiphon");
                    assert!(outbounds
                        .iter()
                        .any(|o| o["tag"] == "v-psiphon" && o["server_port"] == 18241));
                }
                _ => {
                    assert_eq!(selected["type"], "tor");
                    assert_eq!(selected["detour"], "v-aether");
                    assert!(outbounds
                        .iter()
                        .any(|o| o["tag"] == "v-aether" && o["server_port"] == 18241));
                    // Aether child loop guard is first in TUN mode.
                    assert_eq!(cfg["route"]["rules"][0]["outbound"], "v-direct");
                    assert!(cfg["route"]["rules"][0]["process_name"].is_array());
                }
            }
        }
        // Invalid Tor settings are rejected.
        for tor in [
            json!({"mode":"alone","exitCountry":"DEU"}),
            json!({"mode":"alone","bridges":"not a bridge"}),
            json!({"mode":"server-after"}),
            json!({"mode":"bogus"}),
        ] {
            let mut r = request();
            r.node = json!({"raw":{"type":"tor","tag":"Tor","tor":tor}});
            assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        }
    }
    #[test]
    fn custom_rules_apply_before_region_routing() {
        let mut r = request();
        r.settings["customRules"] = json!([
            {"id":"1","name":"bank","enabled":true,"action":"direct","domainSuffixes":".example.com, bank.example","domainKeywords":"","ipCidrs":"203.0.113.0/24, 198.51.100.7","ports":"443, 8000:9000","processNames":"firefox.exe","network":"tcp"},
            {"id":"2","enabled":true,"action":"block","domainSuffixes":"ads.example","domainKeywords":"","ipCidrs":"","ports":"","processNames":"","network":""},
            {"id":"3","enabled":false,"action":"proxy","domainSuffixes":"off.example","domainKeywords":"","ipCidrs":"","ports":"","processNames":"","network":""}
        ]);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let custom = rules
            .iter()
            .find(|rule| rule["domain_suffix"] == json!(["example.com", "bank.example"]))
            .unwrap();
        assert_eq!(custom["outbound"], "v-direct");
        assert_eq!(
            custom["ip_cidr"],
            json!(["203.0.113.0/24", "198.51.100.7/32"])
        );
        assert_eq!(custom["port"], json!([443]));
        assert_eq!(custom["port_range"], json!(["8000:9000"]));
        assert_eq!(custom["process_name"], json!(["firefox.exe"]));
        assert_eq!(custom["network"], json!(["tcp"]));
        let block = rules
            .iter()
            .find(|rule| rule["domain_suffix"] == json!(["ads.example"]))
            .unwrap();
        assert_eq!(block["action"], "reject");
        assert!(rules
            .iter()
            .all(|rule| rule["domain_suffix"] != json!(["off.example"])));
        // Custom rules precede the region direct rules.
        let custom_at = rules.iter().position(|rule| rule == custom).unwrap();
        let region_at = rules
            .iter()
            .position(|rule| rule["rule_set"] == "geoip-ir")
            .unwrap();
        assert!(custom_at < region_at);
        // Invalid rules are rejected; probes skip custom rules.
        r.settings["customRules"] =
            json!([{"enabled":true,"action":"direct","ipCidrs":"999.0.0.0/24"}]);
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        let probe = build(&r, Path::new("resources"), 2345, 3456, "secret", true).unwrap();
        assert!(probe["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("ip_cidr").is_none()));
    }
    #[test]
    fn universal_chain_builds_two_hops_and_validates() {
        let generic = json!({"id":"g1","raw":{"type":"vless","tag":"G","server":"g.example.com","server_port":443,"uuid":"u"}});
        let partner = json!({"id":"g2","raw":{"type":"trojan","tag":"H","server":"h.example.com","server_port":443,"password":"secret"}});
        let find = |cfg: &V, tag: &str| {
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .chain(cfg["endpoints"].as_array().unwrap().iter())
                .find(|o| o["tag"] == tag)
                .cloned()
        };
        // after: partner -> this, this exits as v-selected.
        let mut r = request();
        r.node = generic.clone();
        r.node["chain"] = json!({"mode":"after","partnerId":"g2","partnerName":"H"});
        r.chain_node = Some(partner.clone());
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "vless");
        assert_eq!(find(&cfg, "v-selected").unwrap()["detour"], "v-chain");
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "trojan");
        assert_eq!(cfg["route"]["final"], "v-selected");
        // before: this -> partner, partner exits as v-selected.
        r.node["chain"]["mode"] = json!("before");
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "trojan");
        assert_eq!(find(&cfg, "v-selected").unwrap()["detour"], "v-chain");
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "vless");
        // Generic after Psiphon: exit detours through the child socks.
        let psiphon = json!({"id":"p1","raw":{"type":"psiphon","tag":"P","psiphon":{"mode":"alone","region":"DE"}}});
        r.node["chain"] = json!({"mode":"after","partnerId":"p1","partnerName":"P"});
        r.chain_node = Some(psiphon.clone());
        r.aether_port = Some(18231);
        r.chain_port = Some(18232);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["detour"], "v-chain");
        assert_eq!(find(&cfg, "v-chain").unwrap()["server_port"], 18231);
        // Generic before Psiphon: Psiphon exits, dialing through
        // the chain inbound that serves the generic first hop.
        r.node["chain"]["mode"] = json!("before");
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "socks");
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "vless");
        assert!(cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == "v-chain-in"));
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["outbound"] == "v-chain"));
        // Aether exit after generic (upstream) and Tor exit after
        // generic (detour), plus generic after Tor.
        let aether =
            json!({"id":"a1","raw":{"type":"aether","tag":"A","aether":{"protocol":"masque"}}});
        r.node["chain"] = json!({"mode":"before","partnerId":"a1","partnerName":"A"});
        r.chain_node = Some(aether.clone());
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "socks");
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "vless");
        let tor = json!({"id":"t1","raw":{"type":"tor","tag":"T","tor":{"mode":"alone","exitCountry":"","bridges":""}}});
        r.chain_node = Some(tor.clone());
        r.node["chain"]["partnerId"] = json!("t1");
        // A non-directory root skips the bundled-Tor presence
        // check, so this passes without downloaded cores.
        r.settings["regional"] = json!("off");
        let cfg = build(
            &r,
            Path::new("no-such-resources"),
            12334,
            12335,
            "secret",
            false,
        )
        .unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "tor");
        assert_eq!(find(&cfg, "v-selected").unwrap()["detour"], "v-chain");
        r.node["chain"]["mode"] = json!("after");
        let cfg = build(
            &r,
            Path::new("no-such-resources"),
            12334,
            12335,
            "secret",
            false,
        )
        .unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["type"], "vless");
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "tor");
        // Psiphon <-> Aether synthesizes the legacy internal mode.
        r.node = psiphon.clone();
        r.node["chain"] = json!({"mode":"before","partnerId":"a1","partnerName":"A"});
        r.chain_node = Some(aether.clone());
        let info = chain_info(&r).unwrap().unwrap();
        assert_eq!(
            info.synthetic.unwrap()["raw"]["psiphon"]["mode"],
            "aether-after"
        );
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-selected").unwrap()["server_port"], 18231);
        // Validation: missing partner, chained partner, Bond,
        // Aether WireGuard exit, built-in + universal together.
        r.node = generic.clone();
        r.node["chain"] = json!({"mode":"after","partnerId":"g2","partnerName":"H"});
        r.chain_node = None;
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        // A chained partner is used as a single alone hop (its own
        // chain set aside, never followed or overwritten).
        let mut chained = partner.clone();
        chained["chain"] = json!({"mode":"after","partnerId":"g1","partnerName":"G"});
        r.chain_node = Some(chained);
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-chain").unwrap()["type"], "trojan");
        // Same for a Psiphon partner carrying a built-in chain mode:
        // it contributes Psiphon alone (region kept).
        r.node["chain"] = json!({"mode":"after","partnerId":"p1","partnerName":"P"});
        r.chain_node = Some(
            json!({"id":"p1","raw":{"type":"psiphon","tag":"P","psiphon":{"mode":"after-aether","region":"DE","aether":{"protocol":"masque"}}}}),
        );
        let info = chain_info(&r).unwrap().unwrap();
        assert_eq!(info.partner["raw"]["psiphon"]["mode"], "alone");
        assert_eq!(info.partner["raw"]["psiphon"]["region"], "DE");
        let cfg = build(&r, Path::new("resources"), 12334, 12335, "secret", false).unwrap();
        assert_eq!(find(&cfg, "v-chain").unwrap()["server_port"], 18231);
        r.node["chain"] = json!({"mode":"after","partnerId":"g2","partnerName":"H"});
        r.chain_node = Some(json!({"id":"g2","raw":{"type":"bond","tag":"B","outbounds":[]}}));
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        r.node["chain"]["mode"] = json!("before");
        r.chain_node =
            Some(json!({"id":"g2","raw":{"type":"aether","tag":"A","aether":{"protocol":"wg"}}}));
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
        r.node = json!({"id":"p1","raw":{"type":"psiphon","tag":"P","psiphon":{"mode":"after-aether","aether":{"protocol":"masque"}}},"chain":{"mode":"after","partnerId":"g1","partnerName":"G"}});
        r.chain_node = Some(generic.clone());
        assert!(build(&r, Path::new("resources"), 12334, 12335, "secret", false).is_err());
    }
}
