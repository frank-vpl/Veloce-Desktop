/*!
 * WebRTC leak guard for VPN (TUN) mode on Windows, Linux and macOS.
 *
 * Browsers gather ICE candidates per interface: Chrome binds a UDP
 * socket to every local address, including the physical adapter.
 * That socket's STUN can leave through the physical interface,
 * bypassing the TUN default route entirely, so it never reaches
 * the core and no route rule can see it — the leak test shows the
 * real public IP even though the WebRTC route is "Through proxy".
 * sing-tun's strict_route filters only block DNS (port 53)
 * off-TUN, not STUN.
 *
 * While a TUN session runs with WebRTC route proxy/block, the
 * elevated helper therefore installs a firewall guard that blocks
 * outbound UDP (all ports, so ICE media to arbitrary peer ports
 * is covered too) and TCP to the STUN/TURN ports, except traffic
 * whose local address is the TUN or loopback, the bundled
 * core/child processes that must dial out directly, DHCP, and —
 * when LAN bypass is on — private remote addresses. STUN from
 * the TUN-bound candidate still enters the core and follows the
 * WebRTC route rule; with a TCP-only server or Tor it fails
 * closed instead of leaking.
 *
 * Windows uses dynamic-session WFP filters, which vanish with
 * the session. Linux uses its own nftables table (iptables /
 * ip6tables fallback) and macOS a pf anchor under com.apple;
 * both are removed when the guard drops, and a small watchdog
 * removes them if the elevated helper itself dies first, so
 * nothing persists. Aether/Psiphon start before the TUN from the
 * unelevated app, so on Linux/macOS their already-open sockets
 * are exempted by local source port (their later sockets use the
 * TUN address and pass like everything else); the core and Tor
 * run as root in the helper and are exempt by user.
 *
 * The System Proxy / Proxy service modes have no equivalent
 * guard; the route rule still applies to traffic that reaches
 * the core.
 */
use crate::{config::Request, Result};
use std::path::Path;

/// STUN/TURN ports matched by the TCP part of the guard; the same
/// ports the core route rule matches (see config.rs).
pub const STUN_PORTS: [u16; 4] = [3478, 5349, 19302, 19305];

/// Whether the guard applies to this request, and with LAN bypass.
#[derive(Debug, PartialEq)]
pub enum Plan {
    Off,
    On { bypass_lan: bool },
}

pub fn plan(req: &Request, probe: bool) -> Plan {
    let s = &req.settings;
    if probe
        || s["mode"] != "tun"
        || s["webrtc"] == "direct"
        || crate::config::is_smart_dns(&req.node)
    {
        return Plan::Off;
    }
    Plan::On {
        bypass_lan: s["bypassLan"] == true,
    }
}

/// A live guard; dropping it removes the firewall rules.
pub struct WebRtcGuard {
    #[cfg(windows)]
    engine: isize,
    #[cfg(unix)]
    backend: UnixBackend,
    #[cfg(unix)]
    watchdog: Option<std::process::Child>,
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq)]
enum UnixBackend {
    #[cfg(target_os = "linux")]
    Nft,
    #[cfg(target_os = "linux")]
    Iptables,
    #[cfg(target_os = "macos")]
    Pf,
}

impl Drop for WebRtcGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(
                self.engine as _,
            );
        }
        #[cfg(unix)]
        {
            // Stop the watchdog first so it cannot remove a later
            // session's guard, then remove this session's rules.
            if let Some(mut watchdog) = self.watchdog.take() {
                let _ = watchdog.kill();
                let _ = watchdog.wait();
            }
            unix_cleanup(self.backend, None);
        }
    }
}

/// Install the guard for a TUN session, if the plan calls for it.
/// Called by the elevated helper before the core starts, so there
/// is no window where the TUN is up but the guard is not. Failing
/// to install fails the connect (fail closed); choosing the
/// Direct WebRTC route skips the guard entirely. `exempt_pid` is
/// the already-running Aether/Psiphon process on Linux/macOS,
/// whose open sockets must keep working (see the header note).
pub fn install(
    req: &Request,
    root: &Path,
    probe: bool,
    exempt_pid: Option<u32>,
) -> Result<Option<WebRtcGuard>> {
    match plan(req, probe) {
        Plan::Off => {
            // A Direct-route TUN session also clears any guard a
            // crashed helper may have left behind.
            #[cfg(unix)]
            unix_clear_stale();
            let _ = exempt_pid;
            Ok(None)
        }
        Plan::On { bypass_lan } => {
            #[cfg(windows)]
            {
                let _ = exempt_pid;
                install_windows(bypass_lan, root).map(Some)
            }
            #[cfg(unix)]
            {
                let _ = root;
                install_unix(bypass_lan, exempt_pid).map(Some)
            }
        }
    }
}

#[cfg(windows)]
fn install_windows(bypass_lan: bool, root: &Path) -> Result<WebRtcGuard> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    const UDP: u8 = 17;
    const TCP: u8 = 6;
    // Permit weights sit above the block weight, like sing-tun's
    // strict_route filters (permit app/TUN above block DNS).
    const W_APP: u64 = 15;
    const W_LOCAL: u64 = 14;
    const W_EXEMPT: u64 = 13;
    const W_BLOCK: u64 = 10;
    // Our own sublayer, so the permits only clear our own block
    // and never override the user's firewall policy wholesale.
    const SUBLAYER: GUID = GUID::from_u128(0x8f3a2c41_7b6d_4e59_9a21_5c0d4e8b71f6);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /*
     * One filter condition with its owned value storage, kept
     * alive until FwpmFilterAdd0 has copied it.
     */
    enum Value {
        U8(u8),
        U16(u16),
        AppId(*mut FWP_BYTE_BLOB),
        V4(Box<FWP_V4_ADDR_AND_MASK>),
        V6(Box<FWP_V6_ADDR_AND_MASK>),
    }
    struct Condition {
        field: GUID,
        value: Value,
    }
    fn proto(p: u8) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_PROTOCOL,
            value: Value::U8(p),
        }
    }
    fn remote_port(port: u16) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_REMOTE_PORT,
            value: Value::U16(port),
        }
    }
    fn local_v4(addr: u32, mask: u32) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_LOCAL_ADDRESS,
            value: Value::V4(Box::new(FWP_V4_ADDR_AND_MASK { addr, mask })),
        }
    }
    fn remote_v4(addr: u32, mask: u32) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            value: Value::V4(Box::new(FWP_V4_ADDR_AND_MASK { addr, mask })),
        }
    }
    fn local_v6(addr: [u8; 16], prefix: u8) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_LOCAL_ADDRESS,
            value: Value::V6(Box::new(FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix,
            })),
        }
    }
    fn remote_v6(addr: [u8; 16], prefix: u8) -> Condition {
        Condition {
            field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            value: Value::V6(Box::new(FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix,
            })),
        }
    }
    // 172.28.239.1 and fdfe:dcba:9876::1, the TUN addresses from
    // config.rs; FWP v4 addresses are in host byte order.
    const TUN_V4: u32 = 0xAC1C_EF01;
    const TUN_V6: [u8; 16] = [
        0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    unsafe fn add_filter(
        engine: isize,
        layer: GUID,
        weight: u64,
        permit: bool,
        conditions: Vec<Condition>,
    ) -> Result<()> {
        let mut weight = weight;
        let mut name = wide("Veloce WebRTC guard");
        let mut raw: Vec<FWPM_FILTER_CONDITION0> = conditions
            .iter()
            .map(|c| {
                let (kind, anonymous) = match &c.value {
                    Value::U8(v) => (FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: *v }),
                    Value::U16(v) => (FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *v }),
                    Value::AppId(blob) => (
                        FWP_BYTE_BLOB_TYPE,
                        FWP_CONDITION_VALUE0_0 { byteBlob: *blob },
                    ),
                    Value::V4(mask) => (
                        FWP_V4_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &**mask as *const _ as *mut _,
                        },
                    ),
                    Value::V6(mask) => (
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &**mask as *const _ as *mut _,
                        },
                    ),
                };
                FWPM_FILTER_CONDITION0 {
                    fieldKey: c.field,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: kind,
                        Anonymous: anonymous,
                    },
                }
            })
            .collect();
        let filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(0),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: if permit {
                FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
            } else {
                0
            },
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: std::ptr::null_mut(),
            },
            layerKey: layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: raw.len() as u32,
            filterCondition: raw.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                Anonymous: FWPM_ACTION0_0 {
                    filterType: GUID::from_u128(0),
                },
            },
            Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
            reserved: std::ptr::null_mut(),
            filterId: 0,
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            },
        };
        let status = FwpmFilterAdd0(
            engine as _,
            &filter,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if status != 0 {
            return Err(format!(
                "WebRTC guard could not be installed (WFP error {status:#x}). \
                 Choose Direct in Settings → Network → WebRTC route to connect without it."
            ));
        }
        Ok(())
    }

    // Bundled processes that must dial out on the physical
    // interface: the core worker is this same executable; Aether,
    // Psiphon, Tor and lyrebird are child processes (the TUN loop
    // guard in config.rs sends them direct for the same reason).
    let mut apps: Vec<std::path::PathBuf> = vec![];
    if let Ok(exe) = std::env::current_exe() {
        apps.push(exe);
    }
    for rel in [
        "aether.exe",
        "pt/psiphon-tunnel-core.exe",
        "tor/tor.exe",
        "tor/veloce-tor.exe",
        "tor/pluggable_transports/lyrebird.exe",
    ] {
        let path = root.join(rel);
        if path.is_file() {
            apps.push(path);
        }
    }

    unsafe {
        let mut name = wide("Veloce WebRTC guard");
        let session = FWPM_SESSION0 {
            sessionKey: GUID::from_u128(0),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 0,
            processId: 0,
            sid: std::ptr::null_mut(),
            username: std::ptr::null_mut(),
            kernelMode: 0,
        };
        let mut engine: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        // RPC_C_AUTHN_DEFAULT.
        let status = FwpmEngineOpen0(
            std::ptr::null(),
            u32::MAX,
            std::ptr::null(),
            &session,
            &mut engine,
        );
        if status != 0 || engine.is_null() {
            return Err(format!(
                "WebRTC guard could not be installed (WFP error {status:#x}). \
                 Choose Direct in Settings → Network → WebRTC route to connect without it."
            ));
        }
        let guard = WebRtcGuard {
            engine: engine as isize,
        };
        let mut sub_name = wide("Veloce WebRTC guard");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: std::ptr::null_mut(),
            },
            flags: 0,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB {
                size: 0,
                data: std::ptr::null_mut(),
            },
            weight: 0x7f00,
        };
        let status = FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut());
        // 0x80320009 = FWP_E_ALREADY_EXISTS (a previous guard in
        // this helper process); the filters below still apply.
        if status != 0 && status != 0x8032_0009 {
            return Err(format!(
                "WebRTC guard could not be installed (WFP error {status:#x}). \
                 Choose Direct in Settings → Network → WebRTC route to connect without it."
            ));
        }

        let layers = [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, true),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false),
        ];
        // App permits: bundled processes keep full UDP and the
        // STUN/TURN TCP ports on the physical interface.
        let mut app_ids: Vec<*mut FWP_BYTE_BLOB> = vec![];
        for app in &apps {
            let path: Vec<u16> = app.as_os_str().encode_wide().chain([0]).collect();
            let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            if FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) == 0 && !blob.is_null() {
                app_ids.push(blob);
            }
        }
        let result = (|| -> Result<()> {
            for (layer, v4) in layers {
                for blob in &app_ids {
                    let app = || Condition {
                        field: FWPM_CONDITION_ALE_APP_ID,
                        value: Value::AppId(*blob),
                    };
                    add_filter(engine as isize, layer, W_APP, true, vec![app(), proto(UDP)])?;
                    for port in STUN_PORTS {
                        add_filter(
                            engine as isize,
                            layer,
                            W_APP,
                            true,
                            vec![app(), proto(TCP), remote_port(port)],
                        )?;
                    }
                }
                // TUN and loopback local addresses: traffic that
                // enters the core (or stays on this machine).
                let locals: Vec<Condition> = if v4 {
                    vec![
                        local_v4(TUN_V4, 0xFFFF_FFFF),
                        local_v4(0x7F00_0000, 0xFF00_0000),
                    ]
                } else {
                    let mut loopback = [0u8; 16];
                    loopback[15] = 1;
                    vec![local_v6(TUN_V6, 128), local_v6(loopback, 128)]
                };
                for local in locals {
                    // Rebuild per filter; conditions are consumed.
                    let make = |c: &Condition| Condition {
                        field: c.field,
                        value: match &c.value {
                            Value::V4(m) => Value::V4(Box::new(**m)),
                            Value::V6(m) => Value::V6(Box::new(**m)),
                            _ => unreachable!(),
                        },
                    };
                    add_filter(
                        engine as isize,
                        layer,
                        W_LOCAL,
                        true,
                        vec![make(&local), proto(UDP)],
                    )?;
                    for port in STUN_PORTS {
                        add_filter(
                            engine as isize,
                            layer,
                            W_LOCAL,
                            true,
                            vec![make(&local), proto(TCP), remote_port(port)],
                        )?;
                    }
                }
                // DHCP must keep working on the physical adapter.
                add_filter(
                    engine as isize,
                    layer,
                    W_EXEMPT,
                    true,
                    vec![proto(UDP), remote_port(if v4 { 67 } else { 547 })],
                )?;
                if bypass_lan {
                    let remotes: Vec<Condition> = if v4 {
                        vec![
                            remote_v4(0x0A00_0000, 0xFF00_0000),
                            remote_v4(0xAC10_0000, 0xFFF0_0000),
                            remote_v4(0xC0A8_0000, 0xFFFF_0000),
                            remote_v4(0xA9FE_0000, 0xFFFF_0000),
                        ]
                    } else {
                        let mut link_local = [0u8; 16];
                        link_local[0] = 0xfe;
                        link_local[1] = 0x80;
                        let mut unique_local = [0u8; 16];
                        unique_local[0] = 0xfc;
                        vec![remote_v6(link_local, 10), remote_v6(unique_local, 7)]
                    };
                    for remote in remotes {
                        add_filter(
                            engine as isize,
                            layer,
                            W_EXEMPT,
                            true,
                            vec![remote, proto(UDP)],
                        )?;
                    }
                }
                // The block itself: all UDP, plus TCP to the
                // STUN/TURN ports, that no permit above cleared.
                add_filter(engine as isize, layer, W_BLOCK, false, vec![proto(UDP)])?;
                for port in STUN_PORTS {
                    add_filter(
                        engine as isize,
                        layer,
                        W_BLOCK,
                        false,
                        vec![proto(TCP), remote_port(port)],
                    )?;
                }
            }
            Ok(())
        })();
        for blob in app_ids {
            FwpmFreeMemory0(&mut (blob as *mut core::ffi::c_void));
        }
        result?;
        Ok(guard)
    }
}

/*
 * ---- Linux (nftables / iptables) and macOS (pf) guard ----
 *
 * The rules mirror the Windows WFP guard: drop outbound UDP on
 * every port and TCP to the STUN/TURN ports, except loopback and
 * TUN source addresses (traffic that enters the core), root
 * sockets (the core worker and Tor/lyrebird run in the elevated
 * helper), the already-open Aether/Psiphon sockets exempted by
 * local source port, DHCP, loopback destinations, and private
 * destinations while LAN bypass is on.
 */
#[cfg(unix)]
const TUN_V4: &str = "172.28.239.1";
#[cfg(unix)]
const TUN_V6: &str = "fdfe:dcba:9876::1";
#[cfg(target_os = "linux")]
const NFT_TABLE: &str = "veloce_webrtc_guard";
#[cfg(target_os = "linux")]
const IPT_CHAIN: &str = "VELOCE_WEBRTC_GUARD";
#[cfg(target_os = "macos")]
const PF_ANCHOR: &str = "com.apple/100.VeloceWebRTC";

#[cfg(unix)]
fn guard_error(detail: &str) -> String {
    format!(
        "WebRTC guard could not be installed ({detail}). \
         Choose Direct in Settings → Network → WebRTC route to connect without it."
    )
}

/// Run a firewall tool, feeding `input` on stdin when given.
#[cfg(unix)]
fn run_tool(
    program: &str,
    args: &[&str],
    input: Option<&str>,
) -> std::result::Result<String, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    if let Some(input) = input {
        let _ = child
            .stdin
            .take()
            .map(|mut stdin| stdin.write_all(input.as_bytes()));
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("{program}: {e}"))?;
    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // pfctl -E reports its reference token on stderr.
    stdout.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().last().unwrap_or("").trim();
        Err(if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program}: {detail}")
        })
    }
}

/// First existing path for a system tool (the elevated helper's
/// PATH is minimal, so bare names are not enough).
#[cfg(target_os = "linux")]
fn tool_path(candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find(|path| Path::new(path).is_file())
        .map(|path| path.to_string())
}

#[cfg(unix)]
fn port_list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// nftables ruleset for the guard table (Linux).
#[cfg(unix)]
#[allow(dead_code)]
fn linux_nft_rules(bypass_lan: bool, udp_ports: &[u16], tcp_ports: &[u16]) -> String {
    let mut rules = String::from(
        "table inet veloce_webrtc_guard {\n\
         \x20   chain output {\n\
         \x20       type filter hook output priority 0; policy accept;\n\
         \x20       meta oifname \"lo\" return\n",
    );
    rules += &format!("        ip saddr {{ 127.0.0.0/8, {TUN_V4} }} return\n");
    rules += &format!("        ip6 saddr {{ ::1, {TUN_V6} }} return\n");
    rules += "        ip daddr 127.0.0.0/8 return\n";
    rules += "        ip6 daddr ::1 return\n";
    rules += "        meta skuid 0 return\n";
    if !udp_ports.is_empty() {
        rules += &format!("        udp sport {{ {} }} return\n", port_list(udp_ports));
    }
    if !tcp_ports.is_empty() {
        rules += &format!("        tcp sport {{ {} }} return\n", port_list(tcp_ports));
    }
    rules += "        udp dport { 67, 547 } return\n";
    if bypass_lan {
        rules += "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } return\n";
        rules += "        ip6 daddr { fe80::/10, fc00::/7 } return\n";
    }
    rules += "        meta l4proto udp drop\n";
    rules += &format!("        tcp dport {{ {} }} drop\n", port_list(&STUN_PORTS));
    rules += "    }\n}\n";
    rules
}

/// pf anchor rules (macOS).
///
/// pf lists expand into one rule per item, so a negated list such
/// as `from ! { a, b }` would match everything; exemptions are
/// therefore explicit pass rules (with tables for address sets)
/// ahead of the block rules, never negated lists.
#[cfg(unix)]
#[allow(dead_code)]
fn macos_pf_rules(bypass_lan: bool, udp_ports: &[u16], tcp_ports: &[u16]) -> String {
    let dst4 = if bypass_lan {
        "127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16"
    } else {
        "127.0.0.0/8"
    };
    let dst6 = if bypass_lan {
        "::1, fe80::/10, fc00::/7"
    } else {
        "::1"
    };
    let mut rules = format!(
        "table <veloce_webrtc_src4> {{ 127.0.0.0/8, {TUN_V4} }}\n\
         table <veloce_webrtc_src6> {{ ::1, {TUN_V6} }}\n\
         table <veloce_webrtc_dst4> {{ {dst4} }}\n\
         table <veloce_webrtc_dst6> {{ {dst6} }}\n\
         pass out quick inet proto {{ tcp, udp }} from <veloce_webrtc_src4> to any no state\n\
         pass out quick inet6 proto {{ tcp, udp }} from <veloce_webrtc_src6> to any no state\n\
         pass out quick inet proto {{ tcp, udp }} from any to <veloce_webrtc_dst4> no state\n\
         pass out quick inet6 proto {{ tcp, udp }} from any to <veloce_webrtc_dst6> no state\n\
         pass out quick proto {{ tcp, udp }} from any to any user 0 no state\n\
         pass out quick proto udp from any to any port {{ 67, 547 }} no state\n"
    );
    if !udp_ports.is_empty() {
        rules += &format!(
            "pass out quick proto udp from any port {{ {} }} to any no state\n",
            port_list(udp_ports)
        );
    }
    if !tcp_ports.is_empty() {
        rules += &format!(
            "pass out quick proto tcp from any port {{ {} }} to any no state\n",
            port_list(tcp_ports)
        );
    }
    rules += &format!(
        "block drop out quick proto udp all\n\
         block drop out quick inet proto tcp from any to any port {{ {} }}\n\
         block drop out quick inet6 proto tcp from any to any port {{ {} }}\n",
        port_list(&STUN_PORTS),
        port_list(&STUN_PORTS),
    );
    rules
}

/// Local ports of the exempt process tree's open sockets.
#[cfg(unix)]
fn exempt_ports(pid: Option<u32>) -> (Vec<u16>, Vec<u16>) {
    let Some(pid) = pid else {
        return (vec![], vec![]);
    };
    #[cfg(target_os = "linux")]
    let (mut udp, mut tcp) = linux_exempt_ports(pid);
    #[cfg(target_os = "macos")]
    let (mut udp, mut tcp) = macos_exempt_ports(pid);
    for ports in [&mut udp, &mut tcp] {
        ports.retain(|port| *port != 0);
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(256);
    }
    (udp, tcp)
}

/// Descendant pids (including `pid`) from a pid/ppid listing.
#[cfg(unix)]
fn process_tree(pairs: &[(u32, u32)], pid: u32) -> Vec<u32> {
    let mut tree = vec![pid];
    let mut index = 0;
    while index < tree.len() {
        let parent = tree[index];
        index += 1;
        for (child, ppid) in pairs {
            if *ppid == parent && !tree.contains(child) {
                tree.push(*child);
            }
        }
    }
    tree
}

#[cfg(target_os = "linux")]
fn linux_exempt_ports(pid: u32) -> (Vec<u16>, Vec<u16>) {
    let mut pairs = vec![];
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(child) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) {
                // comm is parenthesised and may contain spaces.
                if let Some(rest) = stat.rsplit(") ").next() {
                    let mut fields = rest.split_whitespace();
                    let _state = fields.next();
                    if let Some(ppid) = fields.next().and_then(|f| f.parse::<u32>().ok()) {
                        pairs.push((child, ppid));
                    }
                }
            }
        }
    }
    let mut inodes = std::collections::HashSet::new();
    for owner in process_tree(&pairs, pid) {
        if let Ok(fds) = std::fs::read_dir(format!("/proc/{owner}/fd")) {
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    if let Some(inode) = target
                        .to_str()
                        .and_then(|t| t.strip_prefix("socket:["))
                        .and_then(|t| t.strip_suffix(']'))
                        .and_then(|t| t.parse::<u64>().ok())
                    {
                        inodes.insert(inode);
                    }
                }
            }
        }
    }
    let mut udp = vec![];
    let mut tcp = vec![];
    for file in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            udp.extend(parse_proc_net(&text, &inodes));
        }
    }
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            tcp.extend(parse_proc_net(&text, &inodes));
        }
    }
    (udp, tcp)
}

/// Local ports in /proc/net/{udp,tcp}{,6} rows owned by `inodes`.
#[cfg(unix)]
#[allow(dead_code)]
fn parse_proc_net(text: &str, inodes: &std::collections::HashSet<u64>) -> Vec<u16> {
    let mut ports = vec![];
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let inode = fields[9].parse::<u64>().unwrap_or(0);
        if !inodes.contains(&inode) {
            continue;
        }
        if let Some(port) = fields[1]
            .rsplit(':')
            .next()
            .and_then(|hex| u16::from_str_radix(hex, 16).ok())
        {
            ports.push(port);
        }
    }
    ports
}

#[cfg(target_os = "macos")]
fn macos_exempt_ports(pid: u32) -> (Vec<u16>, Vec<u16>) {
    let mut pairs = vec![];
    if let Ok(listing) = run_tool("/bin/ps", &["-axo", "pid=,ppid="], None) {
        for line in listing.lines() {
            let mut fields = line.split_whitespace();
            if let (Some(child), Some(ppid)) = (
                fields.next().and_then(|f| f.parse::<u32>().ok()),
                fields.next().and_then(|f| f.parse::<u32>().ok()),
            ) {
                pairs.push((child, ppid));
            }
        }
    }
    let pids = process_tree(&pairs, pid)
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    match run_tool("/usr/sbin/lsof", &["-nP", "-a", "-p", &pids, "-i"], None) {
        Ok(listing) => parse_lsof(&listing),
        Err(_) => (vec![], vec![]),
    }
}

/// Local UDP/TCP ports from `lsof -nP -i` output.
#[cfg(unix)]
#[allow(dead_code)]
fn parse_lsof(text: &str) -> (Vec<u16>, Vec<u16>) {
    let mut udp = vec![];
    let mut tcp = vec![];
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(node) = fields.iter().position(|f| *f == "UDP" || *f == "TCP") else {
            continue;
        };
        let Some(name) = fields.get(node + 1) else {
            continue;
        };
        let local = name.split("->").next().unwrap_or(name);
        if let Some(port) = local.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            if fields[node] == "UDP" {
                udp.push(port);
            } else {
                tcp.push(port);
            }
        }
    }
    (udp, tcp)
}

#[cfg(unix)]
fn install_unix(bypass_lan: bool, exempt_pid: Option<u32>) -> Result<WebRtcGuard> {
    let (udp_ports, tcp_ports) = exempt_ports(exempt_pid);
    #[cfg(target_os = "linux")]
    let (backend, token) = install_linux(bypass_lan, &udp_ports, &tcp_ports)?;
    #[cfg(target_os = "macos")]
    let (backend, token) = install_macos(bypass_lan, &udp_ports, &tcp_ports)?;
    let watchdog = spawn_watchdog(backend, token.as_deref());
    Ok(WebRtcGuard { backend, watchdog })
}

/// Remove a guard left behind by a crashed helper, if any.
#[cfg(unix)]
fn unix_clear_stale() {
    #[cfg(target_os = "linux")]
    {
        linux_cleanup_nft();
        linux_cleanup_iptables();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = run_tool("/sbin/pfctl", &["-a", PF_ANCHOR, "-F", "all"], None);
    }
}

#[cfg(unix)]
fn unix_cleanup(backend: UnixBackend, #[allow(unused_variables)] token: Option<&str>) {
    #[cfg(target_os = "linux")]
    match backend {
        UnixBackend::Nft => linux_cleanup_nft(),
        UnixBackend::Iptables => linux_cleanup_iptables(),
    }
    #[cfg(target_os = "macos")]
    {
        let _ = backend;
        let _ = run_tool("/sbin/pfctl", &["-a", PF_ANCHOR, "-F", "all"], None);
        if let Some(token) = token {
            let _ = run_tool("/sbin/pfctl", &["-X", token], None);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (backend, token);
}

/*
 * Watchdog: if the elevated helper dies without dropping the
 * guard (crash, SIGKILL), remove the firewall rules so UDP is
 * not blocked forever. The guard kills the watchdog on a normal
 * drop, before removing its own rules.
 */
#[cfg(unix)]
fn spawn_watchdog(backend: UnixBackend, token: Option<&str>) -> Option<std::process::Child> {
    let name = match backend {
        #[cfg(target_os = "linux")]
        UnixBackend::Nft => "nft",
        #[cfg(target_os = "linux")]
        UnixBackend::Iptables => "iptables",
        #[cfg(target_os = "macos")]
        UnixBackend::Pf => "pf",
    };
    let exe = std::env::current_exe().ok()?;
    std::process::Command::new(exe)
        .args([
            "--webrtc-watch",
            &std::process::id().to_string(),
            name,
            token.unwrap_or("-"),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()
}

/// Watchdog entry point; true when `args` named it.
#[cfg(unix)]
pub fn watchdog(args: &[String]) -> bool {
    if args.first().map(String::as_str) != Some("--webrtc-watch") || args.len() != 4 {
        return false;
    }
    let Ok(helper) = args[1].parse::<i32>() else {
        return true;
    };
    while unsafe { libc::kill(helper, 0) } == 0 {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    #[cfg(target_os = "linux")]
    match args[2].as_str() {
        "nft" => linux_cleanup_nft(),
        "iptables" => linux_cleanup_iptables(),
        _ => {}
    }
    #[cfg(target_os = "macos")]
    if args[2] == "pf" {
        let token = (args[3] != "-").then_some(args[3].as_str());
        unix_cleanup(UnixBackend::Pf, token);
    }
    true
}

#[cfg(target_os = "linux")]
fn linux_cleanup_nft() {
    if let Some(nft) = tool_path(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]) {
        let _ = run_tool(&nft, &["delete", "table", "inet", NFT_TABLE], None);
    }
}

#[cfg(target_os = "linux")]
fn install_linux(
    bypass_lan: bool,
    udp_ports: &[u16],
    tcp_ports: &[u16],
) -> Result<(UnixBackend, Option<String>)> {
    // Clear anything a crashed helper left, whichever backend
    // it used, so a stale guard can never stack or linger.
    linux_cleanup_nft();
    linux_cleanup_iptables();
    let mut errors = vec![];
    if let Some(nft) = tool_path(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]) {
        let rules = linux_nft_rules(bypass_lan, udp_ports, tcp_ports);
        match run_tool(&nft, &["-f", "-"], Some(&rules)) {
            Ok(_) => {
                // Confirm the table really landed before trusting it.
                match run_tool(&nft, &["list", "table", "inet", NFT_TABLE], None) {
                    Ok(listing) if listing.contains("drop") => {
                        return Ok((UnixBackend::Nft, None));
                    }
                    Ok(_) => errors.push("nft table missing after install".to_string()),
                    Err(e) => errors.push(e),
                }
                linux_cleanup_nft();
            }
            Err(e) => errors.push(e),
        }
    } else {
        errors.push("nftables (nft) not found".to_string());
    }
    match install_iptables(bypass_lan, udp_ports, tcp_ports) {
        Ok(()) => Ok((UnixBackend::Iptables, None)),
        Err(e) => {
            errors.push(e);
            Err(guard_error(&errors.join("; ")))
        }
    }
}

#[cfg(target_os = "linux")]
fn iptables_tools() -> Option<(String, Option<String>)> {
    let v4 = tool_path(&["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"])?;
    let v6 = tool_path(&[
        "/usr/sbin/ip6tables",
        "/sbin/ip6tables",
        "/usr/bin/ip6tables",
    ]);
    Some((v4, v6))
}

#[cfg(target_os = "linux")]
fn linux_cleanup_iptables() {
    if let Some((v4, v6)) = iptables_tools() {
        for tool in std::iter::once(&v4).chain(v6.iter()) {
            // Remove every jump we may have inserted, then the chain.
            while run_tool(tool, &["-D", "OUTPUT", "-j", IPT_CHAIN], None).is_ok() {}
            let _ = run_tool(tool, &["-F", IPT_CHAIN], None);
            let _ = run_tool(tool, &["-X", IPT_CHAIN], None);
        }
    }
}

#[cfg(target_os = "linux")]
fn install_iptables(bypass_lan: bool, udp_ports: &[u16], tcp_ports: &[u16]) -> Result<()> {
    let Some((v4, v6)) = iptables_tools() else {
        return Err("iptables not found".to_string());
    };
    // IPv6 must be covered too when the kernel has it; a v4-only
    // guard would still leak over IPv6.
    let has_v6 = Path::new("/proc/net/if_inet6").exists();
    if has_v6 && v6.is_none() {
        return Err("ip6tables not found".to_string());
    }
    let attempt = (|| -> std::result::Result<(), String> {
        install_iptables_family(&v4, false, bypass_lan, udp_ports, tcp_ports)?;
        if has_v6 {
            install_iptables_family(
                v6.as_deref().unwrap(),
                true,
                bypass_lan,
                udp_ports,
                tcp_ports,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = attempt {
        linux_cleanup_iptables();
        return Err(e);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_iptables_family(
    tool: &str,
    v6: bool,
    bypass_lan: bool,
    udp_ports: &[u16],
    tcp_ports: &[u16],
) -> std::result::Result<(), String> {
    let add = |args: &[&str]| run_tool(tool, args, None).map(|_| ());
    add(&["-N", IPT_CHAIN])?;
    let rule = |args: &[&str]| {
        let mut full = vec!["-A", IPT_CHAIN];
        full.extend(args);
        add(&full)
    };
    rule(&["-o", "lo", "-j", "RETURN"])?;
    if v6 {
        rule(&["-s", "::1/128", "-j", "RETURN"])?;
        rule(&["-s", &format!("{TUN_V6}/128"), "-j", "RETURN"])?;
        rule(&["-d", "::1/128", "-j", "RETURN"])?;
    } else {
        rule(&["-s", "127.0.0.0/8", "-j", "RETURN"])?;
        rule(&["-s", &format!("{TUN_V4}/32"), "-j", "RETURN"])?;
        rule(&["-d", "127.0.0.0/8", "-j", "RETURN"])?;
    }
    rule(&["-m", "owner", "--uid-owner", "0", "-j", "RETURN"])?;
    // multiport matches at most 15 ports per rule.
    for (proto, ports) in [("udp", udp_ports), ("tcp", tcp_ports)] {
        for chunk in ports.chunks(15) {
            rule(&[
                "-p",
                proto,
                "-m",
                "multiport",
                "--sports",
                &port_list(chunk).replace(' ', ""),
                "-j",
                "RETURN",
            ])?;
        }
    }
    rule(&[
        "-p",
        "udp",
        "-m",
        "multiport",
        "--dports",
        if v6 { "547" } else { "67" },
        "-j",
        "RETURN",
    ])?;
    if bypass_lan {
        let nets: &[&str] = if v6 {
            &["fe80::/10", "fc00::/7"]
        } else {
            &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
            ]
        };
        for net in nets {
            rule(&["-d", net, "-j", "RETURN"])?;
        }
    }
    rule(&["-p", "udp", "-j", "DROP"])?;
    rule(&[
        "-p",
        "tcp",
        "-m",
        "multiport",
        "--dports",
        &port_list(&STUN_PORTS).replace(' ', ""),
        "-j",
        "DROP",
    ])?;
    add(&["-I", "OUTPUT", "1", "-j", IPT_CHAIN])
}

#[cfg(target_os = "macos")]
fn install_macos(
    bypass_lan: bool,
    udp_ports: &[u16],
    tcp_ports: &[u16],
) -> Result<(UnixBackend, Option<String>)> {
    let pfctl = "/sbin/pfctl";
    // Enable pf with a reference token so dropping the guard
    // only undoes our own enable, never the system's.
    let enabled = run_tool(pfctl, &["-E"], None).map_err(|e| guard_error(&e))?;
    let token = enabled
        .lines()
        .find_map(|line| line.split("Token").nth(1))
        .and_then(|rest| rest.split_whitespace().last())
        .map(str::to_string);
    let attempt = (|| -> std::result::Result<(), String> {
        // Our anchor only runs if the main ruleset evaluates
        // com.apple/* (the stock /etc/pf.conf does). Load the
        // stock file once if the main ruleset is empty or lacks
        // the anchor point; fail closed if it still does.
        let main = run_tool(pfctl, &["-s", "rules"], None).unwrap_or_default();
        if !main.contains("com.apple") {
            run_tool(pfctl, &["-f", "/etc/pf.conf"], None)?;
            let main = run_tool(pfctl, &["-s", "rules"], None).unwrap_or_default();
            if !main.contains("com.apple") {
                return Err("main pf ruleset has no com.apple anchor".to_string());
            }
        }
        let rules = macos_pf_rules(bypass_lan, udp_ports, tcp_ports);
        run_tool(pfctl, &["-a", PF_ANCHOR, "-f", "-"], Some(&rules))?;
        let loaded = run_tool(pfctl, &["-a", PF_ANCHOR, "-s", "rules"], None)?;
        if !loaded.contains("block") {
            return Err("pf anchor empty after install".to_string());
        }
        Ok(())
    })();
    match attempt {
        Ok(()) => Ok((UnixBackend::Pf, token)),
        Err(e) => {
            unix_cleanup(UnixBackend::Pf, token.as_deref());
            Err(guard_error(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(settings: serde_json::Value) -> Request {
        Request {
            node: json!({}),
            settings,
            aether_port: None,
            chain_port: None,
            data_dir: None,
            chain_node: None,
        }
    }

    #[test]
    fn guard_plan_follows_mode_and_route() {
        // Default route (missing key) in TUN mode: guard on.
        assert_eq!(
            plan(&req(json!({"mode": "tun"})), false),
            Plan::On { bypass_lan: false }
        );
        assert_eq!(
            plan(
                &req(json!({"mode": "tun", "webrtc": "block", "bypassLan": true})),
                false
            ),
            Plan::On { bypass_lan: true }
        );
        // Direct route and non-TUN modes: no guard.
        assert_eq!(
            plan(&req(json!({"mode": "tun", "webrtc": "direct"})), false),
            Plan::Off
        );
        assert_eq!(
            plan(&req(json!({"mode": "system", "webrtc": "proxy"})), false),
            Plan::Off
        );
        assert_eq!(
            plan(&req(json!({"mode": "proxy", "webrtc": "block"})), false),
            Plan::Off
        );
        // Delay-test probes never install the guard.
        assert_eq!(
            plan(&req(json!({"mode": "tun", "webrtc": "proxy"})), true),
            Plan::Off
        );
    }
    #[cfg(unix)]
    #[test]
    fn linux_and_macos_rules_mirror_the_guard() {
        let nft = linux_nft_rules(true, &[40000], &[40001]);
        for needle in [
            "meta oifname \"lo\" return",
            "172.28.239.1",
            "fdfe:dcba:9876::1",
            "meta skuid 0 return",
            "udp sport { 40000 } return",
            "tcp sport { 40001 } return",
            "udp dport { 67, 547 } return",
            "192.168.0.0/16",
            "meta l4proto udp drop",
            "tcp dport { 3478, 5349, 19302, 19305 } drop",
        ] {
            assert!(nft.contains(needle), "nft rules missing {needle}:\n{nft}");
        }
        // Without LAN bypass, private destinations are not exempt.
        assert!(!linux_nft_rules(false, &[], &[]).contains("192.168.0.0/16"));

        let pf = macos_pf_rules(true, &[40000], &[40001]);
        for needle in [
            "block drop out quick inet proto tcp",
            "block drop out quick inet6 proto tcp",
            "table <veloce_webrtc_src4>",
            "pass out quick proto udp from any port { 40000 } to any",
            "pass out quick proto tcp from any port { 40001 } to any",
            "user 0",
            "block drop out quick proto udp all",
            "port { 3478, 5349, 19302, 19305 }",
            "192.168.0.0/16",
        ] {
            assert!(pf.contains(needle), "pf rules missing {needle}:\n{pf}");
        }
        assert!(!macos_pf_rules(false, &[], &[]).contains("192.168.0.0/16"));
        assert!(
            !macos_pf_rules(false, &[], &[]).contains("port !=")
                || macos_pf_rules(false, &[], &[]).contains("port != { 67, 547 }")
        );
    }

    #[cfg(unix)]
    #[test]
    fn exempt_port_parsers_read_local_ports() {
        let inodes: std::collections::HashSet<u64> = [111, 222].into_iter().collect();
        let proc_net = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0100007F:9C40 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 111 1 0000000000000000 100 0 0 10 0\n\
             1: 0100007F:0050 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 999 1 0000000000000000 100 0 0 10 0\n";
        assert_eq!(parse_proc_net(proc_net, &inodes), vec![0x9c40]);

        let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
            aether 10 hossein 5u IPv4 0x1 0t0 UDP 192.168.1.2:40000->1.2.3.4:443\n\
            psiphon 11 hossein 6u IPv6 0x2 0t0 TCP [fd00::2]:40001->[2606::1]:443 (ESTABLISHED)\n\
            aether 10 hossein 7u IPv4 0x3 0t0 UDP *:40002\n";
        assert_eq!(parse_lsof(lsof), (vec![40000, 40002], vec![40001]));

        assert_eq!(
            process_tree(&[(2, 1), (3, 2), (4, 1), (5, 9)], 1),
            vec![1, 2, 4, 3]
        );
    }
}
