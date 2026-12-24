/*!
 * Windows WebRTC leak guard for VPN (TUN) mode.
 *
 * Browsers gather ICE candidates per interface: Chrome binds a UDP
 * socket to every local address, including the physical adapter.
 * Windows' strong-host send model then forces that socket out of
 * the physical interface, bypassing the TUN default route entirely,
 * so the STUN request never reaches the core and no route rule can
 * see it — the leak test shows the real public IP even though the
 * WebRTC route is "Through proxy". sing-tun's strict_route WFP
 * filters only block DNS (port 53) off-TUN, not STUN.
 *
 * While a TUN session runs with WebRTC route proxy/block, the
 * elevated helper therefore installs dynamic-session WFP filters
 * that block outbound UDP (all ports, so ICE media to arbitrary
 * peer ports is covered too) and TCP to the STUN/TURN ports,
 * except traffic whose local address is the TUN or loopback, the
 * bundled core/child processes that must dial out directly
 * (Veloce itself, Aether, Psiphon, Tor, lyrebird), DHCP, and —
 * when LAN bypass is on — private remote addresses. STUN from
 * the TUN-bound candidate still enters the core and follows the
 * WebRTC route rule; with a TCP-only server or Tor it fails
 * closed instead of leaking. The dynamic session removes every
 * filter when the guard drops (disconnect, switch, helper exit
 * or crash), so nothing persists.
 *
 * Other platforms and the System Proxy / Proxy service modes have
 * no equivalent guard here; the route rule still applies to
 * traffic that reaches the core.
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
    if probe || s["mode"] != "tun" || s["webrtc"] == "direct" {
        return Plan::Off;
    }
    Plan::On {
        bypass_lan: s["bypassLan"] == true,
    }
}

/// A live guard; dropping it removes the WFP filters (Windows) or
/// does nothing (other platforms).
pub struct WebRtcGuard {
    #[cfg(windows)]
    engine: isize,
}

impl Drop for WebRtcGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(
                self.engine as _,
            );
        }
    }
}

/// Install the guard for a TUN session, if the plan calls for it.
/// Called by the elevated helper before the core starts, so there
/// is no window where the TUN is up but the guard is not. Failing
/// to install fails the connect (fail closed); choosing the
/// Direct WebRTC route skips the guard entirely.
pub fn install(req: &Request, root: &Path, probe: bool) -> Result<Option<WebRtcGuard>> {
    match plan(req, probe) {
        Plan::Off => Ok(None),
        Plan::On { bypass_lan } => {
            #[cfg(windows)]
            {
                install_windows(bypass_lan, root).map(Some)
            }
            #[cfg(not(windows))]
            {
                let _ = (bypass_lan, root);
                Ok(None)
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
}
