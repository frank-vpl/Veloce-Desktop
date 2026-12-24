/*!
 * Operating-system proxy control (Windows registry, GNOME, macOS).
 *
 * Snapshot before changing any setting. In particular preserve PAC
 * and per-scheme settings: the previous values are written to a
 * restore file first, so a crash or a later launch can always put
 * the system proxy back exactly as it was found.
 */
use crate::{err, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
#[derive(Serialize, Deserialize)]
pub struct Proxy {
    port: u16,
    old: Vec<Vec<String>>,
}
#[cfg(not(windows))]
fn command(name: &str, args: &[&str]) -> Result<String> {
    let output = std::process::Command::new(name)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(err)?;
    if !output.status.success() {
        return Err(format!("System proxy operation failed ({name})"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
#[cfg(target_os = "linux")]
impl Proxy {
    fn capture(port: u16) -> Result<Self> {
        let mut old = vec![];
        for kind in ["http", "https", "socks", ""] {
            let key = if kind.is_empty() {
                "org.gnome.system.proxy".into()
            } else {
                format!("org.gnome.system.proxy.{kind}")
            };
            for field in if kind.is_empty() {
                vec!["mode"]
            } else {
                vec!["host", "port"]
            } {
                let value = command("gsettings", &["get", &key, field])?;
                old.push(vec![key.clone(), field.into(), value]);
            }
        }
        Ok(Self { port, old })
    }
    fn apply(&self, restore: bool) -> Result<()> {
        for row in &self.old {
            let value = if restore {
                row[2].clone()
            } else {
                match row[1].as_str() {
                    "host" => "'127.0.0.1'".into(),
                    "port" => self.port.to_string(),
                    _ => "'manual'".into(),
                }
            };
            command("gsettings", &["set", &row[0], &row[1], &value])?;
            if command("gsettings", &["get", &row[0], &row[1]])? != value {
                return Err("Desktop did not accept the proxy setting".into());
            }
        }
        Ok(())
    }
    fn owned(&self) -> bool {
        Self::capture(self.port).is_ok_and(|p| {
            p.old[0][2] == "'127.0.0.1'"
                && p.old[1][2] == self.port.to_string()
                && p.old[6][2] == "'manual'"
        })
    }
}
#[cfg(windows)]
impl Proxy {
    fn registry() -> Result<winreg::RegKey> {
        use winreg::{enums::*, RegKey};
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                KEY_READ | KEY_WRITE,
            )
            .map_err(err)
    }
    fn capture(port: u16) -> Result<Self> {
        let r = Self::registry()?;
        if r.get_value::<String, _>("AutoConfigURL")
            .is_ok_and(|x| !x.is_empty())
        {
            return Err("Turn off the PAC script before using System Proxy".into());
        }
        let mut old = vec![];
        for key in ["ProxyServer", "ProxyOverride", "ProxyEnable"] {
            let val = if key == "ProxyEnable" {
                r.get_value::<u32, _>(key).map(|x| x.to_string())
            } else {
                r.get_value::<String, _>(key)
            };
            let mut row = vec![key.to_string()];
            match val {
                Ok(x) => row.push(x),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
            old.push(row)
        }
        Ok(Self { port, old })
    }
    fn apply(&self, restore: bool) -> Result<()> {
        #[link(name = "wininet")]
        extern "system" {
            fn InternetSetOptionW(h: usize, option: u32, data: usize, len: u32) -> i32;
        }
        let r = Self::registry()?;
        for row in &self.old {
            let k = &row[0];
            if restore && row.len() == 1 {
                match r.delete_value(k) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.to_string()),
                }
                continue;
            }
            let value = if restore {
                row[1].clone()
            } else {
                match k.as_str() {
                    "ProxyServer" => format!("127.0.0.1:{}", self.port),
                    "ProxyOverride" => "localhost;127.*;[::1];<local>".into(),
                    _ => "1".into(),
                }
            };
            if k == "ProxyEnable" {
                r.set_value(k, &value.parse::<u32>().map_err(err)?)
                    .map_err(err)?
            } else {
                r.set_value(k, &value).map_err(err)?
            }
        }
        unsafe {
            InternetSetOptionW(0, 39, 0, 0);
            InternetSetOptionW(0, 37, 0, 0);
        }
        Ok(())
    }
    fn owned(&self) -> bool {
        Self::registry().is_ok_and(|r| {
            r.get_value::<String, _>("ProxyServer").ok() == Some(format!("127.0.0.1:{}", self.port))
                && r.get_value::<u32, _>("ProxyEnable").ok() == Some(1)
        })
    }
}
#[cfg(target_os = "macos")]
impl Proxy {
    fn capture(port: u16) -> Result<Self> {
        let route = command("/sbin/route", &["-n", "get", "default"])?;
        let dev = route
            .lines()
            .find_map(|x| x.trim().strip_prefix("interface: "))
            .ok_or("No default interface")?;
        let list = command("/usr/sbin/networksetup", &["-listnetworkserviceorder"])?;
        let pair = list
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|p| p[1].contains(&format!("Device: {dev})")))
            .map(|p| p[0].to_owned())
            .ok_or("Missing network service")?;
        let service = pair.split_once(") ").ok_or("Unknown network service")?.1;
        let mut old = vec![];
        for kind in ["webproxy", "securewebproxy", "socksfirewallproxy"] {
            let info = command("/usr/sbin/networksetup", &[&format!("-get{kind}"), service])?;
            let field = |key: &str| {
                info.lines()
                    .find_map(|x| x.strip_prefix(key))
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            if field("Authenticated Proxy Enabled:") == "1" {
                return Err("Existing proxy requires authentication".into());
            }
            old.push(vec![
                service.into(),
                kind.into(),
                field("Enabled:"),
                field("Server:"),
                field("Port:"),
            ])
        }
        Ok(Self { port, old })
    }
    fn apply(&self, restore: bool) -> Result<()> {
        for r in &self.old {
            let port = self.port.to_string();
            let (host, p) = if restore {
                (r[3].as_str(), r[4].as_str())
            } else {
                ("127.0.0.1", port.as_str())
            };
            let op = format!("-set{}", r[1]);
            if !host.is_empty() {
                command("/usr/sbin/networksetup", &[&op, &r[0], host, p])?;
            }
            let on = if !restore || r[2] == "Yes" {
                "on"
            } else {
                "off"
            };
            command(
                "/usr/sbin/networksetup",
                &[&format!("{op}state"), &r[0], on],
            )?;
        }
        Ok(())
    }
    fn owned(&self) -> bool {
        Self::capture(self.port)
            .is_ok_and(|p| p.old[0][3] == "127.0.0.1" && p.old[0][4] == self.port.to_string())
    }
}
impl Proxy {
    /// Snapshot the system proxy, point it at the core, and verify.
    pub fn start(base: &Path, port: u16) -> Result<()> {
        Self::restore(base)?;
        let proxy = Self::capture(port)?;
        let path = base.join("proxy-restore.json");
        fs::write(&path, serde_json::to_vec(&proxy).map_err(err)?).map_err(err)?;
        if let Err(e) = proxy.apply(false).and_then(|_| {
            if proxy.owned() {
                Ok(())
            } else {
                Err("System proxy verification failed".into())
            }
        }) {
            proxy.apply(true)?;
            fs::remove_file(path).map_err(err)?;
            return Err(e);
        }
        Ok(())
    }
    /// Put the snapshotted system proxy settings back, if any.
    pub fn restore(base: &Path) -> Result<()> {
        let path = base.join("proxy-restore.json");
        if path.try_exists().map_err(err)? {
            let proxy: Proxy =
                serde_json::from_slice(&fs::read(&path).map_err(err)?).map_err(err)?;
            if proxy.owned() {
                proxy.apply(true)?
            }
            fs::remove_file(path).map_err(err)?;
        }
        Ok(())
    }
}
