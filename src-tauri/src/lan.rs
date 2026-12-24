//! LAN/Wi-Fi sharing: an app-owned TCP forwarder in front of the
//! core's mixed (SOCKS5 + HTTP) inbound, so sharing can offer a
//! protocol choice (mixed/socks/http), a bind address (LAN only or
//! all interfaces), a custom port and optional username/password
//! authentication, and can start/stop live while connected. With
//! auth on, SOCKS5 clients must pass the username/password
//! handshake and HTTP clients must send Proxy-Authorization; both
//! are checked here and the connection is then relayed to the core
//! without credentials. The forwarder only ever dials the loopback
//! mixed inbound, so TUN mode cannot loop it back into itself.
use crate::{config, Result};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

#[derive(Clone)]
pub struct Policy {
    pub protocol: String, // mixed | socks | http
    pub bind: String,     // lan | all
    pub port: u16,
    pub auth: bool,
    pub username: String,
    pub password: String,
}
impl Policy {
    /// Validate the LAN sharing settings sent by the frontend.
    pub fn parse(settings: &Value) -> Result<Self> {
        let protocol = settings["lanProtocol"]
            .as_str()
            .unwrap_or("mixed")
            .to_owned();
        if !matches!(protocol.as_str(), "mixed" | "socks" | "http") {
            return Err("Invalid LAN protocol".into());
        }
        let bind = settings["lanBind"].as_str().unwrap_or("all").to_owned();
        if !matches!(bind.as_str(), "lan" | "all") {
            return Err("Invalid LAN bind address".into());
        }
        let port = config::number(settings, "lanPort", 1024, 65535)? as u16;
        let auth = settings["lanAuth"] == true;
        let username = settings["lanUsername"]
            .as_str()
            .unwrap_or("veloce")
            .trim()
            .to_owned();
        let password = settings["password"].as_str().unwrap_or("").to_owned();
        if auth {
            if username.is_empty() || username.chars().any(|c| c.is_whitespace() || c == ':') {
                return Err("Invalid LAN username".into());
            }
            if !(8..=128).contains(&password.chars().count()) {
                return Err("LAN password must contain 8–128 characters".into());
            }
        }
        Ok(Self {
            protocol,
            bind,
            port,
            auth,
            username,
            password,
        })
    }
    fn bind_addr(&self) -> Result<String> {
        if self.bind == "lan" {
            config::lan().ok_or_else(|| "No private IPv4 address".to_owned())
        } else {
            Ok("0.0.0.0".into())
        }
    }
}

pub struct LanShare {
    stop: Arc<AtomicBool>,
    pub policy: Policy,
    pub upstream: u16,
}
static SLOT: Mutex<Option<LanShare>> = Mutex::new(None);

/// Current LAN sharing state for the settings screen.
pub fn status() -> Value {
    match SLOT.lock() {
        Ok(slot) => match slot.as_ref() {
            Some(share) => json!({
                "active": true,
                "protocol": share.policy.protocol,
                "bind": share.policy.bind,
                "port": share.policy.port,
                "auth": share.policy.auth,
                "lan": config::lan(),
            }),
            None => json!({"active": false, "lan": config::lan()}),
        },
        Err(_) => json!({"active": false, "lan": config::lan()}),
    }
}
/// Stop LAN sharing if it is running; safe to call when it is not.
pub fn stop() {
    if let Ok(mut slot) = SLOT.lock() {
        if let Some(share) = slot.take() {
            share.stop.store(true, Ordering::SeqCst);
            // Wake the accept loop so it notices the stop flag.
            let _ = TcpStream::connect(("127.0.0.1", share.policy.port));
        }
    }
}
// Throws when the port cannot be bound, so the caller surfaces a
// clear error instead of claiming sharing is on.
pub fn start(policy: Policy, upstream: u16) -> Result<Value> {
    stop();
    let listener = TcpListener::bind((policy.bind_addr()?.as_str(), policy.port))
        .map_err(|_| format!("LAN port {} is already in use", policy.port))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag = stop_flag.clone();
    let shared = policy.clone();
    thread::spawn(move || {
        for client in listener.incoming() {
            if flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(client) = client else { continue };
            let policy = shared.clone();
            thread::spawn(move || handle(client, &policy, upstream));
        }
    });
    if let Ok(mut slot) = SLOT.lock() {
        *slot = Some(LanShare {
            stop: stop_flag,
            policy,
            upstream,
        });
    }
    Ok(status())
}

fn handle(client: TcpStream, policy: &Policy, upstream: u16) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(peek) = client.try_clone() else {
        return;
    };
    let mut first = [0u8; 1];
    if peek.peek(&mut first).is_err() {
        return;
    }
    let socks = first[0] == 0x05;
    match policy.protocol.as_str() {
        "socks" if !socks => return,
        "http" if socks => return,
        _ => {}
    }
    if policy.auth && socks {
        let mut reader = BufReader::new(match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        });
        let mut writer = match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        };
        if !socks_auth(&mut reader, &mut writer, policy) {
            return;
        }
        // The greeting was consumed, so the upstream needs its own
        // no-auth greeting before the request.
        relay(client, Some(reader), upstream, true, None);
    } else if policy.auth {
        let mut reader = BufReader::new(match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        });
        let mut writer = match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        };
        let Some(head) = http_auth(&mut reader, &mut writer, policy) else {
            return;
        };
        relay(client, Some(reader), upstream, false, Some(head));
    } else {
        relay(client, None, upstream, false, None);
    }
}

fn relay(
    client: TcpStream,
    mut buffered: Option<BufReader<TcpStream>>,
    upstream: u16,
    socks_greeting: bool,
    head: Option<Vec<u8>>,
) {
    let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)) else {
        return;
    };
    let _ = server.set_nodelay(true);
    let _ = client.set_nodelay(true);
    if socks_greeting && server.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return;
    }
    if let Some(head) = head {
        if server.write_all(&head).is_err() {
            return;
        }
    }
    let Ok(mut server_read) = server.try_clone() else {
        return;
    };
    let Ok(mut client_write) = client.try_clone() else {
        return;
    };
    let back = thread::spawn(move || {
        let _ = std::io::copy(&mut server_read, &mut client_write);
        let _ = client_write.shutdown(Shutdown::Write);
    });
    // Anything already buffered by the auth reader goes first.
    if let Some(reader) = buffered.as_mut() {
        let pending = reader.buffer().to_vec();
        if !pending.is_empty() && server.write_all(&pending).is_err() {
            return;
        }
        let _ = std::io::copy(reader, &mut server);
    } else {
        let mut client_read = match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        };
        let _ = std::io::copy(&mut client_read, &mut server);
    }
    let _ = server.shutdown(Shutdown::Write);
    let _ = back.join();
}

fn read_exact(reader: &mut (impl Read + ?Sized), buf: &mut [u8]) -> bool {
    reader.read_exact(buf).is_ok()
}
// SOCKS5 username/password (RFC 1929). Consumes the greeting and
// auth sub-negotiation; the request itself is relayed.
fn socks_auth(reader: &mut impl Read, writer: &mut impl Write, policy: &Policy) -> bool {
    let mut head = [0u8; 2];
    if !read_exact(reader, &mut head) || head[0] != 0x05 {
        return false;
    }
    let mut methods = vec![0u8; head[1] as usize];
    if !read_exact(reader, &mut methods) {
        return false;
    }
    if !methods.contains(&0x02) {
        let _ = writer.write_all(&[0x05, 0xFF]);
        return false;
    }
    if writer.write_all(&[0x05, 0x02]).is_err() {
        return false;
    }
    let mut version = [0u8; 1];
    if !read_exact(reader, &mut version) || version[0] != 0x01 {
        return false;
    }
    let read_text = |reader: &mut dyn Read| -> Option<String> {
        let mut len = [0u8; 1];
        if !read_exact(reader, &mut len) {
            return None;
        }
        let mut bytes = vec![0u8; len[0] as usize];
        if !read_exact(reader, &mut bytes) {
            return None;
        }
        String::from_utf8(bytes).ok()
    };
    let user = read_text(reader);
    let pass = read_text(reader);
    let ok = user.as_deref() == Some(policy.username.as_str())
        && pass.as_deref() == Some(policy.password.as_str());
    let _ = writer.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]);
    ok
}
// HTTP proxy auth: check Proxy-Authorization, strip it, and return
// the rewritten request head to relay. 407 when missing/wrong.
fn http_auth(
    reader: &mut BufReader<TcpStream>,
    writer: &mut impl Write,
    policy: &Policy,
) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut authorized = false;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if head.len() + line.len() > 65536 {
            return None;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            head.extend_from_slice(b"\r\n");
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                authorized = basic_auth_ok(value.trim(), policy);
                continue; // never forwarded upstream
            }
        }
        head.extend_from_slice(trimmed.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !authorized {
        let _ = writer.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Veloce\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return None;
    }
    Some(head)
}
fn basic_auth_ok(value: &str, policy: &Policy) -> bool {
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return false;
    };
    let Some(decoded) = base64_decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    text == format!("{}:{}", policy.username, policy.password)
}
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut values = [0u8; 4];
        let mut padding = 0;
        for (i, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                padding += 1;
            } else {
                if padding > 0 || table[*byte as usize] == 255 {
                    return None;
                }
                values[i] = table[*byte as usize];
            }
        }
        if padding > 2 {
            return None;
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if padding < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        }
        if padding < 1 {
            out.push((values[2] << 6) | values[3]);
        }
    }
    Some(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            protocol: "mixed".into(),
            bind: "all".into(),
            port: 2080,
            auth: true,
            username: "veloce".into(),
            password: "correct horse".into(),
        }
    }
    #[test]
    fn policy_validation() {
        let ok = json!({"lanProtocol":"socks","lanBind":"lan","lanPort":2080,"lanAuth":true,"lanUsername":"veloce","password":"12345678"});
        assert!(Policy::parse(&ok).is_ok());
        for bad in [
            json!({"lanProtocol":"udp","lanPort":2080}),
            json!({"lanBind":"wan","lanPort":2080}),
            json!({"lanPort":80}),
            json!({"lanPort":2080,"lanAuth":true,"lanUsername":"a b","password":"12345678"}),
            json!({"lanPort":2080,"lanAuth":true,"lanUsername":"veloce","password":"short"}),
        ] {
            assert!(Policy::parse(&bad).is_err());
        }
        // Auth off needs no password at all.
        assert!(Policy::parse(&json!({"lanPort":2080,"lanAuth":false})).is_ok());
    }
    #[test]
    fn socks_and_http_auth() {
        let policy = policy();
        let mut greeting = vec![0x05, 0x02, 0x00, 0x02, 0x01, 6];
        greeting.extend_from_slice(b"veloce");
        greeting.push(13);
        greeting.extend_from_slice(b"correct horse");
        let mut reader = std::io::Cursor::new(greeting);
        let mut writer = Vec::new();
        assert!(socks_auth(&mut reader, &mut writer, &policy));
        assert_eq!(writer, vec![0x05, 0x02, 0x01, 0x00]);
        let mut wrong = std::io::Cursor::new(vec![0x05, 0x01, 0x00]);
        let mut writer = Vec::new();
        assert!(!socks_auth(&mut wrong, &mut writer, &policy));
        assert_eq!(writer, vec![0x05, 0xFF]);
        assert!(basic_auth_ok("Basic dmVsb2NlOmNvcnJlY3QgaG9yc2U=", &policy));
        assert!(!basic_auth_ok("Basic dmVsb2NlOndyb25n", &policy));
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("!!!").is_none());
    }
}
