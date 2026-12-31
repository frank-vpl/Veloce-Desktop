//! A short-lived, read-only page in the user's ordinary browser. It requests a
//! fresh browser position; it never receives VPN coordinates or browser data.
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(600);
const MAX_HEADERS: usize = 8192;

pub struct Page {
    address: SocketAddr,
    expires: Instant,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Page {
    pub fn start() -> io::Result<Self> {
        Self::start_for(LIFETIME)
    }

    fn start_for(lifetime: Duration) -> io::Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let expires = Instant::now() + lifetime;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::Builder::new()
            .name("maps-location-page".into())
            .spawn(move || {
                while !stopping.load(Ordering::Acquire) && Instant::now() < expires {
                    match listener.accept() {
                        Ok((mut stream, peer)) if peer.ip().is_loopback() => {
                            let _ = serve(&mut stream, address);
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            address,
            expires,
            stop,
            worker: Some(worker),
        })
    }

    pub fn alive(&self) -> bool {
        Instant::now() < self.expires
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
    }

    pub fn url(&self, language: &str) -> String {
        let language = match language {
            "fa" | "ar" | "de" | "ru" | "tr" | "zh" => language,
            _ => "en",
        };
        format!("http://{}/maps-location/#{language}", self.address)
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn reply(
    stream: &mut TcpStream,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\nX-DNS-Prefetch-Control: off\r\n\
         Permissions-Policy: geolocation=(self)\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; \
         connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
        body.len()
    )?;
    if !head {
        stream.write_all(body)?;
    }
    Ok(())
}

fn serve(stream: &mut TcpStream, address: SocketAddr) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    stream.set_write_timeout(Some(Duration::from_millis(250)))?;
    let mut request = Vec::new();
    let mut block = [0; 1024];
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if Instant::now() >= deadline {
            return reply(stream, "408 Request Timeout", "text/plain", b"", false);
        }
        let n = stream.read(&mut block)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&block[..n]);
        if request.len() > MAX_HEADERS {
            return reply(
                stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"",
                false,
            );
        }
        if request.windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    let Ok(request) = std::str::from_utf8(&request) else {
        return reply(stream, "400 Bad Request", "text/plain", b"", false);
    };
    let mut lines = request.split("\r\n");
    let first = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>();
    if first.len() != 3 || !matches!(first[2], "HTTP/1.1" | "HTTP/1.0") {
        return reply(stream, "400 Bad Request", "text/plain", b"", false);
    }
    let head = first[0] == "HEAD";
    if !matches!(first[0], "GET" | "HEAD") {
        return reply(stream, "405 Method Not Allowed", "text/plain", b"", head);
    }
    let expected_host = address.to_string();
    let expected_origin = format!("http://{address}");
    let mut hosts = 0;
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return reply(stream, "400 Bad Request", "text/plain", b"", head);
        };
        let value = value.trim();
        let forbidden = match name.to_ascii_lowercase().as_str() {
            "host" => {
                hosts += 1;
                value != expected_host || hosts != 1
            }
            "origin" => value != expected_origin,
            "sec-fetch-site" => !matches!(value, "none" | "same-origin"),
            "content-length" => value != "0",
            "transfer-encoding" => true,
            _ => false,
        };
        if forbidden {
            return reply(stream, "403 Forbidden", "text/plain", b"", head);
        }
    }
    if hosts != 1 {
        return reply(stream, "400 Bad Request", "text/plain", b"", head);
    }
    let (mime, body): (&str, &[u8]) = match first[1] {
        "/maps-location/" => (
            "text/html; charset=utf-8",
            include_bytes!("maps_refresh/index.html"),
        ),
        "/maps-location/app.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("maps_refresh/app.js"),
        ),
        "/maps-location/i18n.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("maps_refresh/i18n.js"),
        ),
        "/maps-location/style.css" => (
            "text/css; charset=utf-8",
            include_bytes!("maps_refresh/style.css"),
        ),
        _ => return reply(stream, "404 Not Found", "text/plain", b"", head),
    };
    reply(stream, "200 OK", mime, body, head)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(page: &Page, text: &str) -> String {
        let mut stream = TcpStream::connect(page.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(text.as_bytes()).unwrap();
        let mut response = String::new();
        // macOS may reset the connection when the server replies early
        // (e.g. 431) with request bytes still unread; keep what arrived.
        let _ = stream.read_to_string(&mut response);
        response
    }

    #[test]
    fn serves_only_local_static_assets_and_no_cached_position() {
        let page = Page::start().unwrap();
        assert!(page.address.ip().is_loopback());
        assert!(page.url("fa").ends_with("/maps-location/#fa"));
        assert!(page.url("../../secret").ends_with("#en"));
        for path in ["", "app.js", "i18n.js", "style.css"] {
            let response = request(
                &page,
                &format!(
                    "GET /maps-location/{path} HTTP/1.1\r\nHost: {}\r\n\r\n",
                    page.address
                ),
            );
            assert!(response.starts_with("HTTP/1.1 200 OK"));
            assert!(response.contains("Cache-Control: no-store"));
            assert!(response.contains("connect-src 'none'"));
            assert!(response.contains("Referrer-Policy: no-referrer"));
        }
        for path in ["/", "/maps-location/../vault", "/maps-location/?latitude=1"] {
            assert!(request(
                &page,
                &format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", page.address)
            )
            .starts_with("HTTP/1.1 404"));
        }
        let response = request(
            &page,
            &format!(
                "HEAD /maps-location/ HTTP/1.1\r\nHost: {}\r\n\r\n",
                page.address
            ),
        );
        assert!(response.ends_with("\r\n\r\n"));
    }

    #[test]
    fn rejects_foreign_hosts_origins_posts_and_unbounded_headers() {
        let page = Page::start().unwrap();
        for extra in [
            "Origin: https://example.invalid\r\n",
            "Sec-Fetch-Site: cross-site\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Host: evil.invalid\r\n",
        ] {
            assert!(request(
                &page,
                &format!(
                    "GET /maps-location/ HTTP/1.1\r\nHost: {}\r\n{extra}\r\n",
                    page.address
                )
            )
            .starts_with("HTTP/1.1 403"));
        }
        assert!(request(
            &page,
            "GET /maps-location/ HTTP/1.1\r\nHost: evil.invalid\r\n\r\n"
        )
        .starts_with("HTTP/1.1 403"));
        assert!(request(
            &page,
            &format!(
                "POST /maps-location/ HTTP/1.1\r\nHost: {}\r\n\r\n",
                page.address
            )
        )
        .starts_with("HTTP/1.1 405"));
        assert!(request(
            &page,
            &format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nX: {}\r\n\r\n",
                page.address,
                "a".repeat(MAX_HEADERS)
            )
        )
        .starts_with("HTTP/1.1 431"));
    }

    #[test]
    fn listener_closes_on_drop_and_expiry() {
        let page = Page::start().unwrap();
        let address = page.address;
        drop(page);
        assert!(TcpStream::connect(address).is_err());
        let page = Page::start_for(Duration::from_millis(25)).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(!page.alive());
        assert!(TcpStream::connect(page.address).is_err());
    }
}
