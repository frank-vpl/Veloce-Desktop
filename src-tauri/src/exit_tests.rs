use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

#[test]
fn location_prefers_complete_results_without_mixing_providers() {
    let label=parse_ipwho(&json!({"success":true,"country_code":"de","city":"Berlin","latitude":91.0,"longitude":13.0})).unwrap();
    assert!(label.get("latitude").is_none());
    let point = parse_freeipapi(
        &json!({"countryCode":"NL","cityName":"Amsterdam","latitude":"52.37","longitude":4.89}),
    )
    .unwrap();
    assert_eq!(
        preferred_exit([label.clone(), point.clone()].into_iter()),
        Some(point.clone())
    );
    assert_eq!(preferred_exit([label.clone()].into_iter()), Some(label));
    let mut count = 0;
    preferred_exit([point.clone(), point].into_iter().inspect(|_| count += 1)).unwrap();
    assert_eq!(count, 1);
}

// A real SOCKS5 handshake and HTTP exchange, entirely on loopback. The
// reserved .invalid domains can only resolve through our test proxy.
#[test]
fn exit_lookup_uses_remote_dns_and_falls_back_to_coordinates() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = std::thread::spawn(move || {
        for (domain, reply) in [
            (
                "first.invalid",
                json!({"success":true,"country_code":"FR","city":"Paris"}),
            ),
            (
                "second.invalid",
                json!({"countryCode":"DE","latitude":52.52,"longitude":"13.405","cityName":"Berlin"}),
            ),
        ] {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut hello = [0; 2];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello[0], 5);
            let mut methods = vec![0; hello[1] as usize];
            client.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&0));
            client.write_all(&[5, 0]).unwrap();
            let mut request = [0; 5];
            client.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 3]);
            let mut host = vec![0; request[4] as usize];
            client.read_exact(&mut host).unwrap();
            assert_eq!(host, domain.as_bytes());
            let mut port = [0; 2];
            client.read_exact(&mut port).unwrap();
            assert_eq!(u16::from_be_bytes(port), 80);
            client
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut r = BufReader::new(&client);
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            assert!(first.starts_with("GET / "));
            for line in r.lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            let body = reply.to_string();
            write!(client,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        }
    });
    let result =
        fetch_exit_from(port, ["http://first.invalid/", "http://second.invalid/"]).unwrap();
    proxy.join().unwrap();
    assert_eq!(result["city"], "Berlin");
    assert_eq!(result["longitude"], 13.405);
    let mut gps = gps::Controller::default();
    gps.enable(true);
    gps.connect(true, port);
    let token = gps.begin_lookup();
    assert!(gps.finish_lookup(token, &result));
    assert_eq!(gps.status()["latitude"], 52.52);
    let mut receiver = BufReader::new(
        TcpStream::connect(("127.0.0.1", gps.status()["port"].as_u64().unwrap() as u16)).unwrap(),
    );
    receiver
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    gps.tick();
    let mut line = String::new();
    receiver.read_line(&mut line).unwrap();
    assert!(line.contains("5231.20000,N,01324.30000,E,8,"));
}

#[test]
fn watchdog_revokes_a_fix_if_the_core_is_gone_without_a_ui_poll() {
    let dir = tempfile::tempdir().unwrap();
    let mut gps = gps::Controller::default();
    gps.enable(true);
    gps.connect(true, 12334);
    let token = gps.begin_lookup();
    gps.finish_lookup(token, &json!({"latitude":42.0,"longitude":3.0}));
    assert!(gps.needs_tick());
    let app = Arc::new(App {
        session: Mutex::new(None),
        gps: Mutex::new(gps),
        maps_refresh: Mutex::new(None),
        cancel: Arc::new(AtomicBool::new(false)),
        op_cancel: Arc::new(AtomicBool::new(false)),
        probes: delay::Manager::default(),
        vault: Vault::new(dir.path().into()).unwrap(),
        portable: false,
    });
    gps_monitor(&app).unwrap();
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(50));
        if !app.gps.lock().unwrap().needs_tick() {
            break;
        }
    }
    assert_eq!(
        app.gps.lock().unwrap().status(),
        json!({"state":"disconnected"})
    );
}

#[test]
fn vault_round_trip_preserves_explicit_consent_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::new(dir.path().into()).unwrap();
    assert!(!gps::consent(&vault.load(None).unwrap()["data"]));
    for enabled in [true, false] {
        vault
            .save(json!({"settings":{"gpsSpoofing":enabled}}), None)
            .unwrap();
        let reopened = Vault::new(dir.path().into()).unwrap();
        assert_eq!(gps::consent(&reopened.load(None).unwrap()["data"]), enabled);
    }
}
