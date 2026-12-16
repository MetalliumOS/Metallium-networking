//! The client against real servers on the Internet (needs a network; run with `cargo test -p metallium-tls -- --ignored`): a good certificate is accepted, and each
//! kind of bad one is refused for the right reason.
use metallium_tls::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())
}

/// GET / over TLS; the status line, or the error.
fn get(host: &str, clock: Clock) -> Result<String, TlsError> {
    let cfg = TlsConfig::new(clock);
    let mut c = TlsClient::new(&cfg, host)?;
    let mut tcp = TcpStream::connect((host, 443)).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes());
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    for _ in 0..400 {
        c.drive()?;
        let out = c.take_output();
        if !out.is_empty() {
            tcp.write_all(&out).unwrap();
        }
        let mut tmp = [0u8; 4096];
        let n = c.read(&mut tmp);
        got.extend_from_slice(&tmp[..n]);
        if c.peer_closed() || got.windows(4).any(|w| w == b"\r\n\r\n") && c.is_established() && !got.is_empty() && got.len() > 12 {
            break;
        }
        match tcp.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => c.feed(&buf[..n]),
            Err(_) => break,
        }
    }
    c.drive()?;
    let mut tmp = [0u8; 4096];
    let n = c.read(&mut tmp);
    got.extend_from_slice(&tmp[..n]);
    Ok(String::from_utf8_lossy(&got).lines().next().unwrap_or("").to_string())
}

#[test]
#[ignore]
fn a_good_certificate_is_accepted() {
    for h in ["example.com", "www.cloudflare.com", "www.google.com"] {
        let r = get(h, clock);
        println!("{h}: {r:?}");
        assert!(matches!(&r, Ok(s) if s.starts_with("HTTP/1.1")), "{h}: {r:?}");
    }
}

#[test]
#[ignore]
fn bad_certificates_are_refused() {
    for (h, what) in [("expired.badssl.com", "Expired"), ("wrong.host.badssl.com", "NotValidForName"), ("self-signed.badssl.com", "UnknownIssuer"), ("untrusted-root.badssl.com", "UnknownIssuer")] {
        let r = get(h, clock);
        println!("{h}: {r:?}");
        assert!(matches!(&r, Err(TlsError::Certificate(s)) if s.contains(what)), "{h}: {r:?}");
    }
}

#[test]
#[ignore]
fn a_clock_in_the_past_refuses_a_good_certificate() {
    // 2005: the certificate is not valid yet
    let r = get("example.com", || Some(1_100_000_000));
    println!("{r:?}");
    assert!(matches!(&r, Err(TlsError::Certificate(s)) if s.contains("NotValidYet")), "{r:?}");
}

#[test]
#[ignore]
fn without_a_clock_nothing_is_trusted() {
    assert!(matches!(get("example.com", || None), Err(TlsError::NoClock)));
}
