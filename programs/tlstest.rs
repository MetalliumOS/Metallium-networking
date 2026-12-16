#![no_std]
#![no_main]
extern crate alloc;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use metallium_programs::io::{Read, Write};
use metallium_programs::net::*;
use metallium_programs::time::{Duration, SystemTime, UNIX_EPOCH};
use metallium_programs::tls::{TlsFailure, TlsStream};
use metallium_programs::*;

// tlstest: HTTPS against the host's test servers (tools/netpeer.py): the test authority's certificate comes over plain HTTP (10.0.2.2:7006 /ca.der), then each
// server is asked for a page: one with a good certificate, one whose certificate is for another name, one that expired, one from an authority we do not trust.
// Prints one line per check ("tlstest <what>: PASS|FAIL ...") and exits 0 when all passed.
fn get_plain(path: &str) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(SocketAddr::new(Ipv4Addr::parse("10.0.2.2")?, 7006), Duration::from_secs(10)).ok()?;
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut all = Vec::new();
    let mut buf = [0u8; 1500];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    let at = all.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    Some(all[at..].to_vec())
}

fn page(port: u16, ca: &[u8]) -> Result<String, TlsFailure> {
    let mut s = TlsStream::connect_pinned("10.0.2.2", port, Duration::from_secs(20), &[ca])?;
    s.write_all(b"GET /secret HTTP/1.0\r\nHost: 10.0.2.2\r\n\r\n").map_err(TlsFailure::Io)?;
    s.set_read_timeout(Some(Duration::from_secs(15)));
    let mut all = Vec::new();
    let mut buf = [0u8; 1500];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
            Err(e) => return Err(TlsFailure::Io(e)),
        }
    }
    s.close();
    Ok(String::from_utf8_lossy(&all).into_owned())
}

program!("tlstest", |_c| -> u64 {
    let mut failed = 0u64;
    let mut check = |what: &str, ok: bool, detail: String| {
        println!("tlstest {what}: {} {detail}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            failed += 1;
        }
    };
    let now = SystemTime::now().map(|t| t.duration_since(UNIX_EPOCH).as_secs());
    check("the machine has a wall clock", now.is_some_and(|t| t > 1_700_000_000), format!("({now:?})"));
    let Some(ca) = get_plain("/ca.der").filter(|c| c.len() > 100) else {
        check("the test authority's certificate came over HTTP", false, String::new());
        return 1;
    };
    let good = page(7008, &ca);
    check("a page over HTTPS with a good certificate comes through", matches!(&good, Ok(t) if t.contains("the secret page, over TLS")), format!("({:?})", good.as_ref().map(|t| t.len())));
    let wrong = page(7009, &ca);
    check("a certificate for another name is refused", matches!(&wrong, Err(TlsFailure::Tls(e)) if format!("{e}").contains("NotValidForName")), format!("({wrong:?})"));
    let old = page(7010, &ca);
    check("an expired certificate is refused", matches!(&old, Err(TlsFailure::Tls(e)) if format!("{e}").contains("Expired")), format!("({old:?})"));
    let other = page(7011, &ca);
    check("a certificate from an authority we do not trust is refused", matches!(&other, Err(TlsFailure::Tls(e)) if format!("{e}").contains("UnknownIssuer")), format!("({other:?})"));
    let open = TlsStream::connect("10.0.2.2", 7008, Duration::from_secs(20));
    check("with the Mozilla roots the test authority is not trusted either", matches!(&open, Err(TlsFailure::Tls(e)) if format!("{e}").contains("UnknownIssuer")), String::new());
    failed
});
