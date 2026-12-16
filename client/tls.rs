//! HTTPS and other TLS client connections: a [`TlsStream`] is a [`TcpStream`](crate::net::TcpStream) wrapped in the TLS client of the networking repository
//! (`crates/metallium-tls`), reading and writing plain data. The server's certificate is checked against the Mozilla roots, the host name asked for and the
//! wall clock (set by `netd` from the network time): a connection is refused when any of them fails, and there is no way to turn the check off.
//! Random numbers come from the kernel (`GETRANDOM`); a kernel without secure randomness makes every handshake fail.
use crate::io::{self, Error, ErrorKind, Read, Write};
use crate::net::{lookup_host, SocketAddr, TcpStream};
use crate::time::{Instant, SystemTime, UNIX_EPOCH};
use alloc::string::String;
use core::time::Duration;
use metallium_tls::{TlsClient, TlsConfig, TlsError};

/// Why a connection could not be made or went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsFailure {
    /// The name does not resolve.
    Resolve,
    /// The network refused, reset or timed out.
    Io(io::Error),
    /// TLS refused it (a certificate problem among them).
    Tls(TlsError),
}

impl core::fmt::Display for TlsFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TlsFailure::Resolve => write!(f, "cannot resolve the name"),
            TlsFailure::Io(e) => write!(f, "network error: {:?}", e.kind),
            TlsFailure::Tls(e) => write!(f, "{e}"),
        }
    }
}

fn clock() -> Option<u64> {
    SystemTime::now().map(|t| t.duration_since(UNIX_EPOCH).as_secs())
}

/// The kernel's random numbers for the cryptography (the `getrandom` crate's custom backend).
///
/// # Safety
/// Called by `getrandom` with a writable buffer of `len` bytes.
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), metallium_tls::RandomError> {
    // SAFETY: `getrandom` passes a valid writable buffer of `len` bytes (and a null pointer only with length 0, which `from_raw_parts_mut` is not given: handled below).
    let buf = if len == 0 { &mut [][..] } else { unsafe { core::slice::from_raw_parts_mut(dest, len) } };
    crate::random::fill(buf).map_err(|_| metallium_tls::RandomError::UNSUPPORTED)
}

/// A TLS connection to a server.
pub struct TlsStream {
    tcp: TcpStream,
    tls: TlsClient,
    timeout: Option<Duration>,
}

impl TlsStream {
    /// Resolve `host`, connect to `port` and do the handshake; the certificate must be valid for `host` right now.
    pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<TlsStream, TlsFailure> {
        TlsStream::connect_with(host, port, timeout, &TlsConfig::new(clock))
    }

    /// As `connect`, but trusting exactly the given root certificates (DER) instead of the Mozilla roots: for a service whose authority the program pins, and for tests.
    pub fn connect_pinned(host: &str, port: u16, timeout: Duration, roots_der: &[&[u8]]) -> Result<TlsStream, TlsFailure> {
        let mut store = metallium_tls::RootCertStore::empty();
        for r in roots_der {
            store.add(metallium_tls::CertificateDer::from(*r)).map_err(|e| TlsFailure::Tls(TlsError::Certificate(alloc::format!("{e}"))))?;
        }
        TlsStream::connect_with(host, port, timeout, &TlsConfig::with_roots(clock, store))
    }

    fn connect_with(host: &str, port: u16, timeout: Duration, cfg: &TlsConfig) -> Result<TlsStream, TlsFailure> {
        let ip = match lookup_host(host) {
            Ok(a) if !a.is_empty() => a[0],
            _ => return Err(TlsFailure::Resolve),
        };
        let tcp = TcpStream::connect_timeout(SocketAddr::new(ip, port), timeout).map_err(TlsFailure::Io)?;
        TlsStream::over(tcp, host, timeout, cfg)
    }

        fn over(mut tcp: TcpStream, host: &str, timeout: Duration, cfg: &TlsConfig) -> Result<TlsStream, TlsFailure> {
        let mut tls = TlsClient::new(cfg, host).map_err(TlsFailure::Tls)?;
        tcp.set_read_timeout(Some(timeout));
        let t0 = Instant::now();
        loop {
            tls.drive().map_err(TlsFailure::Tls)?;
            send_all(&mut tcp, &mut tls).map_err(TlsFailure::Io)?;
            if tls.is_established() {
                break;
            }
            if t0.elapsed() > timeout {
                return Err(TlsFailure::Io(Error::new(ErrorKind::TimedOut)));
            }
            let mut buf = [0u8; 4096];
            match tcp.read(&mut buf) {
                Ok(0) => return Err(TlsFailure::Io(Error::new(ErrorKind::UnexpectedEof))),
                Ok(n) => tls.feed(&buf[..n]),
                Err(e) => return Err(TlsFailure::Io(e)),
            }
        }
        Ok(TlsStream { tcp, tls, timeout: Some(timeout) })
    }

    pub fn set_read_timeout(&mut self, t: Option<Duration>) {
        self.timeout = t;
        self.tcp.set_read_timeout(t);
    }

    /// Say goodbye to the server (close_notify) and close.
    pub fn close(mut self) {
        self.tls.close();
        let _ = self.tls.drive();
        let _ = send_all(&mut self.tcp, &mut self.tls);
        let _ = self.tcp.shutdown_write();
    }
}

fn send_all(tcp: &mut TcpStream, tls: &mut TlsClient) -> io::Result<()> {
    while !tls.output().is_empty() {
        let n = tcp.write(tls.output())?;
        if n == 0 {
            return Err(Error::new(ErrorKind::BrokenPipe));
        }
        tls.consumed_output(n);
    }
    Ok(())
}

fn tls_io(e: TlsError) -> Error {
    let _ = e;
    Error::new(ErrorKind::InvalidData)
}

impl Read for TlsStream {
    /// Plain data from the server; 0 when it has closed its side.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.tls.read(buf);
            if n > 0 {
                return Ok(n);
            }
            if self.tls.peer_closed() || self.tls.is_closed() {
                return Ok(0);
            }
            let mut raw = [0u8; 4096];
            match self.tcp.read(&mut raw) {
                Ok(0) => {
                    // the connection ended without close_notify: a truncation we cannot tell from an attack, so say so
                    return if self.tls.peer_closed() { Ok(0) } else { Err(Error::new(ErrorKind::UnexpectedEof)) };
                }
                Ok(n) => self.tls.feed(&raw[..n]),
                Err(e) => return Err(e),
            }
            self.tls.drive().map_err(tls_io)?;
            send_all(&mut self.tcp, &mut self.tls)?;
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.tls.write(data);
        self.tls.drive().map_err(tls_io)?;
        send_all(&mut self.tcp, &mut self.tls)?;
        Ok(data.len())
    }
}

/// The text of a failure, for a command's message.
pub fn describe(e: &TlsFailure) -> String {
    alloc::format!("{e}")
}
