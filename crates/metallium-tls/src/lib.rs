//! A TLS client without any I/O of its own. The caller moves bytes: what arrives from the network goes in with [`TlsClient::feed`], what the client wants to
//! send comes out of [`TlsClient::take_output`], application data goes in with [`TlsClient::write`] and comes out of [`TlsClient::read`]. After every step
//! the caller runs [`TlsClient::drive`]. The certificate of the server is checked against the Mozilla root store (`webpki-roots`): the chain, the name of the
//! host asked for, the usage and the validity dates (so a wall clock is needed: with none, every connection fails rather than skip the check).
//!
//! Random numbers come from the `getrandom` crate (the program or host supplies the backend); the cryptography is the RustCrypto provider of rustls
//! (pure Rust, pre-release, not audited: see the repository README before relying on it for anything secret).
#![no_std]
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::{ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, UnbufferedStatus};
use rustls::ClientConfig;
pub use rustls::RootCertStore;

/// Why a connection failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// The name is not a valid DNS name or IP address.
    BadName,
    /// The server's certificate was not accepted (untrusted issuer, wrong host name, expired or not yet valid, not for this use, bad signature).
    Certificate(String),
    /// Anything else the protocol refused (a malformed or unexpected message, an alert from the peer, no common cipher).
    Protocol(String),
    /// The caller has no wall clock, so validity dates cannot be checked.
    NoClock,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::BadName => write!(f, "bad host name"),
            TlsError::Certificate(s) => write!(f, "certificate refused: {s}"),
            TlsError::Protocol(s) => write!(f, "TLS error: {s}"),
            TlsError::NoClock => write!(f, "no wall clock to check the certificate dates"),
        }
    }
}

fn convert(e: rustls::Error) -> TlsError {
    use rustls::Error::*;
    match e {
        InvalidCertificate(c) => TlsError::Certificate(alloc::format!("{c:?}")),
        InvalidCertRevocationList(c) => TlsError::Certificate(alloc::format!("{c:?}")),
        NoCertificatesPresented | UnsupportedNameType => TlsError::Certificate(e.to_string()),
        other => TlsError::Protocol(other.to_string()),
    }
}

/// The error type of the `getrandom` crate, for a program that supplies the random-number backend (`__getrandom_v03_custom`).
pub use getrandom::Error as RandomError;
/// For pinning roots: `RootCertStore::empty()`, `add(CertificateDer::from(der))`.
pub use rustls::pki_types::CertificateDer;


/// The wall clock: seconds since 1970 UTC, or `None` when it has not been set.
pub type Clock = fn() -> Option<u64>;

#[derive(Debug)]
struct ClockProvider(Clock);
impl TimeProvider for ClockProvider {
    fn current_time(&self) -> Option<UnixTime> {
        (self.0)().map(UnixTime::since_unix_epoch_secs)
    }
}

trait SinceEpoch {
    fn since_unix_epoch_secs(s: u64) -> UnixTime;
}
impl SinceEpoch for UnixTime {
    fn since_unix_epoch_secs(s: u64) -> UnixTime {
        UnixTime::since_unix_epoch(core::time::Duration::from_secs(s))
    }
}

/// The settings every connection of a program shares (the provider and the root store are built once).
#[derive(Clone)]
pub struct TlsConfig {
    inner: Arc<ClientConfig>,
    clock: Clock,
}

impl TlsConfig {
    /// Trust the Mozilla roots.
    pub fn new(clock: Clock) -> TlsConfig {
        Self::with_roots(clock, RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
    }
    /// Trust exactly these roots (tests; a program that pins its own authority).
    pub fn with_roots(clock: Clock, roots: RootCertStore) -> TlsConfig {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let mut config = ClientConfig::builder_with_details(provider, Arc::new(ClockProvider(clock)))
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        // resumption tickets are not kept (no storage for them), nothing else to tune
        config.enable_sni = true;
        TlsConfig { inner: Arc::new(config), clock }
    }
}

/// One client connection (sans I/O).
pub struct TlsClient {
    conn: UnbufferedClientConnection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    plain_in: Vec<u8>,
    plain_out: Vec<u8>,
    established: bool,
    peer_closed: bool,
    closed: bool,
    close_wanted: bool,
    close_sent: bool,
    failed: Option<TlsError>,
}

impl TlsClient {
    /// Start the handshake with `host` (a DNS name or an IP address; the certificate must be valid for exactly this name). The first bytes to send are ready after `drive`.
    pub fn new(config: &TlsConfig, host: &str) -> Result<TlsClient, TlsError> {
        if (config.clock)().is_none() {
            return Err(TlsError::NoClock);
        }
        let name = ServerName::try_from(String::from(host)).map_err(|_| TlsError::BadName)?;
        let conn = UnbufferedClientConnection::new(config.inner.clone(), name).map_err(convert)?;
        Ok(TlsClient { conn, incoming: Vec::new(), outgoing: Vec::new(), plain_in: Vec::new(), plain_out: Vec::new(), established: false, peer_closed: false, closed: false, close_wanted: false, close_sent: false, failed: None })
    }
    /// Bytes that arrived from the network.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.incoming.extend_from_slice(bytes);
    }
    /// Queue application data to send (it goes out as soon as the handshake is done).
    pub fn write(&mut self, data: &[u8]) {
        self.plain_out.extend_from_slice(data);
    }
    /// Say goodbye (close_notify) once everything written has gone out.
    pub fn close(&mut self) {
        self.close_wanted = true;
    }
    /// Application data received so far, moved into `buf`: the number of bytes.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.plain_in.len());
        buf[..n].copy_from_slice(&self.plain_in[..n]);
        self.plain_in.drain(..n);
        n
    }
    pub fn available(&self) -> usize {
        self.plain_in.len()
    }
    /// The bytes to send to the network now, if any (call `consumed_output` with the number actually sent, or `take_output` to take it all).
    pub fn output(&self) -> &[u8] {
        &self.outgoing
    }
    pub fn consumed_output(&mut self, n: usize) {
        self.outgoing.drain(..n.min(self.outgoing.len()));
    }
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing)
    }
    /// The handshake is done and the server's certificate was accepted.
    pub fn is_established(&self) -> bool {
        self.established
    }
    /// The server closed its side cleanly (everything it sent has been delivered).
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }
    /// Both sides have closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    /// The connection failed (it cannot be used any more).
    pub fn error(&self) -> Option<&TlsError> {
        self.failed.as_ref()
    }

    /// Do everything that can be done with the bytes in hand: process what arrived, answer the handshake, encrypt what was written.
    pub fn drive(&mut self) -> Result<(), TlsError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        let r = self.step();
        if let Err(e) = &r {
            self.failed = Some(e.clone());
        }
        r
    }

    fn step(&mut self) -> Result<(), TlsError> {
        loop {
            let UnbufferedStatus { discard, state } = self.conn.process_tls_records(&mut self.incoming);
            let mut stop = false;
            match state.map_err(convert)? {
                ConnectionState::ReadTraffic(mut rt) => {
                    while let Some(rec) = rt.next_record() {
                        let rec = rec.map_err(convert)?;
                        self.plain_in.extend_from_slice(rec.payload);
                    }
                }
                ConnectionState::EncodeTlsData(mut enc) => {
                    let mut scratch = alloc::vec![0u8; 2048];
                    loop {
                        match enc.encode(&mut scratch) {
                            Ok(n) => {
                                self.outgoing.extend_from_slice(&scratch[..n]);
                                break;
                            }
                            Err(EncodeError::InsufficientSize(s)) => scratch.resize(s.required_size, 0),
                            Err(e) => return Err(TlsError::Protocol(alloc::format!("{e}"))),
                        }
                    }
                }
                ConnectionState::TransmitTlsData(t) => {
                    // the caller sends `outgoing` (it was filled by the encode steps); nothing more to do for the library
                    t.done();
                }
                ConnectionState::BlockedHandshake => stop = true,
                ConnectionState::WriteTraffic(mut w) => {
                    self.established = true;
                    if !self.plain_out.is_empty() {
                        let mut data = core::mem::take(&mut self.plain_out);
                        let mut at = 0;
                        while at < data.len() {
                            let piece = (data.len() - at).min(16 * 1024);
                            let mut buf = alloc::vec![0u8; piece + 64];
                            let n = w.encrypt(&data[at..at + piece], &mut buf).map_err(|e| TlsError::Protocol(alloc::format!("{e}")))?;
                            self.outgoing.extend_from_slice(&buf[..n]);
                            at += piece;
                        }
                        data.clear();
                    }
                    if self.close_wanted && !self.close_sent {
                        let mut buf = [0u8; 64];
                        let n = w.queue_close_notify(&mut buf).map_err(|e| TlsError::Protocol(alloc::format!("{e}")))?;
                        self.outgoing.extend_from_slice(&buf[..n]);
                        self.close_sent = true;
                    }
                    stop = true;
                }
                ConnectionState::PeerClosed => {
                    self.peer_closed = true;
                    if discard == 0 {
                        stop = true;
                    }
                }
                ConnectionState::Closed => {
                    self.closed = true;
                    stop = true;
                }
                _ => stop = true,
            }
            self.incoming.drain(..discard);
            if stop {
                return Ok(());
            }
        }
    }
}
