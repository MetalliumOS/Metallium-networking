//! A blocking HTTP/1.0 client for apps: `http://` and `https://` (TLS checked as in [`crate::tls`]), redirects followed, the body read in pieces so a program can show progress and
//! stop. The address, redirect and header rules are `metallium-http`'s (shared with the shell's client); this file only does the I/O over the sockets and TLS of the same client API.
//! A worker thread should call it (it blocks until the server answers); the program needs the network permission first.
use crate::io::{Read, Write};
use crate::net::{lookup_host, SocketAddr, TcpStream};
use crate::time::Duration;
use crate::tls::TlsStream;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
pub use metallium_http::{head_end, parse_url, Head, HttpError, Url, MAX_HEAD, MAX_REDIRECTS};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(20);

enum Conn {
    Tls(TlsStream),
    Tcp(TcpStream),
}

impl Conn {
    fn open(u: &Url) -> Result<Conn, String> {
        // (the name first, on its own: what went wrong with it is told in full)
        let addrs = lookup_host(&u.host).map_err(|e| format!("the name {} was not found ({e})", u.host))?;
        let a = *addrs.first().ok_or_else(|| String::from("no address"))?;
        if u.tls {
            TlsStream::connect(&u.host, u.port, TLS_TIMEOUT).map(Conn::Tls).map_err(|e| format!("{e}"))
        } else {
            TcpStream::connect_timeout(SocketAddr::new(a, u.port), CONNECT_TIMEOUT).map(Conn::Tcp).map_err(|e| format!("connect: {e}"))
        }
    }

    fn write_all(&mut self, b: &[u8]) -> Result<(), String> {
        match self {
            Conn::Tls(s) => s.write_all(b).map_err(|e| format!("write: {e}")),
            Conn::Tcp(s) => s.write_all(b).map_err(|e| format!("write: {e}")),
        }
    }

    fn read(&mut self, b: &mut [u8]) -> Result<usize, String> {
        match self {
            Conn::Tls(s) => s.read(b).map_err(|e| format!("{e}")),
            Conn::Tcp(s) => s.read(b).map_err(|e| format!("{e}")),
        }
    }

    fn set_timeout(&mut self, t: Duration) {
        match self {
            Conn::Tls(s) => s.set_read_timeout(Some(t)),
            Conn::Tcp(s) => s.set_read_timeout(Some(t)),
        }
    }
}

/// A reply whose header has been read: [`Reply::head`] and the body, read with [`Reply::read`].
pub struct Reply {
    /// The address that answered (after redirects).
    pub url: Url,
    pub head: Head,
    conn: Conn,
    /// Body bytes that arrived with the header, not handed out yet.
    pending: Vec<u8>,
    at: usize,
}

impl Reply {
    /// Up to `buf.len()` bytes of the body; 0 at its end. An error after some data may only mean the server closed without a clean end: a caller that knows the length
    /// (`head.length`) can accept the body when it has all of it.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        if self.at < self.pending.len() {
            let n = (self.pending.len() - self.at).min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        self.conn.read(buf)
    }
}

/// One request, no redirects: connect, send the GET, read the header. `cancel` is asked between reads while the header arrives (true: give up).
pub fn get(url: &Url, cancel: &mut dyn FnMut() -> bool) -> Result<Reply, String> {
    let mut conn = Conn::open(url)?;
    conn.write_all(url.get_request().as_bytes())?;
    conn.set_timeout(READ_TIMEOUT);
    let mut head: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if cancel() {
            return Err(String::from("cancelled"));
        }
        let n = conn.read(&mut buf)?;
        if n == 0 {
            return Err(String::from("the server closed the connection"));
        }
        head.extend_from_slice(&buf[..n]);
        if let Some((h, body_at)) = Head::parse(&head).map_err(|e| format!("{e}"))? {
            let pending = head.split_off(body_at);
            return Ok(Reply { url: url.clone(), head: h, conn, pending, at: 0 });
        }
    }
}

/// `address` and the redirects it leads to, up to [`MAX_REDIRECTS`]; the reply returned has status 200 (any other status is an error saying what the server said).
/// `on_hop` is told each address just before it is connected to.
pub fn get_following(address: &str, on_hop: &mut dyn FnMut(&Url), cancel: &mut dyn FnMut() -> bool) -> Result<Reply, String> {
    let mut url = parse_url(address).map_err(|e| format!("{e}"))?;
    for hop in 0..=MAX_REDIRECTS {
        on_hop(&url);
        let r = get(&url, cancel)?;
        if r.head.is_redirect() {
            let loc = r.head.location.clone().ok_or_else(|| String::from("a redirect without a place"))?;
            if hop == MAX_REDIRECTS {
                break;
            }
            url = url.redirect(&loc).map_err(|e| format!("{e}"))?;
            continue;
        }
        if r.head.status != 200 {
            return Err(format!("the server said {}", r.head.status_text()));
        }
        return Ok(r);
    }
    Err(String::from("too many redirects"))
}
