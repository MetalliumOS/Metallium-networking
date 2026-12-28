//! The pure part of the HTTP/1.0 client: a web address ([`Url`], `http://` and `https://`), where a redirect leads ([`Url::redirect`]), the request text
//! ([`Url::get_request`]) and the reply's header ([`Head::parse`]). No sockets here: the shell's client (`netd` calls) and the apps' client (`metallium_programs::http`,
//! over the std-like sockets and TLS) both use it, so the rules are written once.
#![no_std]

extern crate alloc;

use alloc::string::String;

/// The longest a reply's header may be before the reply is refused.
pub const MAX_HEAD: usize = 16 * 1024;
/// The most redirects a client follows.
pub const MAX_REDIRECTS: usize = 5;

/// A web address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// `https://` (TLS) rather than `http://`.
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Starts with `/` (a query is part of it).
    pub path: String,
}

/// Why an address or a reply was refused (its text is for the user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The address does not start with `http://` or `https://`.
    Scheme,
    NoHost,
    BadPort,
    /// A redirect to a kind of place this client cannot follow.
    Redirect,
    /// The reply's first line is not an HTTP status line.
    NotHttp(String),
    /// The header is longer than [`MAX_HEAD`].
    HeadTooLong,
}

impl core::fmt::Display for HttpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HttpError::Scheme => write!(f, "The address must start with http:// or https://"),
            HttpError::NoHost => write!(f, "no host in the address"),
            HttpError::BadPort => write!(f, "bad port in the address"),
            HttpError::Redirect => write!(f, "A redirect this client cannot follow"),
            HttpError::NotHttp(l) => write!(f, "not an HTTP reply: {l}"),
            HttpError::HeadTooLong => write!(f, "the reply's header is too long"),
        }
    }
}

/// Read a web address (surrounding spaces are ignored; the port defaults to 80 or 443, the path to `/`).
pub fn parse_url(u: &str) -> Result<Url, HttpError> {
    let u = u.trim();
    let (tls, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(HttpError::Scheme);
    };
    // (a fragment is never sent)
    let rest = rest.split('#').next().unwrap_or("");
    let (hostport, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], String::from(&rest[i..])),
        Some(i) => (&rest[..i], alloc::format!("/{}", &rest[i..])),
        None => (rest, String::from("/")),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| HttpError::BadPort)?),
        None => (hostport, if tls { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(HttpError::NoHost);
    }
    Ok(Url { tls, host: String::from(host), port, path })
}

impl Url {
    /// Where a `Location` header leads: an absolute address, or a path on the same host (`/x`); anything else (a relative path, `//host`) is refused.
    pub fn redirect(&self, loc: &str) -> Result<Url, HttpError> {
        let loc = loc.trim();
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return parse_url(loc);
        }
        if loc.starts_with('/') && !loc.starts_with("//") {
            return Ok(Url { tls: self.tls, host: self.host.clone(), port: self.port, path: String::from(loc.split('#').next().unwrap_or(loc)) });
        }
        Err(HttpError::Redirect)
    }

    /// The request for this address: HTTP/1.0, the connection closes after the reply (so the body ends where the connection does).
    pub fn get_request(&self) -> String {
        alloc::format!("GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: metallium-os\r\nAccept: */*\r\nConnection: close\r\n\r\n", self.path, self.host)
    }
}

/// A reply's status and the headers a client needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    /// The first line, as sent.
    pub line: String,
    pub length: Option<u64>,
    pub location: Option<String>,
}

/// Where the header ends in what has arrived: the index of the blank line (`\r\n\r\n`); the body starts 4 bytes after it.
pub fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

impl Head {
    /// Read the header out of `buf`: `Ok(None)` while the blank line has not arrived yet (more is needed), `Ok(Some((head, body_at)))` with the offset the body starts at.
    pub fn parse(buf: &[u8]) -> Result<Option<(Head, usize)>, HttpError> {
        let Some(end) = head_end(buf) else {
            return if buf.len() > MAX_HEAD { Err(HttpError::HeadTooLong) } else { Ok(None) };
        };
        let text = String::from_utf8_lossy(&buf[..end]);
        let mut lines = text.lines();
        let line = String::from(lines.next().unwrap_or(""));
        let status = line.strip_prefix("HTTP/").and_then(|_| line.split_whitespace().nth(1)).and_then(|c| c.parse::<u16>().ok()).ok_or_else(|| HttpError::NotHttp(line.clone()))?;
        let (mut length, mut location) = (None, None);
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "content-length" => length = v.trim().parse().ok(),
                    "location" => location = Some(String::from(v.trim())),
                    _ => {}
                }
            }
        }
        Ok(Some((Head { status, line, length, location }, end + 4)))
    }

    /// 301, 302, 303, 307 and 308.
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }

    /// The status line without its `HTTP/1.x ` start (`404 Not Found`), for a message.
    pub fn status_text(&self) -> &str {
        self.line.split_once(' ').map_or(self.line.as_str(), |(_, s)| s.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let u = parse_url("  https://example.com/a/b?x=1#frag ").unwrap();
        assert_eq!(u, Url { tls: true, host: "example.com".into(), port: 443, path: "/a/b?x=1".into() });
        assert_eq!(parse_url("http://h:8080").unwrap().port, 8080);
        assert_eq!(parse_url("http://h").unwrap().path, "/");
        assert_eq!(parse_url("http://h?q=1").unwrap().path, "/?q=1");
        assert_eq!(parse_url("ftp://h"), Err(HttpError::Scheme));
        assert_eq!(parse_url("http:///x"), Err(HttpError::NoHost));
        assert_eq!(parse_url("http://h:x/"), Err(HttpError::BadPort));
    }

    #[test]
    fn redirects() {
        let u = parse_url("https://a.org/x").unwrap();
        assert_eq!(u.redirect("/y#z").unwrap().path, "/y");
        assert!(u.redirect("/y").unwrap().tls);
        assert_eq!(u.redirect("http://b.org/").unwrap().host, "b.org");
        assert_eq!(u.redirect("//evil/x"), Err(HttpError::Redirect));
        assert_eq!(u.redirect("rel/path"), Err(HttpError::Redirect));
    }

    #[test]
    fn heads() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 12\r\n\r\nbody";
        let (h, at) = Head::parse(raw).unwrap().unwrap();
        assert_eq!((h.status, h.length, h.location.as_deref()), (302, Some(12), Some("/next")));
        assert!(h.is_redirect());
        assert_eq!(&raw[at..], b"body");
        assert_eq!(h.status_text(), "302 Found");
        assert_eq!(Head::parse(b"HTTP/1.0 200 OK\r\nA: b\r\n"), Ok(None));
        assert!(matches!(Head::parse(b"garbage\r\n\r\n"), Err(HttpError::NotHttp(_))));
        let long = alloc::vec![b'a'; MAX_HEAD + 1];
        assert_eq!(Head::parse(&long), Err(HttpError::HeadTooLong));
    }

    #[test]
    fn request_text() {
        let u = parse_url("http://h/p?q").unwrap();
        assert!(u.get_request().starts_with("GET /p?q HTTP/1.0\r\nHost: h\r\n"));
    }
}
