//! 802.11 MAC frames (IEEE 802.11 section 9): the header, the management frames a station sends and receives to find and join a network (beacon, probe, authentication,
//! association, deauthentication), and the data frame's conversion to and from an Ethernet frame (LLC/SNAP, RFC 1042). Frames are handed over without the trailing checksum, as radios do.
use crate::ie::{self, Elements};

pub const TYPE_MGMT: u8 = 0;
pub const TYPE_CTRL: u8 = 1;
pub const TYPE_DATA: u8 = 2;

pub const ASSOC_REQ: u8 = 0;
pub const ASSOC_RESP: u8 = 1;
pub const REASSOC_REQ: u8 = 2;
pub const REASSOC_RESP: u8 = 3;
pub const PROBE_REQ: u8 = 4;
pub const PROBE_RESP: u8 = 5;
pub const BEACON: u8 = 8;
pub const DISASSOC: u8 = 10;
pub const AUTH: u8 = 11;
pub const DEAUTH: u8 = 12;
pub const ACTION: u8 = 13;

/// Data subtypes the stack handles: plain data (0) and QoS data (8), whose header is two bytes longer.
pub const DATA: u8 = 0;
pub const QOS_DATA: u8 = 8;

pub const BROADCAST: [u8; 6] = [0xFF; 6];
const FC_TO_DS: u16 = 1 << 8;
const FC_FROM_DS: u16 = 1 << 9;
const FC_PROTECTED: u16 = 1 << 14;
const FC_ORDER: u16 = 1 << 15;
pub const MGMT_HDR: usize = 24;

/// Capability bits: ESS (infrastructure network), privacy (encryption in use), short preamble.
pub const CAP_ESS: u16 = 1;
pub const CAP_PRIVACY: u16 = 1 << 4;

/// Status codes (the ones this stack reports).
pub const STATUS_SUCCESS: u16 = 0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    NoRoom,
    /// Not a frame of the kind asked for, or not one this stack handles.
    Unsupported,
}

/// The fixed part of a frame's header, decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub ty: u8,
    pub subtype: u8,
    pub to_ds: bool,
    pub from_ds: bool,
    pub protected: bool,
    pub addr1: [u8; 6],
    pub addr2: [u8; 6],
    pub addr3: [u8; 6],
    pub seq: u16,
    /// The header's length in bytes (24, 26 with QoS, plus four-address and HT control when present): where the body starts.
    pub len: usize,
}

fn addr(b: &[u8], at: usize) -> [u8; 6] {
    let mut a = [0u8; 6];
    a.copy_from_slice(&b[at..at + 6]);
    a
}

impl Header {
    pub fn parse(f: &[u8]) -> Result<Header, Error> {
        if f.len() < 10 {
            return Err(Error::Truncated);
        }
        let fc = u16::from_le_bytes([f[0], f[1]]);
        let ty = ((fc >> 2) & 3) as u8;
        let subtype = ((fc >> 4) & 15) as u8;
        if fc & 3 != 0 {
            return Err(Error::Unsupported);
        }
        if ty == TYPE_CTRL {
            // control frames (acknowledgements, RTS/CTS) are the radio's: not handed to the stack
            return Err(Error::Unsupported);
        }
        if f.len() < MGMT_HDR {
            return Err(Error::Truncated);
        }
        let (to_ds, from_ds) = (fc & FC_TO_DS != 0, fc & FC_FROM_DS != 0);
        let mut len = MGMT_HDR;
        if ty == TYPE_DATA {
            if to_ds && from_ds {
                len += 6;
            }
            if subtype & 8 != 0 {
                len += 2;
                if fc & FC_ORDER != 0 {
                    len += 4;
                }
            }
        } else if fc & FC_ORDER != 0 {
            len += 4;
        }
        if f.len() < len {
            return Err(Error::Truncated);
        }
        Ok(Header {
            ty,
            subtype,
            to_ds,
            from_ds,
            protected: fc & FC_PROTECTED != 0,
            addr1: addr(f, 4),
            addr2: addr(f, 10),
            addr3: addr(f, 16),
            seq: u16::from_le_bytes([f[22], f[23]]) >> 4,
            len,
        })
    }
}

/// Write a three-address management or data header; returns its length (24).
fn put_header(out: &mut [u8], fc: u16, a1: &[u8; 6], a2: &[u8; 6], a3: &[u8; 6], seq: u16) -> Result<usize, Error> {
    if out.len() < MGMT_HDR {
        return Err(Error::NoRoom);
    }
    out[0..2].copy_from_slice(&fc.to_le_bytes());
    out[2..4].fill(0); // duration: the radio fills it
    out[4..10].copy_from_slice(a1);
    out[10..16].copy_from_slice(a2);
    out[16..22].copy_from_slice(a3);
    out[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    Ok(MGMT_HDR)
}

fn mgmt_fc(subtype: u8) -> u16 {
    (subtype as u16) << 4
}

fn put16(out: &mut [u8], at: usize, v: u16) -> Result<(), Error> {
    out.get_mut(at..at + 2).ok_or(Error::NoRoom)?.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// The rates a station announces (in units of 500 kbit/s, the basic ones with bit 7): the 2.4 GHz OFDM and CCK set most access points require.
pub const RATES_24: [u8; 8] = [0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24];
/// The rest of the 2.4 GHz rates (24, 36, 48, 54 Mb/s: the extended supported rates element, as a supported rates element holds eight).
pub const RATES_24_EXT: [u8; 4] = [0x30, 0x48, 0x60, 0x6C];
/// The 5 GHz rates (OFDM only: 6, 12 and 24 Mb/s basic, as the standard's mandatory set).
pub const RATES_5: [u8; 8] = [0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C];

/// A probe request for `ssid` (empty: any network), broadcast.
pub fn probe_request(out: &mut [u8], sta: &[u8; 6], ssid: &[u8], seq: u16) -> Result<usize, Error> {
    let n = put_header(out, mgmt_fc(PROBE_REQ), &BROADCAST, sta, &BROADCAST, seq)?;
    let mut w = ie::Writer::new(out, n);
    w.put(ie::SSID, ssid).ok_or(Error::NoRoom)?;
    w.put(ie::SUPPORTED_RATES, &RATES_24).ok_or(Error::NoRoom)?;
    Ok(w.len)
}

/// Open-system authentication, sequence 1 (the station's request; 802.11's "open" algorithm 0, which WPA2-Personal also starts with).
pub fn auth_request(out: &mut [u8], sta: &[u8; 6], bssid: &[u8; 6], seq: u16) -> Result<usize, Error> {
    let n = put_header(out, mgmt_fc(AUTH), bssid, sta, bssid, seq)?;
    put16(out, n, 0)?; // algorithm: open system
    put16(out, n + 2, 1)?; // transaction sequence
    put16(out, n + 4, STATUS_SUCCESS)?;
    Ok(n + 6)
}

/// An association request: the capabilities (ESS and privacy), the listen interval, the SSID, the rates and, for a protected network, the RSN element the handshake will repeat.
/// An association request; `channel` picks the rates (above 14: 5 GHz, OFDM only).
pub fn assoc_request(out: &mut [u8], sta: &[u8; 6], bssid: &[u8; 6], ssid: &[u8], rsn: Option<&[u8]>, channel: u8, seq: u16) -> Result<usize, Error> {
    let n = put_header(out, mgmt_fc(ASSOC_REQ), bssid, sta, bssid, seq)?;
    put16(out, n, CAP_ESS | if rsn.is_some() { CAP_PRIVACY } else { 0 })?;
    put16(out, n + 2, 10)?; // listen interval, in beacon intervals
    let mut w = ie::Writer::new(out, n + 4);
    w.put(ie::SSID, ssid).ok_or(Error::NoRoom)?;
    if channel > 14 {
        w.put(ie::SUPPORTED_RATES, &RATES_5).ok_or(Error::NoRoom)?;
    } else {
        w.put(ie::SUPPORTED_RATES, &RATES_24).ok_or(Error::NoRoom)?;
        w.put(ie::EXTENDED_RATES, &RATES_24_EXT).ok_or(Error::NoRoom)?;
    }
    if let Some(r) = rsn {
        w.put_whole(r).ok_or(Error::NoRoom)?;
    }
    Ok(w.len)
}

/// A deauthentication frame with `reason` (3: the station is leaving).
pub fn deauth(out: &mut [u8], sta: &[u8; 6], bssid: &[u8; 6], reason: u16, seq: u16) -> Result<usize, Error> {
    let n = put_header(out, mgmt_fc(DEAUTH), bssid, sta, bssid, seq)?;
    put16(out, n, reason)?;
    Ok(n + 2)
}

/// A network seen in a beacon or probe response.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bss<'a> {
    pub bssid: [u8; 6],
    pub beacon_interval: u16,
    pub capability: u16,
    pub ssid: &'a [u8],
    pub channel: Option<u8>,
    /// The RSN element, header included (what association and the handshake repeat), if the network announces one.
    pub rsn: Option<&'a [u8]>,
}

impl<'a> Bss<'a> {
    /// Parse a beacon or probe response frame.
    pub fn parse(f: &'a [u8]) -> Result<Bss<'a>, Error> {
        let h = Header::parse(f)?;
        if h.ty != TYPE_MGMT || !matches!(h.subtype, BEACON | PROBE_RESP) {
            return Err(Error::Unsupported);
        }
        let b = &f[h.len..];
        if b.len() < 12 {
            return Err(Error::Truncated);
        }
        let ies = &b[12..];
        Ok(Bss {
            bssid: h.addr3,
            beacon_interval: u16::from_le_bytes([b[8], b[9]]),
            capability: u16::from_le_bytes([b[10], b[11]]),
            ssid: Elements::find(ies, ie::SSID).unwrap_or(&[]),
            channel: Elements::find(ies, ie::DS_PARAMS).and_then(|v| v.first().copied()),
            rsn: Elements::find_whole(ies, ie::RSN),
        })
    }

    pub fn protected(&self) -> bool {
        self.capability & CAP_PRIVACY != 0
    }
}

/// The access point's answer to authentication: its status, if `f` is an authentication frame from `bssid` that completes the exchange (sequence 2).
pub fn auth_response(f: &[u8], bssid: &[u8; 6]) -> Result<u16, Error> {
    let h = Header::parse(f)?;
    if h.ty != TYPE_MGMT || h.subtype != AUTH || h.addr2 != *bssid {
        return Err(Error::Unsupported);
    }
    let b = &f[h.len..];
    if b.len() < 6 {
        return Err(Error::Truncated);
    }
    if u16::from_le_bytes([b[2], b[3]]) != 2 {
        return Err(Error::Unsupported);
    }
    Ok(u16::from_le_bytes([b[4], b[5]]))
}

/// The access point's answer to association: (status, association id).
pub fn assoc_response(f: &[u8], bssid: &[u8; 6]) -> Result<(u16, u16), Error> {
    let h = Header::parse(f)?;
    if h.ty != TYPE_MGMT || h.subtype != ASSOC_RESP || h.addr2 != *bssid {
        return Err(Error::Unsupported);
    }
    let b = &f[h.len..];
    if b.len() < 6 {
        return Err(Error::Truncated);
    }
    Ok((u16::from_le_bytes([b[2], b[3]]), u16::from_le_bytes([b[4], b[5]]) & 0x3FFF))
}

/// The reason in a deauthentication or disassociation frame from `bssid`.
pub fn disconnect_reason(f: &[u8], bssid: &[u8; 6]) -> Result<u16, Error> {
    let h = Header::parse(f)?;
    if h.ty != TYPE_MGMT || !matches!(h.subtype, DEAUTH | DISASSOC) || h.addr2 != *bssid {
        return Err(Error::Unsupported);
    }
    let b = &f[h.len..];
    if b.len() < 2 {
        return Err(Error::Truncated);
    }
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

const LLC_SNAP: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// A data frame from the access point (FromDS) as an Ethernet frame: destination, source, EtherType, payload. The body must be plaintext (decrypted by the caller; see `ccmp`).
/// Returns the length written. EAPOL frames (EtherType 0x888E) come out the same way: the handshake reads them there.
pub fn data_to_ethernet(f: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let h = Header::parse(f)?;
    if h.ty != TYPE_DATA || h.subtype & 4 != 0 || !h.from_ds || h.to_ds {
        return Err(Error::Unsupported); // null frames carry no data; only the infrastructure downlink is handled
    }
    let b = &f[h.len..];
    if b.len() < 8 || b[..6] != LLC_SNAP {
        return Err(Error::Unsupported);
    }
    let payload = &b[8..];
    let total = 14 + payload.len();
    if out.len() < total {
        return Err(Error::NoRoom);
    }
    out[0..6].copy_from_slice(&h.addr1); // destination
    out[6..12].copy_from_slice(&h.addr3); // source
    out[12..14].copy_from_slice(&b[6..8]);
    out[14..total].copy_from_slice(payload);
    Ok(total)
}

/// The same for a frame *to* the access point (ToDS): what an access point (or a test standing in for one) reads: destination, source, EtherType, payload.
#[cfg(test)]
pub(crate) fn data_to_ethernet_uplink(f: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let h = Header::parse(f)?;
    let b = &f[h.len..];
    if h.ty != TYPE_DATA || !h.to_ds || b.len() < 8 || b[..6] != LLC_SNAP || out.len() < 14 + b.len() - 8 {
        return Err(Error::Unsupported);
    }
    out[0..6].copy_from_slice(&h.addr3);
    out[6..12].copy_from_slice(&h.addr2);
    out[12..14].copy_from_slice(&b[6..8]);
    out[14..14 + b.len() - 8].copy_from_slice(&b[8..]);
    Ok(14 + b.len() - 8)
}

/// An Ethernet frame as a data frame to the access point (ToDS): the header (`protected` sets the protected bit, for a body the caller will encrypt in place afterwards), then
/// LLC/SNAP and the payload. Returns (the header's length, the total length).
pub fn ethernet_to_data(eth: &[u8], bssid: &[u8; 6], sta: &[u8; 6], protected: bool, seq: u16, out: &mut [u8]) -> Result<(usize, usize), Error> {
    if eth.len() < 14 {
        return Err(Error::Truncated);
    }
    let total = MGMT_HDR + 8 + eth.len() - 14;
    if out.len() < total {
        return Err(Error::NoRoom);
    }
    let fc = (TYPE_DATA as u16) << 2 | FC_TO_DS | if protected { FC_PROTECTED } else { 0 };
    let dest = addr(eth, 0);
    put_header(out, fc, bssid, sta, &dest, seq)?;
    out[24..30].copy_from_slice(&LLC_SNAP);
    out[30..32].copy_from_slice(&eth[12..14]);
    out[32..total].copy_from_slice(&eth[14..]);
    Ok((MGMT_HDR, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STA: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const AP: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

    fn beacon(ssid: &[u8], channel: u8, rsn: Option<&[u8]>) -> std::vec::Vec<u8> {
        let mut f = std::vec![0u8; 24];
        f[0] = (BEACON << 4) as u8;
        f[4..10].copy_from_slice(&BROADCAST);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&AP);
        f.extend_from_slice(&[0; 8]); // timestamp
        f.extend_from_slice(&100u16.to_le_bytes());
        f.extend_from_slice(&(CAP_ESS | if rsn.is_some() { CAP_PRIVACY } else { 0 }).to_le_bytes());
        f.extend_from_slice(&[0, ssid.len() as u8]);
        f.extend_from_slice(ssid);
        f.extend_from_slice(&[1, 2, 0x82, 0x84, 3, 1, channel]);
        if let Some(r) = rsn {
            f.extend_from_slice(r);
        }
        f
    }

    #[test]
    fn a_beacon_is_read() {
        let f = beacon(b"home", 6, Some(&ie::STA_RSN));
        let b = Bss::parse(&f).unwrap();
        assert_eq!((b.bssid, b.beacon_interval, b.ssid, b.channel), (AP, 100, &b"home"[..], Some(6)));
        assert!(b.protected());
        assert_eq!(b.rsn, Some(&ie::STA_RSN[..]));
        let open = beacon(b"cafe", 11, None);
        let b = Bss::parse(&open).unwrap();
        assert!(!b.protected() && b.rsn.is_none());
        assert_eq!(Bss::parse(&f[..30]), Err(Error::Truncated));
    }

    #[test]
    fn requests_parse_back() {
        let mut b = [0u8; 200];
        let n = probe_request(&mut b, &STA, b"home", 5).unwrap();
        let h = Header::parse(&b[..n]).unwrap();
        assert_eq!((h.ty, h.subtype, h.addr1, h.addr2, h.seq), (TYPE_MGMT, PROBE_REQ, BROADCAST, STA, 5));
        assert_eq!(Elements::find(&b[h.len..n], ie::SSID), Some(&b"home"[..]));
        let n = auth_request(&mut b, &STA, &AP, 6).unwrap();
        let h = Header::parse(&b[..n]).unwrap();
        assert_eq!((h.subtype, h.addr1, h.addr3), (AUTH, AP, AP));
        assert_eq!(&b[h.len..n], &[0, 0, 1, 0, 0, 0]);
        let n = assoc_request(&mut b, &STA, &AP, b"home", Some(&ie::STA_RSN), 6, 7).unwrap();
        let h = Header::parse(&b[..n]).unwrap();
        let body = &b[h.len..n];
        assert_eq!(u16::from_le_bytes([body[0], body[1]]), CAP_ESS | CAP_PRIVACY);
        assert_eq!(Elements::find_whole(&body[4..], ie::RSN), Some(&ie::STA_RSN[..]));
        assert_eq!(assoc_request(&mut b[..40], &STA, &AP, b"home", Some(&ie::STA_RSN), 6, 7), Err(Error::NoRoom));
    }

    #[test]
    fn answers_from_the_access_point() {
        let mut f = std::vec![0u8; 24];
        f[0] = (AUTH << 4) as u8;
        f[4..10].copy_from_slice(&STA);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&AP);
        f.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
        assert_eq!(auth_response(&f, &AP), Ok(0));
        assert_eq!(auth_response(&f, &STA), Err(Error::Unsupported)); // not from that address
        let mut a = std::vec![0u8; 24];
        a[0] = (ASSOC_RESP << 4) as u8;
        a[10..16].copy_from_slice(&AP);
        a.extend_from_slice(&[0x11, 0, 0, 0, 0x01, 0xC0]); // capabilities, status 0, AID 1 with the two top bits set
        assert_eq!(assoc_response(&a, &AP), Ok((0, 1)));
        let mut d = std::vec![0u8; 24];
        d[0] = (DEAUTH << 4) as u8;
        d[10..16].copy_from_slice(&AP);
        d.extend_from_slice(&[15, 0]);
        assert_eq!(disconnect_reason(&d, &AP), Ok(15));
    }

    #[test]
    fn data_frames_and_ethernet() {
        let eth: std::vec::Vec<u8> = [&AP[..], &STA[..], &[0x08, 0x00], b"payload"].concat();
        let mut up = [0u8; 100];
        let (hl, n) = ethernet_to_data(&eth, &AP, &STA, false, 9, &mut up).unwrap();
        assert_eq!(hl, 24);
        let h = Header::parse(&up[..n]).unwrap();
        assert!(h.to_ds && !h.from_ds && h.addr1 == AP && h.addr2 == STA && h.addr3 == AP && h.seq == 9);
        // the downlink: the same body as the access point sends it (FromDS: receiver, transmitter = BSSID, source)
        let mut down = up[..n].to_vec();
        down[1] = 2; // FromDS
        down[4..10].copy_from_slice(&STA);
        down[10..16].copy_from_slice(&AP);
        down[16..22].copy_from_slice(&[0x66; 6]);
        let mut e = [0u8; 100];
        let m = data_to_ethernet(&down, &mut e).unwrap();
        assert_eq!(&e[..6], &STA);
        assert_eq!(&e[6..12], &[0x66; 6]);
        assert_eq!(&e[12..m], &[&[0x08u8, 0x00][..], b"payload"].concat()[..]);
        assert_eq!(data_to_ethernet(&up[..n], &mut e), Err(Error::Unsupported)); // the uplink is not for us
    }

    #[test]
    fn qos_and_four_address_headers_are_measured() {
        let mut f = [0u8; 40];
        f[0] = (QOS_DATA << 4 | (TYPE_DATA << 2)) as u8;
        f[1] = 2;
        assert_eq!(Header::parse(&f).unwrap().len, 26);
        f[1] = 3; // ToDS and FromDS
        assert_eq!(Header::parse(&f).unwrap().len, 32);
        f[1] = 2 | 0x80; // QoS with the HT control field
        assert_eq!(Header::parse(&f).unwrap().len, 30);
        f[0] = (1 << 2) as u8; // a control frame
        assert_eq!(Header::parse(&f), Err(Error::Unsupported));
    }
}
