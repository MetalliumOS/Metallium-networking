//! Information elements (IEEE 802.11 section 9.4.2): the tag-length-value items that management frames end with, and the RSN element that announces a network's security.

pub const SSID: u8 = 0;
pub const SUPPORTED_RATES: u8 = 1;
pub const DS_PARAMS: u8 = 3;
pub const TIM: u8 = 5;
pub const RSN: u8 = 48;
pub const EXTENDED_RATES: u8 = 50;
pub const HT_CAPABILITIES: u8 = 45;
pub const HT_OPERATION: u8 = 61;
pub const VENDOR: u8 = 221;

/// The elements of a buffer, in order, as (id, whole element including its two header bytes, value). A truncated last element ends the walk.
pub struct Elements<'a>(&'a [u8]);

impl<'a> Elements<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Elements(body)
    }

    /// The value of the first element with `id`.
    pub fn find(body: &'a [u8], id: u8) -> Option<&'a [u8]> {
        Elements(body).find_map(|(i, _, v)| (i == id).then_some(v))
    }

    /// The first element with `id`, header included (what a handshake compares byte for byte).
    pub fn find_whole(body: &'a [u8], id: u8) -> Option<&'a [u8]> {
        Elements(body).find_map(|(i, w, _)| (i == id).then_some(w))
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = (u8, &'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let d = self.0;
        if d.len() < 2 {
            return None;
        }
        let l = d[1] as usize;
        if d.len() < 2 + l {
            self.0 = &[];
            return None;
        }
        let item = (d[0], &d[..2 + l], &d[2..2 + l]);
        self.0 = &d[2 + l..];
        Some(item)
    }
}

/// Appends elements to a buffer.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pub len: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8], len: usize) -> Self {
        Writer { buf, len }
    }

    pub fn put(&mut self, id: u8, value: &[u8]) -> Option<()> {
        if value.len() > 255 || self.len + 2 + value.len() > self.buf.len() {
            return None;
        }
        self.buf[self.len] = id;
        self.buf[self.len + 1] = value.len() as u8;
        self.buf[self.len + 2..self.len + 2 + value.len()].copy_from_slice(value);
        self.len += 2 + value.len();
        Some(())
    }

    /// An element already complete (id, length and value), such as the RSN element copied from a beacon.
    pub fn put_whole(&mut self, element: &[u8]) -> Option<()> {
        if self.len + element.len() > self.buf.len() {
            return None;
        }
        self.buf[self.len..self.len + element.len()].copy_from_slice(element);
        self.len += element.len();
        Some(())
    }
}

/// A cipher or key-management suite: OUI 00-0F-AC and a type.
pub const CIPHER_TKIP: u8 = 2;
pub const CIPHER_CCMP: u8 = 4;
pub const AKM_8021X: u8 = 1;
pub const AKM_PSK: u8 = 2;
pub const AKM_SAE: u8 = 8;
const OUI: [u8; 3] = [0x00, 0x0F, 0xAC];

/// What an RSN element announces, reduced to what a station chooses by.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Rsn {
    pub group_cipher: u8,
    pub ccmp: bool,
    pub tkip: bool,
    pub psk: bool,
    pub sae: bool,
    pub eap: bool,
    /// The management frame protection bits of the capabilities field: capable (bit 7), required (bit 6).
    pub mfp_capable: bool,
    pub mfp_required: bool,
}

impl Rsn {
    /// Parse an RSN element's value (version 1). Suites of other vendors are skipped.
    pub fn parse(v: &[u8]) -> Option<Rsn> {
        if v.len() < 8 || u16::from_le_bytes([v[0], v[1]]) != 1 {
            return None;
        }
        let mut r = Rsn::default();
        let suite = |b: &[u8]| (b[..3] == OUI).then_some(b[3]);
        r.group_cipher = suite(&v[2..6]).unwrap_or(0);
        let mut at = 6;
        let n = u16::from_le_bytes([v[at], v[at + 1]]) as usize;
        at += 2;
        for _ in 0..n {
            match suite(v.get(at..at + 4)?) {
                Some(CIPHER_CCMP) => r.ccmp = true,
                Some(CIPHER_TKIP) => r.tkip = true,
                _ => {}
            }
            at += 4;
        }
        let n = u16::from_le_bytes([*v.get(at)?, *v.get(at + 1)?]) as usize;
        at += 2;
        for _ in 0..n {
            match suite(v.get(at..at + 4)?) {
                Some(AKM_PSK) => r.psk = true,
                Some(AKM_SAE) => r.sae = true,
                Some(AKM_8021X) => r.eap = true,
                _ => {}
            }
            at += 4;
        }
        if let Some(c) = v.get(at..at + 2) {
            r.mfp_capable = c[0] & 0x80 != 0;
            r.mfp_required = c[0] & 0x40 != 0;
        }
        Some(r)
    }

    /// Can a WPA2-Personal station with CCMP join: a CCMP pairwise cipher, the PSK key management, and no management-frame protection required (this stack has none yet)?
    pub fn wpa2_psk_ccmp(&self) -> bool {
        self.ccmp && self.psk && !self.mfp_required
    }
}

/// The RSN element a WPA2-Personal station puts in its association request: CCMP for both the group and the pairwise cipher, PSK key management, no capabilities.
pub const STA_RSN: [u8; 22] = [48, 20, 1, 0, 0x00, 0x0F, 0xAC, CIPHER_CCMP, 1, 0, 0x00, 0x0F, 0xAC, CIPHER_CCMP, 1, 0, 0x00, 0x0F, 0xAC, AKM_PSK, 0, 0];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walking_and_finding() {
        let body = [0, 3, b'a', b'b', b'c', 3, 1, 6, 221, 2, 1];
        let all: std::vec::Vec<_> = Elements::new(&body).map(|(i, _, v)| (i, v.len())).collect();
        assert_eq!(all, [(0, 3), (3, 1)]); // the last element is cut short: it ends the walk
        assert_eq!(Elements::find(&body, 0), Some(&b"abc"[..]));
        assert_eq!(Elements::find(&body, 3), Some(&[6u8][..]));
        assert_eq!(Elements::find_whole(&body, 3), Some(&[3u8, 1, 6][..]));
        assert_eq!(Elements::find(&body, 48), None);
    }

    #[test]
    fn writer_refuses_overflow() {
        let mut b = [0u8; 8];
        let mut w = Writer::new(&mut b, 0);
        assert!(w.put(0, b"abcd").is_some());
        assert!(w.put(1, b"abcd").is_none());
        assert_eq!(w.len, 6);
    }

    #[test]
    fn the_station_element_is_what_the_parser_reads() {
        let r = Rsn::parse(&STA_RSN[2..]).unwrap();
        assert!(r.ccmp && r.psk && !r.tkip && !r.sae && r.wpa2_psk_ccmp());
        assert_eq!(r.group_cipher, CIPHER_CCMP);
    }

    #[test]
    fn mixed_mode_and_sae_networks() {
        // version 1; group TKIP; pairwise CCMP and TKIP; AKMs PSK and SAE; capabilities: MFP capable
        let v = [
            1, 0, 0x00, 0x0F, 0xAC, 2, 2, 0, 0x00, 0x0F, 0xAC, 4, 0x00, 0x0F, 0xAC, 2, 2, 0, 0x00, 0x0F, 0xAC, 2, 0x00, 0x0F, 0xAC, 8, 0x80, 0,
        ];
        let r = Rsn::parse(&v).unwrap();
        assert_eq!(r.group_cipher, CIPHER_TKIP);
        assert!(r.ccmp && r.tkip && r.psk && r.sae && r.mfp_capable && !r.mfp_required && r.wpa2_psk_ccmp());
        // a truncated element is not read
        assert!(Rsn::parse(&v[..14]).is_none());
        // a vendor suite is skipped
        let mut w = v;
        w[8] = 0x00;
        w[9] = 0x50;
        w[10] = 0xF2;
        let r = Rsn::parse(&w).unwrap();
        assert!(!r.ccmp && r.tkip);
    }

    #[test]
    fn wpa3_only_and_mfp_required_are_not_joinable() {
        let sae_only = [1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 8, 0xC0, 0];
        let r = Rsn::parse(&sae_only).unwrap();
        assert!(r.sae && !r.psk && r.mfp_required && !r.wpa2_psk_ccmp());
        let psk_mfpr = [1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0xC0, 0];
        assert!(!Rsn::parse(&psk_mfpr).unwrap().wpa2_psk_ccmp());
    }
}
