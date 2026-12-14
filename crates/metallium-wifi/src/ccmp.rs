//! CCMP, the cipher of WPA2 (IEEE 802.11 section 12.5.3): AES-CCM over the frame body, keyed by the handshake's temporal key. `protect` and `unprotect` turn a data frame into its
//! protected form and back in place; `Session` holds the keys, the packet-number counters and the replay checks of an association, and converts between Ethernet frames and protected
//! 802.11 data frames. A protected frame is: the MAC header, an 8-byte CCMP header (the 48-bit packet number split around a key id byte), the encrypted body, an 8-byte integrity tag.
//! The nonce is the priority, the transmitter's address and the packet number; the additional authenticated data is the header with the fields that may change in transit masked.
use crate::ccm::{self, NONCE, TAG};
use crate::frame::{self, Header, TYPE_DATA};
use crate::wpa::Keys;

pub const HEADER: usize = 8;
pub const OVERHEAD: usize = HEADER + TAG;
const EXT_IV: u8 = 0x20;
const PN_MAX: u64 = (1 << 48) - 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    NoRoom,
    /// Not a protected data frame, or the extended IV bit is missing.
    NotProtected,
    /// The integrity tag does not match: damaged, forged, or the wrong key.
    BadTag,
    /// The packet number is not higher than the last accepted one.
    Replay,
    /// No key for this frame's key id.
    NoKey,
    /// The packet numbers are used up (2^48 frames): the keys must be renewed.
    Exhausted,
}

fn aad(f: &[u8], h: &Header, out: &mut [u8; 32]) -> usize {
    let fc = u16::from_le_bytes([f[0], f[1]]);
    // keep: protocol version, type, the subtype (except bits 4-6 of a QoS frame), ToDS, FromDS, More Fragments; clear: Retry, Power Management, More Data, Order (QoS); set: Protected
    let mut m = fc & !(1 << 11 | 1 << 12 | 1 << 13) | 1 << 14;
    let qos = h.ty == TYPE_DATA && h.subtype & 8 != 0;
    if qos {
        m &= !(0x70 | 1 << 15);
    }
    out[0..2].copy_from_slice(&m.to_le_bytes());
    out[2..8].copy_from_slice(&h.addr1);
    out[8..14].copy_from_slice(&h.addr2);
    out[14..20].copy_from_slice(&h.addr3);
    out[20..22].copy_from_slice(&(u16::from_le_bytes([f[22], f[23]]) & 0x000F).to_le_bytes()); // only the fragment number
    let mut n = 22;
    if h.to_ds && h.from_ds {
        out[n..n + 6].copy_from_slice(&f[24..30]);
        n += 6;
    }
    if qos {
        out[n] = f[h.len - if f[1] & 0x80 != 0 { 6 } else { 2 }] & 0x0F; // the TID: the QoS control's low four bits
        out[n + 1] = 0;
        n += 2;
    }
    n
}

fn tid(f: &[u8], h: &Header) -> u8 {
    if h.ty == TYPE_DATA && h.subtype & 8 != 0 {
        f[h.len - if f[1] & 0x80 != 0 { 6 } else { 2 }] & 0x0F
    } else {
        0
    }
}

fn nonce(tid: u8, addr2: &[u8; 6], pn: u64) -> [u8; NONCE] {
    let mut n = [0u8; NONCE];
    n[0] = tid & 0x0F;
    n[1..7].copy_from_slice(addr2);
    n[7..13].copy_from_slice(&pn.to_be_bytes()[2..]);
    n
}

fn ccmp_header(pn: u64, key_id: u8) -> [u8; HEADER] {
    let p = pn.to_le_bytes();
    [p[0], p[1], 0, EXT_IV | (key_id & 3) << 6, p[2], p[3], p[4], p[5]]
}

/// Protect a data frame in place. `f[..len]` is a frame whose header has the protected bit set (`frame::ethernet_to_data(.., protected = true, ..)`) and a plaintext body; the buffer must
/// have `OVERHEAD` spare bytes. Returns the new length.
pub fn protect(key: &[u8; 16], pn: u64, key_id: u8, f: &mut [u8], len: usize) -> Result<usize, Error> {
    let h = Header::parse(&f[..len]).map_err(|_| Error::Truncated)?;
    if h.ty != TYPE_DATA || !h.protected {
        return Err(Error::NotProtected);
    }
    if f.len() < len + OVERHEAD {
        return Err(Error::NoRoom);
    }
    if pn > PN_MAX {
        return Err(Error::Exhausted);
    }
    let mut a = [0u8; 32];
    let an = aad(f, &h, &mut a);
    let n = nonce(tid(f, &h), &h.addr2, pn);
    f.copy_within(h.len..len, h.len + HEADER);
    f[h.len..h.len + HEADER].copy_from_slice(&ccmp_header(pn, key_id));
    let body = len - h.len;
    let tag = ccm::seal(key, &n, &a[..an], &mut f[h.len + HEADER..h.len + HEADER + body]);
    f[h.len + HEADER + body..h.len + HEADER + body + TAG].copy_from_slice(&tag);
    Ok(len + OVERHEAD)
}

/// What `unprotect` found: the packet number, the key id from the CCMP header, the priority, and the frame's length after decryption (the CCMP header and tag removed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened {
    pub pn: u64,
    pub key_id: u8,
    pub tid: u8,
    pub len: usize,
}

/// The CCMP header of a protected frame (its packet number and key id), before decrypting: so the right key and replay counter can be chosen.
pub fn peek(f: &[u8]) -> Result<(u64, u8, u8), Error> {
    let h = Header::parse(f).map_err(|_| Error::Truncated)?;
    if h.ty != TYPE_DATA || !h.protected {
        return Err(Error::NotProtected);
    }
    let c = f.get(h.len..h.len + HEADER).ok_or(Error::Truncated)?;
    if c[3] & EXT_IV == 0 {
        return Err(Error::NotProtected);
    }
    let pn = c[0] as u64 | (c[1] as u64) << 8 | (c[4] as u64) << 16 | (c[5] as u64) << 24 | (c[6] as u64) << 32 | (c[7] as u64) << 40;
    Ok((pn, c[3] >> 6, tid(f, &h)))
}

/// Verify and decrypt a protected data frame in place. On success the buffer holds the plain frame (protected bit cleared) in `f[..opened.len]`. On a bad tag nothing usable is left.
pub fn unprotect(key: &[u8; 16], f: &mut [u8]) -> Result<Opened, Error> {
    let (pn, key_id, t) = peek(f)?;
    let h = Header::parse(f).map_err(|_| Error::Truncated)?;
    if f.len() < h.len + OVERHEAD {
        return Err(Error::Truncated);
    }
    let mut a = [0u8; 32];
    let an = aad(f, &h, &mut a);
    let n = nonce(t, &h.addr2, pn);
    let body = f.len() - h.len - OVERHEAD;
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(&f[h.len + HEADER + body..h.len + HEADER + body + TAG]);
    f.copy_within(h.len + HEADER..h.len + HEADER + body, h.len);
    if !ccm::open(key, &n, &a[..an], &mut f[h.len..h.len + body], &tag) {
        return Err(Error::BadTag);
    }
    f[1] &= !0x40; // the protected bit
    Ok(Opened { pn, key_id, tid: t, len: h.len + body })
}

/// The keys and counters of one association.
pub struct Session {
    bssid: [u8; 6],
    mac: [u8; 6],
    tk: [u8; 16],
    gtk: [u8; 16],
    gtk_id: u8,
    tx_pn: u64,
    /// The last accepted packet number per priority (0..=7 and the rest in 8), for the pairwise key and the group key.
    rx_ptk: [u64; 9],
    rx_gtk: [u64; 9],
}

impl Session {
    /// Install the keys a finished handshake produced. A group key of other than 16 bytes (TKIP's) is not usable with CCMP: group frames are then refused.
    pub fn new(keys: &Keys, bssid: [u8; 6], mac: [u8; 6]) -> Session {
        let mut gtk = [0u8; 16];
        let usable = keys.gtk_len == 16;
        if usable {
            gtk.copy_from_slice(&keys.gtk[..16]);
        }
        Session { bssid, mac, tk: keys.ptk.tk, gtk, gtk_id: if usable { keys.gtk_id } else { 4 }, tx_pn: 0, rx_ptk: [0; 9], rx_gtk: [keys.gtk_rsc; 9] }
    }

    /// An Ethernet frame (destination, source, EtherType, payload) as a protected data frame to the access point. Returns the length. The buffer must hold the frame and `OVERHEAD`.
    pub fn send(&mut self, eth: &[u8], seq: u16, out: &mut [u8]) -> Result<usize, Error> {
        let (_, len) = frame::ethernet_to_data(eth, &self.bssid, &self.mac, true, seq, out).map_err(|_| Error::NoRoom)?;
        self.tx_pn += 1;
        if self.tx_pn > PN_MAX {
            return Err(Error::Exhausted);
        }
        protect(&self.tk, self.tx_pn, 0, out, len)
    }

    /// A frame from the access point: decrypt it (`f` is overwritten) and write the Ethernet frame to `eth`; returns its length. Frames for the group are read with the group key.
    pub fn receive(&mut self, f: &mut [u8], eth: &mut [u8]) -> Result<usize, Error> {
        let h = Header::parse(f).map_err(|_| Error::Truncated)?;
        if h.addr2 != self.bssid {
            return Err(Error::NotProtected);
        }
        let (pn, key_id, t) = peek(f)?;
        let (key, last) = if key_id == 0 {
            (self.tk, &mut self.rx_ptk[(t as usize).min(8)])
        } else if key_id == self.gtk_id {
            (self.gtk, &mut self.rx_gtk[(t as usize).min(8)])
        } else {
            return Err(Error::NoKey);
        };
        if pn <= *last {
            return Err(Error::Replay);
        }
        let o = unprotect(&key, f)?;
        *last = o.pn; // only after the tag has been checked: a forged frame must not move the counter
        frame::data_to_ethernet(&f[..o.len], eth).map_err(|_| Error::NotProtected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wpa::Ptk;

    const AP: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    const STA: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const TK: [u8; 16] = [0x33; 16];
    const GTK: [u8; 16] = [0x77; 16];

    fn keys() -> Keys {
        let mut gtk = [0u8; 32];
        gtk[..16].copy_from_slice(&GTK);
        Keys { ptk: Ptk { kck: [1; 16], kek: [2; 16], tk: TK }, gtk, gtk_len: 16, gtk_id: 1, gtk_rsc: 0 }
    }

    /// A frame as the access point would send it to `dest`: FromDS, from `src`, encrypted under `key` with packet number `pn`.
    fn downlink(key: &[u8; 16], key_id: u8, pn: u64, dest: [u8; 6], src: [u8; 6], payload: &[u8]) -> std::vec::Vec<u8> {
        let eth: std::vec::Vec<u8> = [&AP[..], &src[..], &[0x08, 0x00], payload].concat();
        let mut f = std::vec![0u8; 24 + 8 + payload.len() + OVERHEAD];
        let (_, n) = frame::ethernet_to_data(&eth, &AP, &src, true, 3, &mut f).unwrap();
        f[1] = 2 | 0x40; // FromDS, protected
        f[4..10].copy_from_slice(&dest);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&src);
        let m = protect(key, pn, key_id, &mut f, n).unwrap();
        f.truncate(m);
        f
    }

    #[test]
    fn a_frame_to_the_access_point_round_trips() {
        let mut s = Session::new(&keys(), AP, STA);
        let eth: std::vec::Vec<u8> = [&AP[..], &STA[..], &[0x08, 0x06], b"hello over the air"].concat();
        let mut out = [0u8; 200];
        let n = s.send(&eth, 7, &mut out).unwrap();
        assert_eq!(n, 24 + 8 + 8 + 18 + 8);
        // the header: PN 1, key id 0, extended IV set; the body is not the plaintext
        assert_eq!(&out[24..32], &[1, 0, 0, 0x20, 0, 0, 0, 0]);
        assert_ne!(&out[32 + 8..32 + 8 + 18], b"hello over the air");
        // the access point opens it with the same key
        let o = unprotect(&TK, &mut out[..n]).unwrap();
        assert_eq!((o.pn, o.key_id, o.len), (1, 0, 24 + 8 + 18));
        assert_eq!(&out[32..32 + 18], b"hello over the air");
        // the next frame has the next number
        let n2 = s.send(&eth, 8, &mut out).unwrap();
        assert_eq!(peek(&out[..n2]).unwrap().0, 2);
    }

    #[test]
    fn a_frame_from_the_access_point_is_opened_and_replays_are_refused() {
        let mut s = Session::new(&keys(), AP, STA);
        let f = downlink(&TK, 0, 5, STA, [0x66; 6], b"reply");
        let mut eth = [0u8; 100];
        let n = s.receive(&mut f.clone(), &mut eth).unwrap();
        assert_eq!(&eth[..6], &STA);
        assert_eq!(&eth[6..12], &[0x66; 6]);
        assert_eq!(&eth[14..n], b"reply");
        assert_eq!(s.receive(&mut f.clone(), &mut eth), Err(Error::Replay));
        // a lower number than the last accepted is a replay too; a higher one is accepted
        assert_eq!(s.receive(&mut downlink(&TK, 0, 4, STA, [0x66; 6], b"old").clone(), &mut eth), Err(Error::Replay));
        assert!(s.receive(&mut downlink(&TK, 0, 6, STA, [0x66; 6], b"new"), &mut eth).is_ok());
    }

    #[test]
    fn tampering_is_detected_and_does_not_move_the_replay_counter() {
        let mut s = Session::new(&keys(), AP, STA);
        let good = downlink(&TK, 0, 9, STA, [0x66; 6], b"payload");
        let mut eth = [0u8; 100];
        // (the duration field, bytes 2 and 3, and the sequence number are not covered: the radio rewrites them)
        for pos in [0, 4, 10, 16, 22, 24, 28, 32, 36, good.len() - 1] {
            let mut bad = good.clone();
            bad[pos] ^= 0x01;
            // (a flipped bit in an address, the fragment number, the packet number, the body or the tag: refused)
            assert!(s.receive(&mut bad, &mut eth).is_err(), "position {pos}");
        }
        assert!(s.receive(&mut good.clone(), &mut eth).is_ok()); // the genuine frame still gets through after the forgeries
        // the fields allowed to change in transit (retry, power management) do not affect the tag
        let mut retry = downlink(&TK, 0, 10, STA, [0x66; 6], b"payload");
        retry[1] |= 0x08 | 0x10;
        assert!(s.receive(&mut retry, &mut eth).is_ok());
        // a wrong key fails
        let other = downlink(&[9; 16], 0, 11, STA, [0x66; 6], b"payload");
        assert_eq!(s.receive(&mut other.clone(), &mut eth), Err(Error::BadTag));
    }

    #[test]
    fn group_frames_use_the_group_key_and_their_own_counter() {
        let mut s = Session::new(&keys(), AP, STA);
        let mut eth = [0u8; 100];
        let b = downlink(&GTK, 1, 3, frame::BROADCAST, [0x66; 6], b"broadcast");
        assert!(s.receive(&mut b.clone(), &mut eth).is_ok());
        assert_eq!(&eth[..6], &frame::BROADCAST);
        // the unicast counter is separate: PN 3 for the pairwise key is fine
        assert!(s.receive(&mut downlink(&TK, 0, 3, STA, [0x66; 6], b"uni"), &mut eth).is_ok());
        // an unknown key id
        assert_eq!(s.receive(&mut downlink(&GTK, 2, 4, frame::BROADCAST, [0x66; 6], b"x"), &mut eth), Err(Error::NoKey));
        // the group counter starts from the RSC the handshake announced
        let mut k = keys();
        k.gtk_rsc = 100;
        let mut s = Session::new(&k, AP, STA);
        assert_eq!(s.receive(&mut downlink(&GTK, 1, 99, frame::BROADCAST, [0x66; 6], b"x"), &mut eth), Err(Error::Replay));
        assert!(s.receive(&mut downlink(&GTK, 1, 101, frame::BROADCAST, [0x66; 6], b"x"), &mut eth).is_ok());
    }

    #[test]
    fn the_nonce_and_header_layout() {
        assert_eq!(ccmp_header(0x0605_0403_0201, 2), [0x01, 0x02, 0, 0xA0, 0x03, 0x04, 0x05, 0x06]);
        let n = nonce(5, &STA, 0x0605_0403_0201);
        assert_eq!(n[0], 5);
        assert_eq!(&n[1..7], &STA);
        assert_eq!(&n[7..13], &[6, 5, 4, 3, 2, 1]); // the packet number, most significant byte first
    }

    #[test]
    fn qos_frames_carry_their_priority() {
        // a QoS data frame (subtype 8) from the access point, TID 5, protected with the same procedure
        let mut f = std::vec![0u8; 26 + 8 + 8 + 4 + OVERHEAD];
        f[0] = (8 << 4 | 2 << 2) as u8;
        f[1] = 2 | 0x40;
        f[4..10].copy_from_slice(&STA);
        f[10..16].copy_from_slice(&AP);
        f[16..22].copy_from_slice(&[0x66; 6]);
        f[24] = 5; // QoS control: TID 5
        f[26..34].copy_from_slice(&[0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x00]);
        f[34..38].copy_from_slice(b"qos!");
        let n = protect(&TK, 12, 0, &mut f, 38).unwrap();
        f.truncate(n);
        assert_eq!(peek(&f).unwrap(), (12, 0, 5));
        let mut s = Session::new(&keys(), AP, STA);
        let mut eth = [0u8; 100];
        let m = s.receive(&mut f, &mut eth).unwrap();
        assert_eq!(&eth[14..m], b"qos!");
        assert_eq!(s.rx_ptk[5], 12); // the counter of priority 5
    }

    #[test]
    fn unprotected_and_short_frames_are_refused() {
        let eth: std::vec::Vec<u8> = [&AP[..], &STA[..], &[0x08, 0x00], b"x"].concat();
        let mut f = [0u8; 100];
        let (_, n) = frame::ethernet_to_data(&eth, &AP, &STA, false, 1, &mut f).unwrap();
        assert_eq!(protect(&TK, 1, 0, &mut f, n), Err(Error::NotProtected));
        let mut p = [0u8; 100];
        let (_, n) = frame::ethernet_to_data(&eth, &AP, &STA, true, 1, &mut p).unwrap();
        assert_eq!(protect(&TK, 1, 0, &mut p[..n + 3], n), Err(Error::NoRoom));
        assert_eq!(unprotect(&TK, &mut p[..30]), Err(Error::Truncated));
        assert_eq!(protect(&TK, 1 << 48, 0, &mut p, n), Err(Error::Exhausted));
    }
}
