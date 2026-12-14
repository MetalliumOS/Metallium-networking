//! WPA2-Personal's key handling (IEEE 802.11i, RSN with CCMP): the pairwise master key from a passphrase, the transient keys from the 4-way handshake's nonces, the EAPOL-Key frame
//! format and its integrity code, and the station's side of the handshake (`Supplicant`). Key descriptor version 2 (HMAC-SHA-1 integrity, AES key wrap), the only one WPA2 with
//! CCMP uses. The caller supplies the random station nonce; the stack owns no entropy.
use crate::aes::key_unwrap;
use crate::sha1::{hmac, pbkdf2};

pub const PMK: usize = 32;
pub const EAPOL_HDR: usize = 4;
/// Offsets inside an EAPOL-Key frame (header included).
pub(crate) const KEY_INFO: usize = 5;
const REPLAY: usize = 9;
pub(crate) const NONCE: usize = 17;
pub(crate) const MIC: usize = 81;
const DATA_LEN: usize = 97;
const DATA: usize = 99;

// key information bits
const INFO_VERSION2: u16 = 2;
const INFO_PAIRWISE: u16 = 1 << 3;
const INFO_INSTALL: u16 = 1 << 6;
const INFO_ACK: u16 = 1 << 7;
const INFO_MIC: u16 = 1 << 8;
const INFO_SECURE: u16 = 1 << 9;
const INFO_ENCRYPTED: u16 = 1 << 12;

/// The pairwise master key of a passphrase network: PBKDF2-HMAC-SHA-1, 4096 rounds, the SSID as salt.
pub fn pmk_from_passphrase(passphrase: &[u8], ssid: &[u8]) -> [u8; PMK] {
    let mut k = [0u8; PMK];
    pbkdf2(passphrase, ssid, 4096, &mut k);
    k
}

/// The pairwise transient key, split.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ptk {
    /// Key confirmation key: the EAPOL-Key frames' integrity code.
    pub kck: [u8; 16],
    /// Key encryption key: wraps the group key in the third message.
    pub kek: [u8; 16],
    /// Temporal key: the CCMP key for unicast data.
    pub tk: [u8; 16],
}

/// PRF-384 of 802.11i (section 8.5.1.1): HMAC-SHA-1 over "Pairwise key expansion", the lower address then the higher, the lower nonce then the higher, and a counter.
pub fn derive_ptk(pmk: &[u8; PMK], aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], snonce: &[u8; 32]) -> Ptk {
    let (a_lo, a_hi) = if aa <= spa { (aa, spa) } else { (spa, aa) };
    let (n_lo, n_hi) = if anonce <= snonce { (anonce, snonce) } else { (snonce, anonce) };
    let mut out = [0u8; 60];
    for i in 0..3u8 {
        out[20 * i as usize..20 * (i as usize + 1)].copy_from_slice(&hmac(pmk, &[b"Pairwise key expansion", &[0], a_lo, a_hi, n_lo, n_hi, &[i]]));
    }
    let mut p = Ptk { kck: [0; 16], kek: [0; 16], tk: [0; 16] };
    p.kck.copy_from_slice(&out[..16]);
    p.kek.copy_from_slice(&out[16..32]);
    p.tk.copy_from_slice(&out[32..48]);
    p
}

/// The integrity code of an EAPOL-Key frame: HMAC-SHA-1 over the whole frame with the MIC field zero, cut to 16 bytes.
pub fn eapol_mic(kck: &[u8; 16], frame: &[u8]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let h = hmac(kck, &[&frame[..MIC], &z, &frame[MIC + 16..]]);
    z.copy_from_slice(&h[..16]);
    z
}

/// What went wrong with a handshake message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// Not an EAPOL-Key frame of the RSN descriptor, or truncated.
    Malformed,
    /// Not the message the handshake expects now, or a replayed one.
    Unexpected,
    /// The integrity code is wrong: a different passphrase, or a forged frame.
    BadMic,
    /// The third message's key data is not what the first association announced.
    BadKeyData,
    /// The reply does not fit the caller's buffer.
    NoRoom,
}

/// The keys a finished handshake hands to the radio's crypto.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Keys {
    pub ptk: Ptk,
    pub gtk: [u8; 32],
    pub gtk_len: usize,
    pub gtk_id: u8,
    /// The group key's receive sequence counter at installation (the Key RSC field of message 3, little-endian): group frames must carry a higher packet number.
    pub gtk_rsc: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    WaitMsg1,
    WaitMsg3,
    Done,
}

/// The station's side of the 4-way handshake.
pub struct Supplicant {
    pmk: [u8; PMK],
    aa: [u8; 6],
    spa: [u8; 6],
    snonce: [u8; 32],
    /// The RSN information element the station put in its association request, repeated in message 2.
    rsn: [u8; MAX_RSN],
    rsn_len: usize,
    /// The one the access point announced in its beacon or probe response; message 3 must repeat it.
    ap_rsn: [u8; MAX_RSN],
    ap_rsn_len: usize,
    state: State,
    anonce: [u8; 32],
    ptk: Option<Ptk>,
    replay: Option<u64>,
}

/// What `Supplicant::receive` produced: a frame to send (its length in the buffer given), and the keys once the third message has been accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Output {
    pub reply: usize,
    pub keys: Option<Keys>,
}

fn put_header(out: &mut [u8], info: u16, replay: u64, nonce: &[u8; 32], data: &[u8]) -> Result<usize, Error> {
    let total = DATA + data.len();
    if out.len() < total {
        return Err(Error::NoRoom);
    }
    out[..total].fill(0);
    out[0] = 2; // EAPOL version 2 (802.1X-2004)
    out[1] = 3; // type: key
    out[2..4].copy_from_slice(&((total - EAPOL_HDR) as u16).to_be_bytes());
    out[4] = 2; // descriptor type: RSN
    out[KEY_INFO..KEY_INFO + 2].copy_from_slice(&info.to_be_bytes());
    out[7..9].copy_from_slice(&16u16.to_be_bytes()); // key length: CCMP's 16
    out[REPLAY..REPLAY + 8].copy_from_slice(&replay.to_be_bytes());
    out[NONCE..NONCE + 32].copy_from_slice(nonce);
    out[DATA_LEN..DATA_LEN + 2].copy_from_slice(&(data.len() as u16).to_be_bytes());
    out[DATA..total].copy_from_slice(data);
    Ok(total)
}

/// The longest RSN element the supplicant keeps (the standard's own are 22 to about 40 bytes).
pub const MAX_RSN: usize = 96;

impl Supplicant {
    /// `None` if an element is longer than `MAX_RSN`.
    pub fn new(pmk: [u8; PMK], aa: [u8; 6], spa: [u8; 6], snonce: [u8; 32], rsn: &[u8], ap_rsn: &[u8]) -> Option<Self> {
        if rsn.len() > MAX_RSN || ap_rsn.len() > MAX_RSN {
            return None;
        }
        let (mut a, mut b) = ([0u8; MAX_RSN], [0u8; MAX_RSN]);
        a[..rsn.len()].copy_from_slice(rsn);
        b[..ap_rsn.len()].copy_from_slice(ap_rsn);
        Some(Supplicant { pmk, aa, spa, snonce, rsn: a, rsn_len: rsn.len(), ap_rsn: b, ap_rsn_len: ap_rsn.len(), state: State::WaitMsg1, anonce: [0; 32], ptk: None, replay: None })
    }

    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Process one EAPOL frame from the access point (the 802.1X frame, starting at its version byte). Writes the reply, if any, to `out`.
    pub fn receive(&mut self, frame: &[u8], out: &mut [u8]) -> Result<Output, Error> {
        if frame.len() < DATA || frame[1] != 3 || frame[4] != 2 {
            return Err(Error::Malformed);
        }
        let body = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        let dlen = u16::from_be_bytes([frame[DATA_LEN], frame[DATA_LEN + 1]]) as usize;
        if EAPOL_HDR + body > frame.len() || DATA + dlen > EAPOL_HDR + body {
            return Err(Error::Malformed);
        }
        let frame = &frame[..EAPOL_HDR + body];
        let info = u16::from_be_bytes([frame[KEY_INFO], frame[KEY_INFO + 1]]);
        let replay = u64::from_be_bytes(frame[REPLAY..REPLAY + 8].try_into().unwrap_or_default());
        if info & 7 != INFO_VERSION2 || info & INFO_PAIRWISE == 0 || info & INFO_ACK == 0 {
            return Err(Error::Unexpected);
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&frame[NONCE..NONCE + 32]);
        match self.state {
            State::WaitMsg1 | State::WaitMsg3 if info & INFO_MIC == 0 => {
                // message 1: a new handshake (the access point may start it again with a new nonce, so this is accepted in either waiting state)
                self.anonce = nonce;
                let ptk = derive_ptk(&self.pmk, &self.aa, &self.spa, &nonce, &self.snonce);
                self.ptk = Some(ptk);
                self.replay = Some(replay);
                self.state = State::WaitMsg3;
                let n = put_header(out, INFO_VERSION2 | INFO_PAIRWISE | INFO_MIC, replay, &self.snonce, &self.rsn[..self.rsn_len])?;
                let mic = eapol_mic(&ptk.kck, &out[..n]);
                out[MIC..MIC + 16].copy_from_slice(&mic);
                Ok(Output { reply: n, keys: None })
            }
            State::WaitMsg3 => {
                let ptk = self.ptk.ok_or(Error::Unexpected)?;
                if nonce != self.anonce || info & (INFO_MIC | INFO_SECURE | INFO_INSTALL | INFO_ENCRYPTED) != (INFO_MIC | INFO_SECURE | INFO_INSTALL | INFO_ENCRYPTED) {
                    return Err(Error::Unexpected);
                }
                if self.replay.is_some_and(|r| replay <= r) {
                    return Err(Error::Unexpected);
                }
                if eapol_mic(&ptk.kck, frame)[..] != frame[MIC..MIC + 16] {
                    return Err(Error::BadMic);
                }
                let mut data = [0u8; 256];
                let n = key_unwrap(&ptk.kek, &frame[DATA..DATA + dlen], &mut data).ok_or(Error::BadKeyData)?;
                let (rsn, gtk, gtk_id) = parse_key_data(&data[..n]).ok_or(Error::BadKeyData)?;
                if rsn != &self.ap_rsn[..self.ap_rsn_len] {
                    return Err(Error::BadKeyData);
                }
                self.replay = Some(replay);
                let m = put_header(out, INFO_VERSION2 | INFO_PAIRWISE | INFO_MIC | INFO_SECURE, replay, &[0; 32], &[])?;
                let mic = eapol_mic(&ptk.kck, &out[..m]);
                out[MIC..MIC + 16].copy_from_slice(&mic);
                self.state = State::Done;
                let rsc = frame[65..73].iter().take(6).enumerate().fold(0u64, |v, (i, &b)| v | (b as u64) << (8 * i));
                let mut keys = Keys { ptk, gtk: [0; 32], gtk_len: gtk.len().min(32), gtk_id, gtk_rsc: rsc };
                keys.gtk[..keys.gtk_len].copy_from_slice(&gtk[..keys.gtk_len]);
                Ok(Output { reply: m, keys: Some(keys) })
            }
            State::Done => Err(Error::Unexpected),
            State::WaitMsg1 => Err(Error::Unexpected),
        }
    }
}

/// The third message's key data: the access point's RSN information element and the group temporal key's KDE (vendor element 0xDD, OUI 00-0F-AC, data type 1: key id and tx
/// bits, then the key). Padding (0xDD with length 0) after the data is ignored.
fn parse_key_data(d: &[u8]) -> Option<(&[u8], &[u8], u8)> {
    let (mut rsn, mut gtk, mut id) = (None, None, 0);
    let mut at = 0;
    while at + 2 <= d.len() {
        let (t, l) = (d[at], d[at + 1] as usize);
        let v = d.get(at + 2..at + 2 + l)?;
        match t {
            0x30 => rsn = Some(&d[at..at + 2 + l]),
            0xDD if l >= 6 && v[..4] == [0x00, 0x0F, 0xAC, 1] => {
                id = v[4] & 3;
                gtk = Some(&v[6..]);
            }
            0xDD if l == 0 => break,
            _ => {}
        }
        at += 2 + l;
    }
    Some((rsn?, gtk?, id))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::aes::key_wrap;

    const AA: [u8; 6] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5];
    const SPA: [u8; 6] = [0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5];
    // an RSN element: version 1, group CCMP, one pairwise CCMP, one AKM PSK, capabilities 0
    pub(crate) const RSN: [u8; 22] = [0x30, 20, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0, 0];

    /// The access point's half, in the test: builds messages 1 and 3 and checks 2 and 4.
    pub(crate) struct Ap {
        pub(crate) pmk: [u8; 32],
        pub(crate) anonce: [u8; 32],
        pub(crate) ptk: Option<Ptk>,
    }

    impl Ap {
        pub(crate) fn msg1(&self, out: &mut [u8], replay: u64) -> usize {
            put_header(out, INFO_VERSION2 | INFO_PAIRWISE | INFO_ACK, replay, &self.anonce, &[]).unwrap()
        }

        pub(crate) fn msg3(&self, out: &mut [u8], replay: u64, gtk: &[u8; 16], rsn: &[u8]) -> usize {
            let mut kd = [0u8; 80];
            let mut n = 0;
            kd[..rsn.len()].copy_from_slice(rsn);
            n += rsn.len();
            kd[n..n + 8].copy_from_slice(&[0xDD, 22, 0x00, 0x0F, 0xAC, 1, 1, 0]);
            kd[n + 8..n + 24].copy_from_slice(gtk);
            n += 24;
            kd[n] = 0xDD; // padding as the standard has it
            n += 1;
            while n % 8 != 0 {
                kd[n] = 0;
                n += 1;
            }
            let mut wrapped = [0u8; 96];
            let w = key_wrap(&self.ptk.unwrap().kek, &kd[..n], &mut wrapped).unwrap();
            let info = INFO_VERSION2 | INFO_PAIRWISE | INFO_INSTALL | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED;
            let t = put_header(out, info, replay, &self.anonce, &wrapped[..w]).unwrap();
            let mic = eapol_mic(&self.ptk.unwrap().kck, &out[..t]);
            out[MIC..MIC + 16].copy_from_slice(&mic);
            t
        }
    }

    pub(crate) fn setup() -> (Ap, [u8; 32]) {
        let pmk = pmk_from_passphrase(b"ThisIsAPassword", b"ThisIsASSID");
        (Ap { pmk, anonce: [0x11; 32], ptk: None }, [0x22; 32])
    }

    #[test]
    fn the_passphrase_vector_gives_the_pmk() {
        let k = pmk_from_passphrase(b"ThisIsAPassword", b"ThisIsASSID");
        assert_eq!(k[..4], [0x0d, 0xc0, 0xd6, 0xeb]);
    }

    #[test]
    fn four_way_handshake() {
        let (mut ap, snonce) = setup();
        let mut sta = Supplicant::new(ap.pmk, AA, SPA, snonce, &RSN, &RSN).unwrap();
        let (mut m1, mut m2, mut m3, mut m4) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
        let n1 = ap.msg1(&mut m1, 1);
        let o = sta.receive(&m1[..n1], &mut m2).unwrap();
        assert!(o.keys.is_none());
        // message 2: the station's nonce, its RSN element, and a valid integrity code under the key both sides derive
        let n2 = o.reply;
        ap.ptk = Some(derive_ptk(&ap.pmk, &AA, &SPA, &ap.anonce, &snonce));
        assert_eq!(m2[NONCE..NONCE + 32], snonce);
        assert_eq!(&m2[DATA..n2], &RSN);
        assert_eq!(eapol_mic(&ap.ptk.unwrap().kck, &m2[..n2])[..], m2[MIC..MIC + 16]);
        let gtk = [0x5A; 16];
        let n3 = ap.msg3(&mut m3, 2, &gtk, &RSN);
        let o = sta.receive(&m3[..n3], &mut m4).unwrap();
        let keys = o.keys.unwrap();
        assert_eq!(keys.ptk, ap.ptk.unwrap());
        assert_eq!(&keys.gtk[..keys.gtk_len], &gtk);
        assert!(sta.is_done());
        assert_eq!(eapol_mic(&keys.ptk.kck, &m4[..o.reply])[..], m4[MIC..MIC + 16]);
        // a replayed third message is refused
        assert_eq!(sta.receive(&m3[..n3], &mut m4), Err(Error::Unexpected));
    }

    #[test]
    fn a_wrong_passphrase_fails_at_message_3() {
        let (mut ap, snonce) = setup();
        let mut sta = Supplicant::new(pmk_from_passphrase(b"another passphrase", b"ThisIsASSID"), AA, SPA, snonce, &RSN, &RSN).unwrap();
        let (mut m1, mut m2, mut m3, mut m4) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
        let n1 = ap.msg1(&mut m1, 1);
        sta.receive(&m1[..n1], &mut m2).unwrap();
        ap.ptk = Some(derive_ptk(&ap.pmk, &AA, &SPA, &ap.anonce, &snonce));
        let n3 = ap.msg3(&mut m3, 2, &[1; 16], &RSN);
        assert_eq!(sta.receive(&m3[..n3], &mut m4), Err(Error::BadMic));
    }

    #[test]
    fn a_downgraded_rsn_element_is_refused() {
        let (mut ap, snonce) = setup();
        let mut other = RSN;
        other[7] = 2; // the group cipher TKIP instead of CCMP, as an attacker might announce
        let mut sta = Supplicant::new(ap.pmk, AA, SPA, snonce, &RSN, &RSN).unwrap();
        let (mut m1, mut m2, mut m3, mut m4) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
        let n1 = ap.msg1(&mut m1, 1);
        sta.receive(&m1[..n1], &mut m2).unwrap();
        ap.ptk = Some(derive_ptk(&ap.pmk, &AA, &SPA, &ap.anonce, &snonce));
        let n3 = ap.msg3(&mut m3, 2, &[1; 16], &other);
        assert_eq!(sta.receive(&m3[..n3], &mut m4), Err(Error::BadKeyData));
    }

    #[test]
    fn the_nonce_order_does_not_change_the_key() {
        let pmk = [9u8; 32];
        let (a, s) = ([1u8; 32], [2u8; 32]);
        assert_eq!(derive_ptk(&pmk, &AA, &SPA, &a, &s), derive_ptk(&pmk, &SPA, &AA, &s, &a));
        assert_ne!(derive_ptk(&pmk, &AA, &SPA, &a, &s), derive_ptk(&pmk, &AA, &SPA, &a, &[3; 32]));
    }
}
