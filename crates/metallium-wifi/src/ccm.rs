//! CCM (RFC 3610) with the parameters 802.11's CCMP uses: AES-128, an 8-byte tag (M = 8), a 2-byte length field (L = 2) and a 13-byte nonce.
use crate::aes::Aes128;

pub const TAG: usize = 8;
pub const NONCE: usize = 13;

fn xor(a: &mut [u8; 16], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// The CBC-MAC over the formatted blocks (B0, the length-prefixed additional data, the message), as RFC 3610 section 2.2.
fn mac(aes: &Aes128, nonce: &[u8; NONCE], aad: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = (if aad.is_empty() { 0 } else { 0x40 }) | (((TAG - 2) / 2) as u8) << 3 | 1;
    b[1..14].copy_from_slice(nonce);
    b[14..16].copy_from_slice(&(msg.len() as u16).to_be_bytes());
    aes.encrypt(&mut b);
    if !aad.is_empty() {
        // 802.11's additional data is always shorter than 0xFF00 bytes: a two-byte length, then the data, zero padded to blocks
        let mut first = [0u8; 16];
        first[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        let n = aad.len().min(14);
        first[2..2 + n].copy_from_slice(&aad[..n]);
        xor(&mut b, &first);
        aes.encrypt(&mut b);
        for chunk in aad[n..].chunks(16) {
            xor(&mut b, chunk);
            aes.encrypt(&mut b);
        }
    }
    for chunk in msg.chunks(16) {
        xor(&mut b, chunk);
        aes.encrypt(&mut b);
    }
    b
}

/// The counter-mode keystream block `i` (A_i of RFC 3610 section 2.3).
fn keystream(aes: &Aes128, nonce: &[u8; NONCE], i: u16) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 1;
    a[1..14].copy_from_slice(nonce);
    a[14..16].copy_from_slice(&i.to_be_bytes());
    aes.encrypt(&mut a);
    a
}

fn crypt(aes: &Aes128, nonce: &[u8; NONCE], buf: &mut [u8]) {
    for (i, chunk) in buf.chunks_mut(16).enumerate() {
        let s = keystream(aes, nonce, i as u16 + 1);
        for (x, y) in chunk.iter_mut().zip(s) {
            *x ^= y;
        }
    }
}

/// Encrypt `buf` in place and return the tag to append.
pub fn seal(key: &[u8; 16], nonce: &[u8; NONCE], aad: &[u8], buf: &mut [u8]) -> [u8; TAG] {
    let aes = Aes128::new(key);
    let t = mac(&aes, nonce, aad, buf);
    crypt(&aes, nonce, buf);
    let s0 = keystream(&aes, nonce, 0);
    let mut tag = [0u8; TAG];
    for i in 0..TAG {
        tag[i] = t[i] ^ s0[i];
    }
    tag
}

/// Decrypt `buf` in place and check `tag`; on a mismatch the buffer is cleared and `false` returned.
pub fn open(key: &[u8; 16], nonce: &[u8; NONCE], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG]) -> bool {
    let aes = Aes128::new(key);
    crypt(&aes, nonce, buf);
    let t = mac(&aes, nonce, aad, buf);
    let s0 = keystream(&aes, nonce, 0);
    let mut diff = 0u8;
    for i in 0..TAG {
        diff |= t[i] ^ s0[i] ^ tag[i];
    }
    if diff != 0 {
        buf.fill(0);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3610_packet_vector_1() {
        let key: [u8; 16] = core::array::from_fn(|i| 0xC0 + i as u8);
        let nonce: [u8; 13] = [0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let aad: [u8; 8] = core::array::from_fn(|i| i as u8);
        let plain: [u8; 23] = core::array::from_fn(|i| 8 + i as u8);
        let mut buf = plain;
        let tag = seal(&key, &nonce, &aad, &mut buf);
        let want: [u8; 23] = [
            0x58, 0x8C, 0x97, 0x9A, 0x61, 0xC6, 0x63, 0xD2, 0xF0, 0x66, 0xD0, 0xC2, 0xC0, 0xF9, 0x89, 0x80, 0x6D, 0x5F, 0x6B, 0x61, 0xDA, 0xC3, 0x84,
        ];
        assert_eq!(buf, want);
        assert_eq!(tag, [0x17, 0xE8, 0xD1, 0x2C, 0xFD, 0xF9, 0x26, 0xE0]);
        assert!(open(&key, &nonce, &aad, &mut buf, &tag));
        assert_eq!(buf, plain);
    }

    #[test]
    fn a_damaged_message_is_refused() {
        let key = [7u8; 16];
        let nonce = [1u8; 13];
        let mut buf = *b"hello, wifi world";
        let tag = seal(&key, &nonce, b"hdr", &mut buf);
        let mut bad = buf;
        bad[2] ^= 0x10;
        assert!(!open(&key, &nonce, b"hdr", &mut bad, &tag));
        assert!(!open(&key, &nonce, b"hdX", &mut buf.clone(), &tag));
        assert!(open(&key, &nonce, b"hdr", &mut buf, &tag));
        assert_eq!(&buf, b"hello, wifi world");
    }
}
