//! SHA-1 (FIPS 180-4), HMAC-SHA-1 (RFC 2104) and PBKDF2-HMAC-SHA-1 (RFC 2898): what WPA2 derives its keys with (the pairwise master key from the passphrase, the transient key by a
//! pseudo-random function, the handshake's message integrity code).

pub const DIGEST: usize = 20;
const BLOCK: usize = 64;

#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    buf: [u8; BLOCK],
    n: usize,
    len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub const fn new() -> Self {
        Sha1 { h: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], buf: [0; BLOCK], n: 0, len: 0 }
    }

    fn block(h: &mut [u32; 5], b: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut bb, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((bb & c) | (!bb & d), 0x5A82_7999),
                20..=39 => (bb ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((bb & c) | (bb & d) | (c & d), 0x8F1B_BCDC),
                _ => (bb ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = bb.rotate_left(30);
            bb = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, bb, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        if self.n > 0 {
            let take = (BLOCK - self.n).min(data.len());
            self.buf[self.n..self.n + take].copy_from_slice(&data[..take]);
            self.n += take;
            data = &data[take..];
            if self.n == BLOCK {
                let b = self.buf;
                Self::block(&mut self.h, &b);
                self.n = 0;
            }
        }
        while data.len() >= BLOCK {
            Self::block(&mut self.h, &data[..BLOCK]);
            data = &data[BLOCK..];
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.n += data.len();
    }

    pub fn finish(mut self) -> [u8; DIGEST] {
        let bits = self.len * 8;
        let mut pad = [0u8; BLOCK + 8];
        pad[0] = 0x80;
        let padlen = if self.n < 56 { 56 - self.n } else { 120 - self.n };
        self.update(&pad[..padlen]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; DIGEST];
        for (i, w) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

pub fn sha1(data: &[u8]) -> [u8; DIGEST] {
    let mut s = Sha1::new();
    s.update(data);
    s.finish()
}

/// HMAC-SHA-1 of the concatenation of `parts`.
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; DIGEST] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..DIGEST].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(&k.map(|b| b ^ 0x36));
    for p in parts {
        inner.update(p);
    }
    let mut outer = Sha1::new();
    outer.update(&k.map(|b| b ^ 0x5C));
    outer.update(&inner.finish());
    outer.finish()
}

/// PBKDF2 with HMAC-SHA-1 (RFC 2898): fills `out`. WPA2's pairwise master key is `pbkdf2(passphrase, ssid, 4096, 32 bytes)`.
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(DIGEST).enumerate() {
        let mut u = hmac(password, &[salt, &(i as u32 + 1).to_be_bytes()]);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac(password, &[&u]);
            for (a, b) in t.iter_mut().zip(u) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> std::string::String {
        b.iter().map(|x| std::format!("{x:02x}")).collect()
    }

    #[test]
    fn fips_vectors() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        let mut s = Sha1::new();
        for _ in 0..1000 {
            s.update(&[b'a'; 1000]);
        }
        assert_eq!(hex(&s.finish()), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    #[test]
    fn rfc2202_hmac() {
        assert_eq!(hex(&hmac(&[0x0b; 20], &[b"Hi There"])), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        // a key longer than the block is hashed first
        assert_eq!(hex(&hmac(&[0xaa; 80], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])), "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    }

    #[test]
    fn ieee_80211i_passphrase_vectors() {
        let mut k = [0u8; 32];
        pbkdf2(b"password", b"IEEE", 4096, &mut k);
        assert_eq!(hex(&k), "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
        pbkdf2(b"ThisIsAPassword", b"ThisIsASSID", 4096, &mut k);
        assert_eq!(hex(&k), "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af");
    }
}
