//! AES-128 (FIPS 197): encryption and decryption of one block, and the key unwrap of RFC 3394 that carries the group key inside the handshake's third message. The S-boxes are
//! computed (multiplicative inverse in GF(2^8) and the affine map), not typed in.

const fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1B } else { 0 }
}

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

const fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // inverse = x^254
        let mut inv = 1u8;
        let mut i = 0;
        while i < 254 {
            inv = gmul(inv, x as u8);
            i += 1;
        }
        if x == 0 {
            inv = 0;
        }
        s[x] = inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63;
        x += 1;
    }
    s
}

const SBOX: [u8; 256] = sbox();

const fn inv_sbox() -> [u8; 256] {
    let s = sbox();
    let mut r = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        r[s[i] as usize] = i as u8;
        i += 1;
    }
    r
}

const INV_SBOX: [u8; 256] = inv_sbox();

/// An expanded AES-128 key.
#[derive(Clone)]
pub struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        let mut rcon = 1u8;
        for r in 1..11 {
            let p = rk[r - 1];
            let mut t = [SBOX[p[13] as usize] ^ rcon, SBOX[p[14] as usize], SBOX[p[15] as usize], SBOX[p[12] as usize]];
            rcon = xtime(rcon);
            for c in 0..4 {
                for i in 0..4 {
                    t[i] ^= p[4 * c + i];
                }
                rk[r][4 * c..4 * c + 4].copy_from_slice(&t);
            }
        }
        Aes128 { rk }
    }

    fn add(s: &mut [u8; 16], k: &[u8; 16]) {
        for (a, b) in s.iter_mut().zip(k) {
            *a ^= b;
        }
    }

    pub fn encrypt(&self, block: &mut [u8; 16]) {
        Self::add(block, &self.rk[0]);
        for r in 1..=10 {
            let mut s = [0u8; 16];
            // SubBytes and ShiftRows (the state is column-major: byte 4c + r)
            for c in 0..4 {
                for row in 0..4 {
                    s[4 * c + row] = SBOX[block[4 * ((c + row) % 4) + row] as usize];
                }
            }
            if r < 10 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    block[4 * c] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3];
                    block[4 * c + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3];
                    block[4 * c + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]);
                    block[4 * c + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
                }
            } else {
                *block = s;
            }
            Self::add(block, &self.rk[r]);
        }
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        Self::add(block, &self.rk[10]);
        for r in (0..10).rev() {
            // InvShiftRows and InvSubBytes
            let mut s = [0u8; 16];
            for c in 0..4 {
                for row in 0..4 {
                    s[4 * ((c + row) % 4) + row] = INV_SBOX[block[4 * c + row] as usize];
                }
            }
            *block = s;
            Self::add(block, &self.rk[r]);
            if r > 0 {
                for c in 0..4 {
                    let a = [block[4 * c], block[4 * c + 1], block[4 * c + 2], block[4 * c + 3]];
                    block[4 * c] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
                    block[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
                    block[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
                    block[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
                }
            }
        }
    }
}

/// AES key unwrap (RFC 3394) with a 128-bit key-encryption key: `wrapped` is 8 bytes longer than the key data it holds; the result goes to the start of `out` and its length is returned.
/// `None` if the integrity check value does not match (a wrong key or a damaged message). `wrapped.len()` must be a multiple of 8, at least 24, and `out` at least `wrapped.len() - 8`.
pub fn key_unwrap(kek: &[u8; 16], wrapped: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = wrapped.len() / 8;
    if wrapped.len() % 8 != 0 || n < 3 || out.len() < 8 * (n - 1) {
        return None;
    }
    let n = n - 1;
    let aes = Aes128::new(kek);
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    out[..8 * n].copy_from_slice(&wrapped[8..8 * (n + 1)]);
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let mut b = [0u8; 16];
            for (k, (x, y)) in a.iter().zip(t.to_be_bytes()).enumerate() {
                b[k] = x ^ y;
            }
            b[8..].copy_from_slice(&out[8 * (i - 1)..8 * i]);
            aes.decrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            out[8 * (i - 1)..8 * i].copy_from_slice(&b[8..]);
        }
    }
    (a == [0xA6; 8]).then_some(8 * n)
}

/// AES key wrap (RFC 3394): `data` (a multiple of 8 bytes, at least 16) to `out` (8 bytes longer). Returns the length written. The access point's side of the handshake's third message.
pub fn key_wrap(kek: &[u8; 16], data: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = data.len() / 8;
    if data.len() % 8 != 0 || n < 2 || out.len() < data.len() + 8 {
        return None;
    }
    let aes = Aes128::new(kek);
    let mut a = [0xA6u8; 8];
    out[8..8 + data.len()].copy_from_slice(data);
    for j in 0..6 {
        for i in 1..=n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(&out[8 * i..8 * i + 8]);
            aes.encrypt(&mut b);
            let t = (n * j + i) as u64;
            for (k, y) in t.to_be_bytes().iter().enumerate() {
                a[k] = b[k] ^ y;
            }
            out[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
        }
    }
    out[..8].copy_from_slice(&a);
    Some(data.len() + 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut o = [0u8; N];
        for i in 0..N {
            o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        o
    }

    #[test]
    fn fips197_example() {
        let aes = Aes128::new(&unhex("000102030405060708090a0b0c0d0e0f"));
        let mut b: [u8; 16] = unhex("00112233445566778899aabbccddeeff");
        aes.encrypt(&mut b);
        assert_eq!(b, unhex::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"));
        aes.decrypt(&mut b);
        assert_eq!(b, unhex::<16>("00112233445566778899aabbccddeeff"));
    }

    #[test]
    fn rfc3394_unwrap() {
        // RFC 3394 section 4.1: 128 bits of key data wrapped with a 128-bit KEK
        let kek: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f");
        let wrapped: [u8; 24] = unhex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        let mut out = [0u8; 16];
        assert_eq!(key_unwrap(&kek, &wrapped, &mut out), Some(16));
        assert_eq!(out, unhex::<16>("00112233445566778899aabbccddeeff"));
        let mut w = [0u8; 24];
        assert_eq!(key_wrap(&kek, &out, &mut w), Some(24));
        assert_eq!(w, wrapped);
        let mut bad = wrapped;
        bad[3] ^= 1;
        assert_eq!(key_unwrap(&kek, &bad, &mut out), None);
    }
}
