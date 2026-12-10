//! Pure-Rust, zero-`unsafe` RFC 8032 Ed25519 signing, verification, and keypair generation.

use crate::error::EngineError;
use crate::nodes_pass3::constant_time_eq;
use rand::RngCore;
use sha2::{Digest, Sha512};
use std::sync::OnceLock;

const MASK_51: u64 = (1u64 << 51) - 1;

/// Field element modulo `p = 2^255 - 19` in 5-limb radix-2^51 representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// `d = -121665 / 121666 mod p` (computed canonically once).
    fn d() -> Self {
        static VAL: OnceLock<Fe> = OnceLock::new();
        *VAL.get_or_init(|| {
            Fe::ZERO
                .sub(Fe::from_u64(121_665))
                .mul(Fe::from_u64(121_666).inv())
        })
    }

    /// `2 * d mod p` (computed canonically once).
    fn d2() -> Self {
        static VAL: OnceLock<Fe> = OnceLock::new();
        *VAL.get_or_init(|| {
            let d = Fe::d();
            d.add(d)
        })
    }

    /// `sqrt(-1) = 2^((p - 1) / 4) mod p` (computed canonically once).
    fn sqrt_m1() -> Self {
        static VAL: OnceLock<Fe> = OnceLock::new();
        *VAL.get_or_init(|| {
            // (p - 1) / 4 = 2^253 - 5 = 0x1fff...fffb
            let mut exp = [0xffu8; 32];
            exp[0] = 0xfb;
            exp[31] = 0x1f;
            Fe::from_u64(2).pow_bytes_le(&exp)
        })
    }

    fn from_u64(v: u64) -> Self {
        Self([v & MASK_51, v >> 51, 0, 0, 0])
    }

    fn reduce(mut h: [u64; 5]) -> Self {
        let mut c: u64;
        c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK_51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK_51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK_51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK_51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;
        Self(h)
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        let r = Self::reduce(rhs.0);
        // Add 2*p to avoid underflow before subtracting reduced limbs (< 2^51)
        const P2_0: u64 = 2 * ((1u64 << 51) - 19);
        const P2_REST: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce([
            (self.0[0] + P2_0) - r.0[0],
            (self.0[1] + P2_REST) - r.0[1],
            (self.0[2] + P2_REST) - r.0[2],
            (self.0[3] + P2_REST) - r.0[3],
            (self.0[4] + P2_REST) - r.0[4],
        ])
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let a0 = u128::from(a[0]);
        let a1 = u128::from(a[1]);
        let a2 = u128::from(a[2]);
        let a3 = u128::from(a[3]);
        let a4 = u128::from(a[4]);
        let b0 = u128::from(b[0]);
        let b1 = u128::from(b[1]);
        let b2 = u128::from(b[2]);
        let b3 = u128::from(b[3]);
        let b4 = u128::from(b[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = u128::from(MASK_51);
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow_bytes_le(self, exp: &[u8; 32]) -> Self {
        let mut result = Self::ONE;
        let mut base = self;
        for &byte in exp {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(base);
                }
                base = base.sq();
            }
        }
        result
    }

    /// Computes `self^(p - 2) mod p` (multiplicative inverse for nonzero `self`).
    fn inv(self) -> Self {
        // p - 2 = 2^255 - 21 = 0x7fff...ffeb
        let mut exp = [0xffu8; 32];
        exp[0] = 0xeb;
        exp[31] = 0x7f;
        self.pow_bytes_le(&exp)
    }

    /// Computes `self^((p - 5) / 8) mod p`.
    fn pow_p58(self) -> Self {
        // (p - 5) / 8 = 2^252 - 3 = 0x0fff...fffd
        let mut exp = [0xffu8; 32];
        exp[0] = 0xfd;
        exp[31] = 0x0f;
        self.pow_bytes_le(&exp)
    }

    /// Canonical 32-byte little-endian encoding in `[0, p - 1]`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0).0;
        // One more carry pass guarantees h < 2*p
        let mut c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK_51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK_51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK_51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK_51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += c;

        // Conditional subtraction of p = [2^51 - 19, 2^51 - 1, 2^51 - 1, 2^51 - 1, 2^51 - 1]
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut carry = h[0] >> 51;
        h[0] &= MASK_51;
        h[1] += carry;
        carry = h[1] >> 51;
        h[1] &= MASK_51;
        h[2] += carry;
        carry = h[2] >> 51;
        h[2] &= MASK_51;
        h[3] += carry;
        carry = h[3] >> 51;
        h[3] &= MASK_51;
        h[4] += carry;
        h[4] &= MASK_51;

        // Pack 5 x 51-bit limbs into 32 little-endian bytes
        let mut out = [0u8; 32];
        let mut acc: u128 = 0;
        let mut bits = 0u32;
        let mut byte_idx = 0usize;
        for limb in h {
            acc |= u128::from(limb) << bits;
            bits += 51;
            while bits >= 8 && byte_idx < 32 {
                if let Some(slot) = out.get_mut(byte_idx) {
                    *slot = (acc & 0xff) as u8;
                }
                acc >>= 8;
                bits -= 8;
                byte_idx += 1;
            }
        }
        if byte_idx < 32 {
            if let Some(slot) = out.get_mut(byte_idx) {
                *slot = (acc & 0xff) as u8;
            }
        }
        out
    }

    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        // Check strictly < p = 2^255 - 19 (note top bit of byte[31] must already be masked)
        let mut p_bytes = [0xffu8; 32];
        p_bytes[0] = 0xed;
        p_bytes[31] = 0x7f;
        if cmp_le_256(bytes, &p_bytes) >= 0 {
            return None;
        }
        let mut limbs = [0u64; 5];
        let mut bit_pos = 0usize;
        for limb_slot in &mut limbs {
            let mut val = 0u64;
            for b in 0..51 {
                let idx = bit_pos + b;
                if idx < 256 {
                    let byte = bytes.get(idx / 8).copied().unwrap_or(0);
                    let bit = u64::from((byte >> (idx % 8)) & 1);
                    val |= bit << b;
                }
            }
            *limb_slot = val;
            bit_pos += 51;
        }
        Some(Self(limbs))
    }

    fn is_zero(self) -> bool {
        self.to_bytes().iter().all(|&b| b == 0)
    }

    fn is_negative(self) -> bool {
        (self.to_bytes()[0] & 1) == 1
    }
}

/// Extended twisted Edwards point `(X, Y, Z, T)` with `x = X/Z, y = Y/Z, xy = T/Z`.
#[derive(Debug, Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        static BASE: OnceLock<Point> = OnceLock::new();
        *BASE.get_or_init(|| {
            // B_y = 4 / 5 mod p, B_x positive (even)
            let y = Fe::from_u64(4).mul(Fe::from_u64(5).inv());
            let y_bytes = y.to_bytes();
            Self::decompress(&y_bytes).unwrap_or(Self::IDENTITY)
        })
    }

    fn add(self, rhs: Self) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(Fe::d2()).mul(rhs.t);
        let d = self.z.add(self.z).mul(rhs.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut addend = self;
        for &byte in scalar_le {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    acc = acc.add(addend);
                }
                addend = addend.add(addend);
            }
        }
        acc
    }

    fn compress(self) -> [u8; 32] {
        let z_inv = self.z.inv();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut bytes = y.to_bytes();
        if x.is_negative() {
            bytes[31] |= 0x80;
        }
        bytes
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes_strict(&y_bytes)?;

        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = Fe::d().mul(y2).add(Fe::ONE);

        // RFC 8032 §5.1.3: x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow_p58());

        let vx2 = v.mul(x.sq());
        if vx2.to_bytes() != u.to_bytes() {
            if vx2.to_bytes() == u.neg().to_bytes() {
                x = x.mul(Fe::sqrt_m1());
            } else {
                return None;
            }
        }

        if x.is_zero() && sign == 1 {
            return None;
        }
        if u8::from(x.is_negative()) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian bytes.
const SCALAR_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn cmp_le_256(a: &[u8; 32], b: &[u8; 32]) -> i8 {
    for i in (0..32).rev() {
        if a[i] > b[i] {
            return 1;
        }
        if a[i] < b[i] {
            return -1;
        }
    }
    0
}

fn sub_le_256(a: &mut [u8; 32], b: &[u8; 32]) {
    let mut borrow = 0i16;
    for i in 0..32 {
        let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            a[i] = diff as u8;
            borrow = 0;
        }
    }
}

/// Reduces a 64-byte little-endian unsigned integer modulo `SCALAR_L`.
fn reduce_512_mod_l(input: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u8; 32];
    for byte_idx in (0..64).rev() {
        let byte = input[byte_idx];
        for bit in (0..8).rev() {
            // rem = (rem << 1) | bit
            let mut carry = (byte >> bit) & 1;
            for slot in &mut rem {
                let next_carry = (*slot >> 7) & 1;
                *slot = (*slot << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 || cmp_le_256(&rem, &SCALAR_L) >= 0 {
                sub_le_256(&mut rem, &SCALAR_L);
            }
        }
    }
    rem
}

/// Computes `(r + k * s) mod L` where `r`, `k`, `s` are 32-byte little-endian scalars.
fn scalar_mul_add_mod_l(r: &[u8; 32], k: &[u8; 32], s: &[u8; 32]) -> [u8; 32] {
    let mut prod = [0u8; 64];
    // Start with r
    prod[..32].copy_from_slice(r);
    // Add k * s into 64-byte little-endian accumulator
    for (i, &ki) in k.iter().enumerate() {
        let mut carry = 0u32;
        for (j, &sj) in s.iter().enumerate() {
            let idx = i + j;
            let acc = u32::from(prod[idx]) + u32::from(ki) * u32::from(sj) + carry;
            prod[idx] = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        let mut idx = i + 32;
        while carry > 0 && idx < 64 {
            let acc = u32::from(prod[idx]) + carry;
            prod[idx] = (acc & 0xff) as u8;
            carry = acc >> 8;
            idx += 1;
        }
    }
    reduce_512_mod_l(&prod)
}

fn expand_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let h = hasher.finalize();
    let mut scalar = [0u8; 32];
    let mut prefix = [0u8; 32];
    scalar.copy_from_slice(&h[..32]);
    prefix.copy_from_slice(&h[32..64]);
    // RFC 8032 clamping
    scalar[0] &= 248;
    scalar[31] &= 63;
    scalar[31] |= 64;
    (scalar, prefix)
}

/// Generates a fresh random 32-byte Ed25519 seed and its corresponding 32-byte public key.
pub fn ed25519_generate_keypair() -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let pk = ed25519_public_key(&seed);
    (seed, pk)
}

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let (scalar, _) = expand_seed(seed);
    Point::basepoint().scalar_mul(&scalar).compress()
}

/// Produces a deterministic 64-byte RFC 8032 Ed25519 signature over `message` using a 32-byte `seed`.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let (a_scalar, prefix) = expand_seed(seed);
    let pub_key = Point::basepoint().scalar_mul(&a_scalar).compress();

    // r = SHA512(prefix || message) mod L
    let mut h_r = Sha512::new();
    h_r.update(prefix);
    h_r.update(message);
    let r_digest = h_r.finalize();
    let mut r_64 = [0u8; 64];
    r_64.copy_from_slice(&r_digest);
    let r_scalar = reduce_512_mod_l(&r_64);

    let r_point = Point::basepoint().scalar_mul(&r_scalar).compress();

    // k = SHA512(R || A || message) mod L
    let mut h_k = Sha512::new();
    h_k.update(r_point);
    h_k.update(pub_key);
    h_k.update(message);
    let k_digest = h_k.finalize();
    let mut k_64 = [0u8; 64];
    k_64.copy_from_slice(&k_digest);
    let k_scalar = reduce_512_mod_l(&k_64);

    // S = (r + k * a) mod L
    let s_scalar = scalar_mul_add_mod_l(&r_scalar, &k_scalar, &a_scalar);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..64].copy_from_slice(&s_scalar);
    sig
}

/// Strictly verifies a 64-byte RFC 8032 Ed25519 signature against a 32-byte `public_key` and `message`.
/// Rejects non-canonical `S >= L`, invalid curve points, and tampered messages/signatures.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 32 || signature.len() != 64 {
        return false;
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(public_key);
    let mut r_arr = [0u8; 32];
    r_arr.copy_from_slice(&signature[..32]);
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&signature[32..64]);

    // Strict RFC 8032 malleability check: S must be strictly less than L
    if cmp_le_256(&s_arr, &SCALAR_L) >= 0 {
        return false;
    }

    let Some(a_point) = Point::decompress(&pk_arr) else {
        return false;
    };
    let Some(r_point) = Point::decompress(&r_arr) else {
        return false;
    };

    let mut h_k = Sha512::new();
    h_k.update(r_arr);
    h_k.update(pk_arr);
    h_k.update(message);
    let k_digest = h_k.finalize();
    let mut k_64 = [0u8; 64];
    k_64.copy_from_slice(&k_digest);
    let k_scalar = reduce_512_mod_l(&k_64);

    let lhs = Point::basepoint().scalar_mul(&s_arr).compress();
    let rhs = r_point.add(a_point.scalar_mul(&k_scalar)).compress();
    constant_time_eq(&lhs, &rhs)
}

/// Helper decoding a 32-byte key/seed or 64-byte signature from hex or base64.
pub fn decode_crypto_bytes(raw: &str, expected_len: Option<usize>) -> Result<Vec<u8>, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EngineError::Crypto(
            "empty cryptographic key/material".into(),
        ));
    }
    let bytes = if trimmed.len().is_multiple_of(2) && trimmed.chars().all(|c| c.is_ascii_hexdigit())
    {
        hex::decode(trimmed)
            .map_err(|e| EngineError::Crypto(format!("invalid hex key material: {e}")))?
    } else {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|e| EngineError::Crypto(format!("invalid base64 key material: {e}")))?
    };
    if let Some(exp) = expected_len {
        if bytes.len() != exp {
            return Err(EngineError::Crypto(format!(
                "invalid key/signature length: expected {exp} bytes, got {}",
                bytes.len()
            )));
        }
    }
    Ok(bytes)
}
