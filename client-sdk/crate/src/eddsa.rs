//! BabyJubJub EdDSA-Poseidon over the note spend scalar.
//!
//! The verification equation matches circomlib `verifyPoseidon` / `EdDSAPoseidonVerifier`:
//! `S·BASE8 = R8 + (8·h)·A`, with `h = Poseidon(R8x, R8y, Ax, Ay, M)` and `S` below the
//! subgroup order. `A` is `k·BASE8`, the note public key. This is not `signPoseidon`:
//! that path hashes the private bytes with blake512 and yields a different point.

use ark_ff::PrimeField;
use taceo_ark_babyjubjub::Fq;

use crate::babyjub_ops::{add_points, mul_point_by_eight};
use crate::poseidon_circom::{fq_from_u128, fq_to_be, poseidon5};
use crate::{ecdh_ephemeral_public_key, ecdh_shared_key, CoordBytes, ScalarBytes};

/// ASCII `PREG` as a 4-byte big-endian field element.
#[allow(dead_code)]
pub const REGISTRY_BIND_DOMAIN: u64 = 0x5052_4547;

/// ASCII `PMSG` as a 4-byte big-endian field element.
pub const MESSAGE_BIND_DOMAIN: u64 = 0x504d_5347;

/// BabyJubJub subgroup order. A signature scalar must be strictly smaller.
const SUBORDER_BE: [u8; 32] = [
    0x06, 0x0c, 0x89, 0xce, 0x5c, 0x26, 0x34, 0x05, 0x37, 0x0a, 0x08, 0xb6, 0xd0, 0x30, 0x2b, 0x0b,
    0xab, 0x3e, 0xed, 0xb8, 0x39, 0x20, 0xee, 0x0a, 0x67, 0x72, 0x97, 0xdc, 0x39, 0x21, 0x26, 0xf1,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistrationSignature {
    pub r8_x: CoordBytes,
    pub r8_y: CoordBytes,
    pub s: ScalarBytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignError {
    ScalarOutOfRange,
    NonceOutOfRange,
    #[allow(dead_code)]
    Point,
}

#[derive(Clone, Copy)]
struct U256([u64; 4]);

#[derive(Clone, Copy)]
struct U512([u64; 8]);

fn u256_from_be(bytes: &[u8; 32]) -> U256 {
    let mut limbs = [0u64; 4];
    for index in 0..4 {
        let mut chunk = [0u8; 8];
        let start = index * 8;
        chunk.copy_from_slice(&bytes[start..start + 8]);
        limbs[3 - index] = u64::from_be_bytes(chunk);
    }
    U256(limbs)
}

fn u256_to_be(value: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for index in 0..4 {
        let chunk = value.0[3 - index].to_be_bytes();
        let start = index * 8;
        out[start..start + 8].copy_from_slice(&chunk);
    }
    out
}

fn cmp_u256(left: U256, right: U256) -> core::cmp::Ordering {
    left.0.iter().rev().cmp(right.0.iter().rev())
}

fn sub_u256(mut left: U256, right: U256) -> U256 {
    let mut borrow = 0u64;
    for index in 0..4 {
        let (difference, wrapped) = left.0[index].overflowing_sub(right.0[index]);
        let (difference, wrapped_borrow) = difference.overflowing_sub(borrow);
        left.0[index] = difference;
        borrow = u64::from(wrapped || wrapped_borrow);
    }
    left
}

fn add_u256(left: U256, right: U256) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for index in 0..4 {
        let sum = left.0[index] as u128 + right.0[index] as u128 + carry as u128;
        out[index] = sum as u64;
        carry = (sum >> 64) as u64;
    }
    U256(out)
}

fn mul_u256(left: U256, right: U256) -> U512 {
    let mut out = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let index = i + j;
            let product = out[index] as u128 + left.0[i] as u128 * right.0[j] as u128 + carry;
            out[index] = product as u64;
            carry = product >> 64;
        }
        out[i + 4] = carry as u64;
    }
    U512(out)
}

fn bit_len_512(value: &U512) -> usize {
    for index in (0..8).rev() {
        if value.0[index] != 0 {
            return index * 64 + (64 - value.0[index].leading_zeros() as usize);
        }
    }
    0
}

fn bit_len_256(value: U256) -> usize {
    for index in (0..4).rev() {
        if value.0[index] != 0 {
            return index * 64 + (64 - value.0[index].leading_zeros() as usize);
        }
    }
    0
}

fn shl_u256(value: U256, bits: usize) -> U512 {
    let mut out = [0u64; 8];
    let limb_shift = bits / 64;
    let bit_shift = bits % 64;
    for index in 0..4 {
        let destination = index + limb_shift;
        if destination >= 8 {
            continue;
        }
        if bit_shift == 0 {
            out[destination] |= value.0[index];
        } else {
            out[destination] |= value.0[index] << bit_shift;
            if destination + 1 < 8 {
                out[destination + 1] |= value.0[index] >> (64 - bit_shift);
            }
        }
    }
    U512(out)
}

fn cmp_u512(left: &U512, right: &U512) -> core::cmp::Ordering {
    left.0.iter().rev().cmp(right.0.iter().rev())
}

fn sub_u512(mut left: U512, right: &U512) -> U512 {
    let mut borrow = 0u64;
    for index in 0..8 {
        let (difference, wrapped) = left.0[index].overflowing_sub(right.0[index]);
        let (difference, wrapped_borrow) = difference.overflowing_sub(borrow);
        left.0[index] = difference;
        borrow = u64::from(wrapped || wrapped_borrow);
    }
    left
}

fn rem_u256(numerator: U512, modulus: U256) -> U256 {
    let modulus_bits = bit_len_256(modulus);
    let numerator_bits = bit_len_512(&numerator);
    if modulus_bits == 0 {
        return U256([0; 4]);
    }
    if numerator_bits < modulus_bits {
        return U256([
            numerator.0[0],
            numerator.0[1],
            numerator.0[2],
            numerator.0[3],
        ]);
    }
    let mut remainder = numerator;
    let shifts = numerator_bits - modulus_bits;
    for shift in (0..=shifts).rev() {
        let shifted = shl_u256(modulus, shift);
        if cmp_u512(&remainder, &shifted) != core::cmp::Ordering::Less {
            remainder = sub_u512(remainder, &shifted);
        }
    }
    U256([
        remainder.0[0],
        remainder.0[1],
        remainder.0[2],
        remainder.0[3],
    ])
}

fn reduce(value: U256) -> U256 {
    let modulus = u256_from_be(&SUBORDER_BE);
    if cmp_u256(value, modulus) == core::cmp::Ordering::Less {
        value
    } else {
        rem_u256(
            U512([value.0[0], value.0[1], value.0[2], value.0[3], 0, 0, 0, 0]),
            modulus,
        )
    }
}

fn add_mod(left: U256, right: U256) -> U256 {
    let modulus = u256_from_be(&SUBORDER_BE);
    let sum = add_u256(left, right);
    if cmp_u256(sum, modulus) == core::cmp::Ordering::Less {
        sum
    } else {
        sub_u256(sum, modulus)
    }
}

fn mul_mod(left: U256, right: U256) -> U256 {
    rem_u256(mul_u256(left, right), u256_from_be(&SUBORDER_BE))
}

fn in_suborder(bytes: &[u8; 32]) -> bool {
    bytes < &SUBORDER_BE && *bytes != [0u8; 32]
}

fn split_payload(payload: &[u8; 32]) -> (Fq, Fq) {
    let mut hi = [0u8; 16];
    let mut lo = [0u8; 16];
    hi.copy_from_slice(&payload[..16]);
    lo.copy_from_slice(&payload[16..]);
    (
        fq_from_u128(u128::from_be_bytes(hi)),
        fq_from_u128(u128::from_be_bytes(lo)),
    )
}

#[allow(dead_code)]
fn binding_message(owner_payload: &[u8; 32], registry_payload: &[u8; 32]) -> Fq {
    let (owner_hi, owner_lo) = split_payload(owner_payload);
    let (registry_hi, registry_lo) = split_payload(registry_payload);
    poseidon5(&[
        Fq::from(REGISTRY_BIND_DOMAIN),
        owner_hi,
        owner_lo,
        registry_hi,
        registry_lo,
    ])
}

fn message_field(message_digest: &[u8; 32]) -> Fq {
    let (digest_hi, digest_lo) = split_payload(message_digest);
    poseidon5(&[
        Fq::from(MESSAGE_BIND_DOMAIN),
        digest_hi,
        digest_lo,
        Fq::from(0u64),
        Fq::from(0u64),
    ])
}

fn fq_from_coord(bytes: &CoordBytes) -> Fq {
    Fq::from_be_bytes_mod_order(bytes)
}

/// Signs the registry binding with spend scalar `k` and nonce `r`.
/// Both integers are big-endian and must lie in `1..subgroup_order`.
#[allow(dead_code)]
pub fn sign_registration(
    spend_scalar: &ScalarBytes,
    nonce: &ScalarBytes,
    owner_payload: &[u8; 32],
    registry_payload: &[u8; 32],
) -> Result<(RegistrationSignature, CoordBytes, CoordBytes), SignError> {
    if !in_suborder(spend_scalar) {
        return Err(SignError::ScalarOutOfRange);
    }
    if !in_suborder(nonce) {
        return Err(SignError::NonceOutOfRange);
    }
    let (public_x, public_y) = ecdh_ephemeral_public_key(spend_scalar);
    let (r8_x, r8_y) = ecdh_ephemeral_public_key(nonce);
    let message = binding_message(owner_payload, registry_payload);
    let challenge = poseidon5(&[
        fq_from_coord(&r8_x),
        fq_from_coord(&r8_y),
        fq_from_coord(&public_x),
        fq_from_coord(&public_y),
        message,
    ]);
    let h = reduce(u256_from_be(&fq_to_be(&challenge)));
    let k = u256_from_be(spend_scalar);
    let r = u256_from_be(nonce);
    let eight = U256([8, 0, 0, 0]);
    let s = add_mod(r, mul_mod(eight, mul_mod(h, k)));
    Ok((
        RegistrationSignature {
            r8_x,
            r8_y,
            s: u256_to_be(s),
        },
        public_x,
        public_y,
    ))
}

/// Returns true when `signature` is a circomlib EdDSA-Poseidon proof that the
/// signer knows the discrete log of `(public_x, public_y)` for this owner and registry.
#[allow(dead_code)]
pub fn verify_registration_signature(
    public_x: &CoordBytes,
    public_y: &CoordBytes,
    owner_payload: &[u8; 32],
    registry_payload: &[u8; 32],
    signature: &RegistrationSignature,
) -> bool {
    if !in_suborder(&signature.s) {
        return false;
    }
    let Ok((times_eight_x, _)) = mul_point_by_eight(public_x, public_y) else {
        return false;
    };
    if times_eight_x == [0u8; 32] {
        return false;
    }
    let message = binding_message(owner_payload, registry_payload);
    let challenge = poseidon5(&[
        fq_from_coord(&signature.r8_x),
        fq_from_coord(&signature.r8_y),
        fq_from_coord(public_x),
        fq_from_coord(public_y),
        message,
    ]);
    let h = reduce(u256_from_be(&fq_to_be(&challenge)));
    let scalar = mul_mod(U256([8, 0, 0, 0]), h);
    let scalar_be = u256_to_be(scalar);
    let Ok((right_x, right_y)) = ecdh_shared_key(&scalar_be, public_x, public_y) else {
        return false;
    };
    let Ok((right_x, right_y)) = add_points(&signature.r8_x, &signature.r8_y, &right_x, &right_y)
    else {
        return false;
    };
    let (left_x, left_y) = ecdh_ephemeral_public_key(&signature.s);
    left_x == right_x && left_y == right_y
}

/// Signs a 32-byte message digest with spend scalar `k` and nonce `r`.
/// Domain-separated from [`sign_registration`] by [`MESSAGE_BIND_DOMAIN`].
pub fn sign_message(
    spend_scalar: &ScalarBytes,
    nonce: &ScalarBytes,
    message_digest: &[u8; 32],
) -> Result<(RegistrationSignature, CoordBytes, CoordBytes), SignError> {
    if !in_suborder(spend_scalar) {
        return Err(SignError::ScalarOutOfRange);
    }
    if !in_suborder(nonce) {
        return Err(SignError::NonceOutOfRange);
    }
    let (public_x, public_y) = ecdh_ephemeral_public_key(spend_scalar);
    let (r8_x, r8_y) = ecdh_ephemeral_public_key(nonce);
    let message = message_field(message_digest);
    let challenge = poseidon5(&[
        fq_from_coord(&r8_x),
        fq_from_coord(&r8_y),
        fq_from_coord(&public_x),
        fq_from_coord(&public_y),
        message,
    ]);
    let h = reduce(u256_from_be(&fq_to_be(&challenge)));
    let k = u256_from_be(spend_scalar);
    let r = u256_from_be(nonce);
    let eight = U256([8, 0, 0, 0]);
    let s = add_mod(r, mul_mod(eight, mul_mod(h, k)));
    Ok((
        RegistrationSignature {
            r8_x,
            r8_y,
            s: u256_to_be(s),
        },
        public_x,
        public_y,
    ))
}

/// Returns true when `signature` is a circomlib EdDSA-Poseidon proof that the
/// signer knows the discrete log of `(public_x, public_y)` for this digest.
pub fn verify_message_signature(
    public_x: &CoordBytes,
    public_y: &CoordBytes,
    message_digest: &[u8; 32],
    signature: &RegistrationSignature,
) -> bool {
    if !in_suborder(&signature.s) {
        return false;
    }
    let Ok((times_eight_x, _)) = mul_point_by_eight(public_x, public_y) else {
        return false;
    };
    if times_eight_x == [0u8; 32] {
        return false;
    }
    let message = message_field(message_digest);
    let challenge = poseidon5(&[
        fq_from_coord(&signature.r8_x),
        fq_from_coord(&signature.r8_y),
        fq_from_coord(public_x),
        fq_from_coord(public_y),
        message,
    ]);
    let h = reduce(u256_from_be(&fq_to_be(&challenge)));
    let scalar = mul_mod(U256([8, 0, 0, 0]), h);
    let scalar_be = u256_to_be(scalar);
    let Ok((right_x, right_y)) = ecdh_shared_key(&scalar_be, public_x, public_y) else {
        return false;
    };
    let Ok((right_x, right_y)) = add_points(&signature.r8_x, &signature.r8_y, &right_x, &right_y)
    else {
        return false;
    };
    let (left_x, left_y) = ecdh_ephemeral_public_key(&signature.s);
    left_x == right_x && left_y == right_y
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for index in 0..32 {
            out[index] = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn poseidon5_matches_circomlibjs() {
        let hash = poseidon5(&[
            Fq::from(1u64),
            Fq::from(2u64),
            Fq::from(3u64),
            Fq::from(4u64),
            Fq::from(5u64),
        ]);
        assert_eq!(
            fq_to_be(&hash),
            hex_bytes("0dab9449e4a1398a15224c0b15a49d598b2174d305a316c918125f8feeb123c0")
        );
    }

    #[test]
    fn registration_signature_matches_circomlib_verify_poseidon() {
        let mut owner = [0x11u8; 32];
        let registry = [0x22u8; 32];
        let mut scalar = [0u8; 32];
        scalar[31] = 7;
        let mut nonce = [0u8; 32];
        nonce[31] = 9;
        let (signature, public_x, public_y) =
            sign_registration(&scalar, &nonce, &owner, &registry).unwrap();
        assert_eq!(
            public_x,
            hex_bytes("2c6bfc7fe056ed38e26ec136ec8aec5f63ecc4b52c44afba967649cf1e6e2311")
        );
        assert_eq!(
            public_y,
            hex_bytes("1ac7675df6265f6e12d1c79a2b3b6658a0d46a320fba497ad0b817f9b19e0f21")
        );
        assert_eq!(
            signature.r8_x,
            hex_bytes("0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f")
        );
        assert_eq!(
            signature.r8_y,
            hex_bytes("197ff60e146d51c662c83f975fdb7d86ed9a3be3d68ec62213c43264ef75a148")
        );
        assert_eq!(
            signature.s,
            hex_bytes("02b23ee8f3456ac59423a758c70f5229347443792925b90ff8d5d521b49bd3ed")
        );
        assert!(verify_registration_signature(
            &public_x, &public_y, &owner, &registry, &signature
        ));
        owner[0] ^= 0xff;
        assert!(!verify_registration_signature(
            &public_x, &public_y, &owner, &registry, &signature
        ));
    }

    #[test]
    fn message_signature_round_trip_and_rejects_other_digest() {
        let mut digest = [0x33u8; 32];
        let mut scalar = [0u8; 32];
        scalar[31] = 7;
        let mut nonce = [0u8; 32];
        nonce[31] = 9;
        let (signature, public_x, public_y) = sign_message(&scalar, &nonce, &digest).unwrap();
        assert!(verify_message_signature(
            &public_x, &public_y, &digest, &signature
        ));
        digest[0] ^= 0xff;
        assert!(!verify_message_signature(
            &public_x, &public_y, &digest, &signature
        ));
    }

    #[test]
    fn suborder_constant_matches_circomlib() {
        let parsed = u256_from_be(&SUBORDER_BE);
        let decimal =
            "2736030358979909402780800718157159386076813972158567259200215660948447373041";
        let mut number = U256([0; 4]);
        for digit in decimal.as_bytes() {
            let product = mul_u256(number, U256([10, 0, 0, 0]));
            assert_eq!(product.0[4], 0);
            number = U256([product.0[0], product.0[1], product.0[2], product.0[3]]);
            number = add_u256(number, U256([(*digit - b'0') as u64, 0, 0, 0]));
        }
        assert_eq!(parsed.0, number.0);
    }
}
