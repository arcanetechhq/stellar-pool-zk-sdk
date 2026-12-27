//! BabyJubJub point ops used by EdDSA-Poseidon verification.

use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::biginteger::BigInteger256;
use ark_ff::PrimeField;
use taceo_ark_babyjubjub::{EdwardsAffine, Fq};

use crate::{CoordBytes, PointError};

fn fq_from_be(bytes: &CoordBytes) -> Fq {
    Fq::from_be_bytes_mod_order(bytes)
}

pub(crate) fn fq_to_be(fq: &Fq) -> CoordBytes {
    let bigint: BigInteger256 = fq.into_bigint();
    let mut out = [0u8; 32];
    for (i, limb) in bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_be_bytes();
        let offset = 3usize
            .checked_sub(i)
            .expect("BigInteger256 has exactly 4 limbs, so i is always in 0..4")
            .checked_mul(8)
            .expect("offset in 0..4 limbs * 8 bytes = 0..32");
        let end = offset
            .checked_add(8)
            .expect("offset in 0..32 (4 limbs of 8 bytes), so offset + 8 <= 32");
        out[offset..end].copy_from_slice(&limb_bytes);
    }
    out
}

fn parse_point(x_be: &CoordBytes, y_be: &CoordBytes) -> Result<EdwardsAffine, PointError> {
    let point = EdwardsAffine {
        x: fq_from_be(x_be),
        y: fq_from_be(y_be),
    };
    if !point.is_on_curve() {
        return Err(PointError::NotOnCurve);
    }
    Ok(point)
}

/// `8·P` via three doubles. The cofactor check does not need a 253-bit scalar mul.
pub(crate) fn mul_point_by_eight(
    x_be: &CoordBytes,
    y_be: &CoordBytes,
) -> Result<(CoordBytes, CoordBytes), PointError> {
    let mut point = parse_point(x_be, y_be)?.into_group();
    point = &point + &point;
    point = &point + &point;
    point = &point + &point;
    let affine = point.into_affine();
    Ok((fq_to_be(&affine.x), fq_to_be(&affine.y)))
}

pub(crate) fn add_points(
    x1: &CoordBytes,
    y1: &CoordBytes,
    x2: &CoordBytes,
    y2: &CoordBytes,
) -> Result<(CoordBytes, CoordBytes), PointError> {
    let left = parse_point(x1, y1)?;
    let right = parse_point(x2, y2)?;
    let sum = (left.into_group() + right.into_group()).into_affine();
    Ok((fq_to_be(&sum.x), fq_to_be(&sum.y)))
}
