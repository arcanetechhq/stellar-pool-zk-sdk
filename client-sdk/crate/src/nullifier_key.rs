//! Nullifier key of a note owner. Mirrors `circuits/nullifier_key.circom`.

use ark_bn254::Fr;
use num_bigint::BigUint;

use crate::derived_escrow::babyjub_subgroup_order;
use crate::poseidon::poseidon_hash_2;
use crate::utils::{bytes_be_to_fr, decimal_to_fr_result, fr_to_bytes_be, fr_to_decimal};

/// Circom `DOM_NULLIFIER_KEY`.
pub const DOM_NULLIFIER_KEY: u64 = 1_347_308_337;
/// Circom `DOM_NULLIFIER_KEY_COMMITMENT`.
pub const DOM_NULLIFIER_KEY_COMMITMENT: u64 = 1_347_308_355;

/// `scalar mod l`. Without it `sk` and `sk + l` would give one owner two nullifier keys.
pub fn reduce_spend_scalar(scalar: Fr) -> Result<Fr, String> {
    let reduced = BigUint::from_bytes_be(&fr_to_bytes_be(&scalar)) % babyjub_subgroup_order();
    let bytes = reduced.to_bytes_be();
    let mut padded = [0u8; 32];
    padded[32 - bytes.len()..].copy_from_slice(&bytes);
    let out = bytes_be_to_fr(&padded);
    if out == Fr::from(0u64) {
        return Err("spend scalar is zero modulo the BabyJub subgroup order".into());
    }
    Ok(out)
}

/// `nk = Poseidon255(2)(DOM_NULLIFIER_KEY, spendScalar mod l)`. Secret.
pub fn nullifier_key(spend_scalar: Fr) -> Result<Fr, String> {
    Ok(poseidon_hash_2(
        Fr::from(DOM_NULLIFIER_KEY),
        reduce_spend_scalar(spend_scalar)?,
    ))
}

/// `nkCommit = Poseidon255(2)(DOM_NULLIFIER_KEY_COMMITMENT, nk)`. Public: the registry stores it.
pub fn nk_commit(nullifier_key: Fr) -> Fr {
    poseidon_hash_2(Fr::from(DOM_NULLIFIER_KEY_COMMITMENT), nullifier_key)
}

/// `nkCommit` of a spend scalar, decimal in and out.
pub fn nk_commit_decimal(priv_key_scalar_decimal: &str) -> Result<String, String> {
    let nullifier_key = nullifier_key(decimal_to_fr_result(priv_key_scalar_decimal)?)?;
    Ok(fr_to_decimal(&nk_commit(nullifier_key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::decimal_to_fr;

    const SUBGROUP_ORDER: &str =
        "2736030358979909402780800718157159386076813972158567259200215660948447373041";

    #[test]
    fn scalars_that_differ_by_the_subgroup_order_share_one_key() {
        let scalar = Fr::from(11u64);
        let shifted = scalar + decimal_to_fr(SUBGROUP_ORDER);
        assert_ne!(scalar, shifted);
        assert_eq!(nullifier_key(scalar), nullifier_key(shifted));
        assert_ne!(nullifier_key(scalar), nullifier_key(Fr::from(12u64)));
    }

    #[test]
    fn zero_scalars_are_rejected() {
        assert!(nullifier_key(Fr::from(0u64)).is_err());
        assert!(nullifier_key(decimal_to_fr(SUBGROUP_ORDER)).is_err());
    }
}
