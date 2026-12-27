use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use num_traits::Zero;
use serde::{Deserialize, Serialize};

use crate::derived_escrow::babyjub_subgroup_order;
use crate::nullifier_key::{nullifier_key, reduce_spend_scalar};
use crate::poseidon::{poseidon_hash_1, poseidon_hash_2, poseidon_hash_3};
use crate::stealth::parse_scalar_hex;
use crate::utils::{decimal_to_fr, decimal_to_fr_result, fr_to_bytes_be, fr_to_decimal};

/// Circom `DOM_NULLIFIER` (`0x504E554C` = "PNUL").
pub const DOM_NULLIFIER: u64 = 0x504E_554C;
/// Circom `DOM_NULLIFIER_V3` (`0x504E5633` = "PNV3"). Old pools only.
pub const DOM_NULLIFIER_V3: u64 = 1_346_917_939;
/// Circom `DOM_NULLIFIER_V4` (`0x504E5634` = "PNV4").
pub const DOM_NULLIFIER_V4: u64 = 1_346_917_940;
/// Low limb of the nullifier domain. Leaf indices fit in 31 bits.
pub const NULLIFIER_INDEX_SHIFT: u64 = 2_147_483_648;
/// Circom `DOM_COMMITMENT_V5` (`0x50433635` = "PC65").
pub const DOM_COMMITMENT_V5: u64 = 1_346_582_069;

/// Circom `CanonicalBabyScalar`: nonzero and below the BabyJub subgroup order.
fn require_scalar_babyjub_range(sb: &[u8; 32]) -> Result<(), String> {
    let scalar = BigUint::from_bytes_be(sb);
    if scalar.is_zero() || scalar >= babyjub_subgroup_order() {
        return Err("scalar must be nonzero and below the BabyJub subgroup order".into());
    }
    Ok(())
}

/// Coin value in stroops (1 XLM = 10^9 stroops)
pub const COIN_VALUE: u64 = 1_000_000_000;

/// Tree depth (must match the circuit and contract)
pub const TREE_DEPTH: u32 = 20;

/// Owner BabyJubJub public key and Nullifier Key Commitment (`ownerPub`, `nkCommit` in
/// `circuits/commitment.circom`). A note with somebody else's `nk_commit` cannot be spent by anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerPub {
    pub x: Fr,
    pub y: Fr,
    pub nk_commit: Fr,
}

impl OwnerPub {
    pub fn from_field_elements(x: Fr, y: Fr, nk_commit: Fr) -> Self {
        Self { x, y, nk_commit }
    }

    /// Parse 32-byte big-endian coordinates from hex and `nk_commit` from decimal.
    pub fn from_coord_hex(
        x_hex: &str,
        y_hex: &str,
        nk_commit_decimal: &str,
    ) -> Result<Self, String> {
        let xb = parse_scalar_hex(x_hex)?;
        let yb = parse_scalar_hex(y_hex)?;
        Ok(Self {
            x: Fr::from_be_bytes_mod_order(&xb),
            y: Fr::from_be_bytes_mod_order(&yb),
            nk_commit: decimal_to_fr_result(nk_commit_decimal)?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CoinData {
    pub value: String,
    pub nullifier: String,
    pub secret: String,
    pub commitment: String,
    /// Decimal Fr strings for Stellar asset contract id (`asset[0]`, `asset[1]` in `commitment.circom`).
    pub asset_hi: String,
    pub asset_lo: String,
    /// Decimal Fr `nkCommit` of the owner.
    #[serde(default)]
    pub nk_commit: String,
    #[serde(default = "default_application_id")]
    pub application_id: String,
}

fn default_application_id() -> String {
    "0".to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GeneratedCoin {
    pub coin: CoinData,
    pub commitment_hex: String,
    /// 64-char lowercase hex (no `0x`), Fr big-endian bytes for `precommitement` in audit protobuf.
    pub precommitement_hex: String,
}

/// Merkle path + coin fields for the first withdraw leg (`Transaction` circuit).
#[derive(Serialize, Deserialize, Debug)]
pub struct WithdrawMerkleWitness {
    #[serde(rename = "withdrawnValue")]
    pub withdrawn_value: String,
    pub value: String,
    pub nullifier: String,
    pub secret: String,
    #[serde(rename = "withdrawnAsset")]
    pub withdrawn_asset: [String; 2],
    #[serde(rename = "stateRoot")]
    pub state_root: String,
    #[serde(rename = "stateIndex")]
    pub state_index: String,
    #[serde(rename = "stateSiblings")]
    pub state_siblings: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct StateFile {
    pub commitments: Vec<String>,
    #[serde(default)]
    pub nodes: Option<Vec<crate::merkle::LeanImtNode>>,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub depth: Option<u32>,
}

/// Privacy-pool leaf hash (matches `circuits/commitment.circom` `CommitmentHasher`):
/// `ownerKeyHash = Poseidon255(2)(ownerPub)`,
/// `precommitment = Poseidon255(3)(secret, ownerMode, ownerKeyHash)`,
/// commitment is the five-link `Poseidon255(3)` chain under `DOM_COMMITMENT_V5 * 2 + ownerMode`.
/// Registered notes use `owner_mode = 0`.
pub fn commitment_chain(
    value: Fr,
    secret: Fr,
    nullifier: Fr,
    owner_pub: OwnerPub,
    owner_mode: Fr,
    asset: [Fr; 2],
    application_id: Fr,
) -> Fr {
    commitment_chain_with_accumulator(
        value,
        secret,
        nullifier,
        owner_pub,
        owner_mode,
        asset,
        application_id,
        Fr::from(0u64),
    )
}

pub fn commitment_chain_with_accumulator(
    value: Fr,
    secret: Fr,
    nullifier: Fr,
    owner_pub: OwnerPub,
    owner_mode: Fr,
    asset: [Fr; 2],
    application_id: Fr,
    accumulator: Fr,
) -> Fr {
    let domain = Fr::from(DOM_COMMITMENT_V5 * 2) + owner_mode;
    let link0 = poseidon_hash_3(domain, value, precommitment(secret, owner_pub, owner_mode));
    let link1 = poseidon_hash_3(link0, nullifier, owner_pub.x);
    let link2 = poseidon_hash_3(link1, owner_pub.y, owner_pub.nk_commit);
    let link3 = poseidon_hash_3(link2, asset[0], asset[1]);
    poseidon_hash_3(link3, application_id, accumulator)
}

fn precommitment(secret: Fr, owner_pub: OwnerPub, owner_mode: Fr) -> Fr {
    let owner_key_hash = poseidon_hash_2(owner_pub.x, owner_pub.y);
    poseidon_hash_3(secret, owner_mode, owner_key_hash)
}

pub fn commitment_and_precommitment(
    nullifier: Fr,
    value: Fr,
    secret: Fr,
    owner_pub: OwnerPub,
    asset: [Fr; 2],
    application_id: Fr,
    owner_mode: Fr,
) -> (Fr, Fr) {
    let commitment = commitment_chain(
        value,
        secret,
        nullifier,
        owner_pub,
        owner_mode,
        asset,
        application_id,
    );
    (commitment, precommitment(secret, owner_pub, owner_mode))
}

pub fn generate_commitment(
    nullifier: Fr,
    value: Fr,
    secret: Fr,
    owner_pub: OwnerPub,
    asset: [Fr; 2],
    application_id: Fr,
) -> Fr {
    commitment_and_precommitment(
        nullifier,
        value,
        secret,
        owner_pub,
        asset,
        application_id,
        Fr::from(0u64),
    )
    .0
}

fn application_id_fr(application_id_decimal: &str) -> Result<Fr, String> {
    Ok(decimal_to_fr(application_id_decimal))
}

fn generated_coin_from_fields(
    nullifier: Fr,
    value: Fr,
    secret: Fr,
    owner_pub: OwnerPub,
    asset: [Fr; 2],
    application_id: Fr,
) -> GeneratedCoin {
    let (commitment, precommitment) = commitment_and_precommitment(
        nullifier,
        value,
        secret,
        owner_pub,
        asset,
        application_id,
        Fr::from(0u64),
    );
    let commitment_bytes = fr_to_bytes_be(&commitment);
    let precommitment_bytes = fr_to_bytes_be(&precommitment);
    GeneratedCoin {
        coin: CoinData {
            value: fr_to_decimal(&value),
            nullifier: fr_to_decimal(&nullifier),
            secret: fr_to_decimal(&secret),
            commitment: fr_to_decimal(&commitment),
            asset_hi: fr_to_decimal(&asset[0]),
            asset_lo: fr_to_decimal(&asset[1]),
            nk_commit: fr_to_decimal(&owner_pub.nk_commit),
            application_id: fr_to_decimal(&application_id),
        },
        commitment_hex: format!("0x{}", hex::encode(commitment_bytes)),
        precommitement_hex: hex::encode(precommitment_bytes),
    }
}

/// Generate a complete coin with random nullifier, secret, and owner public-key coordinates.
/// `amount_decimal` is the coin value as a decimal field element (arbitrary precision).
/// `asset_hi` / `asset_lo` are decimal Fr strings for the Stellar asset contract id (two limbs).
pub fn generate_coin(
    amount_decimal: &str,
    asset_hi: Fr,
    asset_lo: Fr,
    application_id_decimal: &str,
) -> Result<GeneratedCoin, String> {
    let mut ss_x = [0u8; 32];
    let mut ss_y = [0u8; 32];
    let mut nk_commit = [0u8; 32];
    getrandom::getrandom(&mut ss_x).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut ss_y).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut nk_commit).map_err(|e| e.to_string())?;
    let owner_pub = OwnerPub {
        x: Fr::from_be_bytes_mod_order(&ss_x),
        y: Fr::from_be_bytes_mod_order(&ss_y),
        nk_commit: Fr::from_be_bytes_mod_order(&nk_commit),
    };
    generate_coin_with_owner_pub(
        owner_pub,
        amount_decimal,
        asset_hi,
        asset_lo,
        application_id_decimal,
    )
}

/// Build coin with a specific owner public key, matching on-chain deposit semantics.
pub fn generate_coin_with_owner_pub(
    owner_pub: OwnerPub,
    amount_decimal: &str,
    asset_hi: Fr,
    asset_lo: Fr,
    application_id_decimal: &str,
) -> Result<GeneratedCoin, String> {
    let application_id = application_id_fr(application_id_decimal)?;
    let value = decimal_to_fr_result(amount_decimal)?;

    let mut nullifier_bytes = [0u8; 32];
    let mut secret_bytes = [0u8; 32];
    getrandom::getrandom(&mut nullifier_bytes).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut secret_bytes).map_err(|e| e.to_string())?;

    let nullifier = Fr::from_be_bytes_mod_order(&nullifier_bytes);
    let secret = Fr::from_be_bytes_mod_order(&secret_bytes);
    let asset = [asset_hi, asset_lo];
    Ok(generated_coin_from_fields(
        nullifier,
        value,
        secret,
        owner_pub,
        asset,
        application_id,
    ))
}

/// Same as [`generate_coin_with_owner_pub`], but `secret` is `Poseidon255(1)(ephemeral_key_scalar)`
/// matching `circuits/deposit.circom` (`ephemeralKeyScalar` → hashed `secret` in `CommitmentHasher`).
pub fn generate_coin_with_deposit_ephemeral_scalar_hex(
    scalar_hex: &str,
    amount_decimal: &str,
    asset_hi: Fr,
    asset_lo: Fr,
    application_id_decimal: &str,
) -> Result<GeneratedCoin, String> {
    let application_id = application_id_fr(application_id_decimal)?;
    let sb = parse_scalar_hex(scalar_hex)?;
    require_scalar_babyjub_range(&sb)?;
    let ephemeral_key_scalar = Fr::from_be_bytes_mod_order(&sb);
    let secret = poseidon_hash_1(ephemeral_key_scalar);

    let value = decimal_to_fr_result(amount_decimal)?;

    let mut nullifier_bytes = [0u8; 32];
    let mut ss_x = [0u8; 32];
    let mut ss_y = [0u8; 32];
    let mut nk_commit = [0u8; 32];
    getrandom::getrandom(&mut nullifier_bytes).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut ss_x).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut ss_y).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut nk_commit).map_err(|e| e.to_string())?;

    let nullifier = Fr::from_be_bytes_mod_order(&nullifier_bytes);
    let owner_pub = OwnerPub {
        x: Fr::from_be_bytes_mod_order(&ss_x),
        y: Fr::from_be_bytes_mod_order(&ss_y),
        nk_commit: Fr::from_be_bytes_mod_order(&nk_commit),
    };

    let asset = [asset_hi, asset_lo];
    Ok(generated_coin_from_fields(
        nullifier,
        value,
        secret,
        owner_pub,
        asset,
        application_id,
    ))
}

/// `secret = Poseidon₁(scalar)` and `owner_pub` = recipient BabyJub public key (hex coords),
/// matching `deposit.circom` when the depositor ephemeral scalar and recipient keys align.
pub fn generate_coin_for_deposit_with_owner_pub_hex(
    scalar_hex: &str,
    owner_x_hex: &str,
    owner_y_hex: &str,
    nk_commit_decimal: &str,
    amount_decimal: &str,
    asset_hi: Fr,
    asset_lo: Fr,
    application_id_decimal: &str,
) -> Result<GeneratedCoin, String> {
    let application_id = application_id_fr(application_id_decimal)?;
    let sb = parse_scalar_hex(scalar_hex)?;
    require_scalar_babyjub_range(&sb)?;
    let ephemeral_key_scalar = Fr::from_be_bytes_mod_order(&sb);
    let secret = poseidon_hash_1(ephemeral_key_scalar);
    let owner_pub = OwnerPub::from_coord_hex(owner_x_hex, owner_y_hex, nk_commit_decimal)?;
    let value = decimal_to_fr_result(amount_decimal)?;

    let mut nullifier_bytes = [0u8; 32];
    getrandom::getrandom(&mut nullifier_bytes).map_err(|e| e.to_string())?;
    let nullifier = Fr::from_be_bytes_mod_order(&nullifier_bytes);

    let asset = [asset_hi, asset_lo];
    Ok(generated_coin_from_fields(
        nullifier,
        value,
        secret,
        owner_pub,
        asset,
        application_id,
    ))
}

pub fn lean_imt_from_state(state: &StateFile) -> Result<crate::merkle::LeanIMT, String> {
    let n = state.commitments.len();
    if n % 2 != 0 {
        return Err(format!(
            "expected an even number of commitments in state (pairs), got {}",
            n
        ));
    }
    if let (Some(nodes), Some(root)) = (&state.nodes, &state.root) {
        return crate::merkle::LeanIMT::from_snapshot(&crate::merkle::LeanImtSnapshot {
            depth: state.depth.unwrap_or(TREE_DEPTH),
            root: root.clone(),
            leaves: state.commitments.clone(),
            nodes: nodes.clone(),
        });
    }
    let mut tree = crate::merkle::LeanIMT::new(state.depth.unwrap_or(TREE_DEPTH));
    for pair_start in (0..n).step_by(2) {
        let a = decimal_to_fr(&state.commitments[pair_start]);
        let b = decimal_to_fr(&state.commitments[pair_start + 1]);
        tree.insert_two(a, b).map_err(|e| {
            format!(
                "Failed to insert commitment pair at indices {}..{}: {}",
                pair_start,
                pair_start + 1,
                e
            )
        })?;
    }
    Ok(tree)
}

pub fn find_commitment_leaf_index(tree: &crate::merkle::LeanIMT, commitment: Fr) -> Option<usize> {
    tree.leaves()
        .iter()
        .position(|leaf| *leaf == commitment)
}

pub fn withdraw_merkle_witness_from_tree(
    coin: &CoinData,
    tree: &crate::merkle::LeanIMT,
) -> Result<WithdrawMerkleWitness, String> {
    let value = decimal_to_fr(&coin.value);
    let nullifier = decimal_to_fr(&coin.nullifier);
    let secret = decimal_to_fr(&coin.secret);
    let commitment = decimal_to_fr(&coin.commitment);
    let asset_hi = decimal_to_fr(&coin.asset_hi);
    let asset_lo = decimal_to_fr(&coin.asset_lo);
    let commitment_index = find_commitment_leaf_index(tree, commitment)
        .ok_or_else(|| "Commitment not found in state".to_string())?;
    let (siblings, _depth) = tree
        .generate_proof(commitment_index as u32)
        .ok_or_else(|| "Failed to generate merkle proof".to_string())?;
    let root = tree.get_root();
    Ok(WithdrawMerkleWitness {
        withdrawn_value: coin.value.clone(),
        value: fr_to_decimal(&value),
        nullifier: fr_to_decimal(&nullifier),
        secret: fr_to_decimal(&secret),
        withdrawn_asset: [fr_to_decimal(&asset_hi), fr_to_decimal(&asset_lo)],
        state_root: fr_to_decimal(&root),
        state_index: commitment_index.to_string(),
        state_siblings: siblings.iter().map(|s| fr_to_decimal(s)).collect(),
    })
}

/// Build Merkle witness and public path fields for a withdraw from `coin` against `state.commitments`.
pub fn build_withdraw_merkle_witness(
    coin: &CoinData,
    state: &StateFile,
) -> Result<WithdrawMerkleWitness, String> {
    let tree = lean_imt_from_state(state)?;
    withdraw_merkle_witness_from_tree(coin, &tree)
}

/// Leaf-bound nullifier: `Poseidon255(3)(DOM_NULLIFIER_V4 * 2^31 + leafIndex, nk, Poseidon255(2)(ownerPub))`.
/// `nk` and `ownerPub` come from the spend scalar. The raw derived escrow scalar is accepted.
/// Returns hex string of the hash bytes (32 bytes).
pub fn calculate_nullifier_hash(
    priv_key_scalar_decimal: &str,
    leaf_index_decimal: &str,
) -> Result<String, String> {
    let priv_key_scalar = reduce_spend_scalar(decimal_to_fr_result(priv_key_scalar_decimal)?)?;
    let leaf_index = decimal_to_fr_result(leaf_index_decimal)?;
    let scalar_bytes = fr_to_bytes_be(&priv_key_scalar);
    let (x, y) = cryptography::ecdh_ephemeral_public_key(&scalar_bytes);
    let owner_key_hash = poseidon_hash_2(
        Fr::from_be_bytes_mod_order(&x),
        Fr::from_be_bytes_mod_order(&y),
    );
    let domain = Fr::from(DOM_NULLIFIER_V4) * Fr::from(NULLIFIER_INDEX_SHIFT) + leaf_index;
    let hash = poseidon_hash_3(domain, nullifier_key(priv_key_scalar)?, owner_key_hash);
    let hash_bytes = fr_to_bytes_be(&hash);
    Ok(format!("0x{}", hex::encode(hash_bytes)))
}

/// Same five-link commitment as `CommitmentHasher`, hex-encoded (`0x` + 32 bytes).
pub fn commitment_chain_hex(
    value: &str,
    secret: &str,
    nullifier: &str,
    owner_x: &str,
    owner_y: &str,
    owner_mode: &str,
    nk_commit: &str,
    asset_hi: &str,
    asset_lo: &str,
    application_id: &str,
) -> Result<String, String> {
    let owner_pub = OwnerPub::from_field_elements(
        decimal_to_fr_result(owner_x)?,
        decimal_to_fr_result(owner_y)?,
        decimal_to_fr_result(nk_commit)?,
    );
    let commitment = commitment_chain(
        decimal_to_fr_result(value)?,
        decimal_to_fr_result(secret)?,
        decimal_to_fr_result(nullifier)?,
        owner_pub,
        decimal_to_fr_result(owner_mode)?,
        [
            decimal_to_fr_result(asset_hi)?,
            decimal_to_fr_result(asset_lo)?,
        ],
        decimal_to_fr_result(application_id)?,
    );
    Ok(format!("0x{}", hex::encode(fr_to_bytes_be(&commitment))))
}

pub fn commitment_chain_hex_with_accumulator(
    value: &str,
    secret: &str,
    nullifier: &str,
    owner_x: &str,
    owner_y: &str,
    owner_mode: &str,
    nk_commit: &str,
    asset_hi: &str,
    asset_lo: &str,
    application_id: &str,
    accumulator: &str,
) -> Result<String, String> {
    let owner_pub = OwnerPub::from_field_elements(
        decimal_to_fr_result(owner_x)?,
        decimal_to_fr_result(owner_y)?,
        decimal_to_fr_result(nk_commit)?,
    );
    let commitment = commitment_chain_with_accumulator(
        decimal_to_fr_result(value)?,
        decimal_to_fr_result(secret)?,
        decimal_to_fr_result(nullifier)?,
        owner_pub,
        decimal_to_fr_result(owner_mode)?,
        [
            decimal_to_fr_result(asset_hi)?,
            decimal_to_fr_result(asset_lo)?,
        ],
        decimal_to_fr_result(application_id)?,
        decimal_to_fr_result(accumulator)?,
    );
    Ok(format!("0x{}", hex::encode(fr_to_bytes_be(&commitment))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon::{poseidon_hash_1, poseidon_hash_2};
    use crate::utils::decimal_to_fr;

    #[test]
    fn test_deposit_ephemeral_scalar_secret_matches_poseidon1() {
        let hex_scalar = format!("{:064x}", 123456789u64);
        let az = Fr::from(0u64);
        let coin = generate_coin_with_deposit_ephemeral_scalar_hex(
            &hex_scalar,
            &COIN_VALUE.to_string(),
            az,
            az,
            "0",
        )
        .unwrap();
        let sb = parse_scalar_hex(&hex_scalar).unwrap();
        let s_fr = Fr::from_be_bytes_mod_order(&sb);
        assert_eq!(coin.coin.secret, fr_to_decimal(&poseidon_hash_1(s_fr)));
    }

    #[test]
    fn test_deposit_owner_pub_coin_matches_commitment_hasher() {
        let hex_scalar = format!("{:064x}", 42u64);
        let sx = format!("{:064x}", 11u64);
        let sy = format!("{:064x}", 13u64);
        let az = Fr::from(0u64);
        let coin = generate_coin_for_deposit_with_owner_pub_hex(
            &hex_scalar,
            &sx,
            &sy,
            "17",
            &COIN_VALUE.to_string(),
            az,
            az,
            "0",
        )
        .unwrap();
        let sb = parse_scalar_hex(&hex_scalar).unwrap();
        let s_fr = Fr::from_be_bytes_mod_order(&sb);
        let secret = poseidon_hash_1(s_fr);
        let owner_pub = OwnerPub::from_coord_hex(&sx, &sy, "17").unwrap();
        let nullifier = decimal_to_fr(&coin.coin.nullifier);
        let value = decimal_to_fr(&coin.coin.value);
        let asset = [az, az];
        let app_id = Fr::from(0u64);
        let expected = generate_commitment(nullifier, value, secret, owner_pub, asset, app_id);
        assert_eq!(coin.coin.commitment, fr_to_decimal(&expected));
    }

    #[test]
    fn test_generate_coin() {
        let az = Fr::from(0u64);
        let coin = generate_coin(&COIN_VALUE.to_string(), az, az, "0").unwrap();
        assert!(!coin.coin.value.is_empty());
        assert!(!coin.coin.nullifier.is_empty());
        assert!(!coin.coin.secret.is_empty());
        assert!(!coin.coin.commitment.is_empty());
        assert!(coin.commitment_hex.starts_with("0x"));
        assert_eq!(coin.precommitement_hex.len(), 64);
    }

    #[test]
    fn test_eighteen_decimal_value_survives_without_js_number() {
        let az = Fr::from(0u64);
        let amount = "1000000000000000001";
        let coin = generate_coin(amount, az, az, "0").unwrap();
        assert_eq!(coin.coin.value, amount);
    }

    #[test]
    fn v1_precommitment_cannot_open_a_v2_escrow_commitment() {
        let secret = Fr::from(401u64);
        let nullifier = Fr::from(301u64);
        let value = Fr::from(100u64);
        let asset = [Fr::from(1u64), Fr::from(1u64)];
        let application_id = Fr::from(101u64);
        let owner_pub = OwnerPub::from_field_elements(Fr::from(11u64), Fr::from(13u64), Fr::from(17u64));
        let owner_key_hash = poseidon_hash_2(owner_pub.x, owner_pub.y);
        let v1_precommitment = poseidon_hash_2(secret, owner_key_hash);
        let v2_registered = commitment_and_precommitment(
            nullifier,
            value,
            secret,
            owner_pub,
            asset,
            application_id,
            Fr::from(0u64),
        );
        let v2_escrow = commitment_and_precommitment(
            nullifier,
            value,
            secret,
            owner_pub,
            asset,
            application_id,
            Fr::from(1u64),
        );
        assert_ne!(
            v1_precommitment, v2_escrow.1,
            "old 2-ary precommitment must not equal a V2 escrow opening"
        );
        assert_ne!(
            v2_registered.0, v2_escrow.0,
            "spending an escrow leaf as registered must not reproduce the committed leaf"
        );
        assert_ne!(
            v2_registered.1, v2_escrow.1,
            "registered mode-0 opening must not match escrow mode-1 precommitment"
        );
    }

    #[test]
    fn test_build_withdraw_merkle_witness() {
        let az = Fr::from(0u64);
        let coin = generate_coin(&COIN_VALUE.to_string(), az, az, "0").unwrap();
        // On-chain tree appends two commitments per transact; witness builder expects pairs.
        let other = generate_coin(&(COIN_VALUE + 1).to_string(), az, az, "0").unwrap();
        let state = StateFile {
            commitments: vec![coin.coin.commitment.clone(), other.coin.commitment.clone()],
            ..StateFile::default()
        };
        let result = build_withdraw_merkle_witness(&coin.coin, &state);
        assert!(result.is_ok());
        let w = result.unwrap();
        assert_eq!(w.state_index, "0");
        assert_eq!(w.state_siblings.len(), TREE_DEPTH as usize);
        assert_eq!(w.withdrawn_value, w.value);
        assert_eq!(w.value, coin.coin.value);
        let tree = lean_imt_from_state(&state).unwrap();
        let snapshot = tree.export_snapshot();
        let from_snapshot = build_withdraw_merkle_witness(
            &coin.coin,
            &StateFile {
                commitments: snapshot.leaves,
                nodes: Some(snapshot.nodes),
                root: Some(snapshot.root),
                depth: Some(snapshot.depth),
            },
        )
        .unwrap();
        assert_eq!(from_snapshot.state_root, w.state_root);
        assert_eq!(from_snapshot.state_siblings, w.state_siblings);
        assert_eq!(from_snapshot.state_index, w.state_index);
    }

    #[test]
    fn test_commitment_not_found() {
        let az = Fr::from(0u64);
        let coin = generate_coin(&COIN_VALUE.to_string(), az, az, "0").unwrap();
        let state = StateFile {
            commitments: vec!["999".to_string()],
            ..StateFile::default()
        };
        let result = build_withdraw_merkle_witness(&coin.coin, &state);
        assert!(result.is_err());
    }

    #[test]
    fn test_commitment_wide_poseidon() {
        let n = Fr::from(7u64);
        let v = Fr::from(8u64);
        let s = Fr::from(9u64);
        let a0 = Fr::from(3u64);
        let a1 = Fr::from(4u64);
        let app_id = Fr::from(0u64);
        let owner_pub = OwnerPub::from_field_elements(Fr::from(10u64), Fr::from(11u64), Fr::from(17u64));
        let owner_mode = Fr::from(0u64);
        let expected = commitment_chain(v, s, n, owner_pub, owner_mode, [a0, a1], app_id);
        assert_eq!(
            generate_commitment(n, v, s, owner_pub, [a0, a1], app_id),
            expected
        );
    }

    #[test]
    fn the_commitment_binds_the_nullifier_key() {
        let [one, two] = [17u64, 18].map(|nk_commit| {
            let owner = OwnerPub::from_field_elements(
                Fr::from(11u64),
                Fr::from(13u64),
                Fr::from(nk_commit),
            );
            let n = Fr::from(1u64);
            generate_commitment(n, n, n, owner, [n, n], n)
        });
        assert_ne!(one, two);
    }

    #[test]
    fn scalars_outside_the_subgroup_are_rejected() {
        let check = |scalar: BigUint| {
            require_scalar_babyjub_range(&parse_scalar_hex(&format!("{scalar:064x}")).unwrap())
        };
        assert!(check(babyjub_subgroup_order() - 1u32).is_ok());
        assert!(check(babyjub_subgroup_order()).is_err());
        assert!(check(BigUint::zero()).is_err());
    }
}
