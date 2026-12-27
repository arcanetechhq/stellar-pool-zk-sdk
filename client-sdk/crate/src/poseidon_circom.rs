//! Circomlib `Poseidon(5)` (state width 6), matching `circomlibjs` `buildPoseidon`.

use ark_ff::{Field, PrimeField};
use taceo_ark_babyjubjub::Fq;

use crate::poseidon_circom_constants::{POSEIDON5_C, POSEIDON5_M};

const T: usize = 6;
const ROUNDS_F: usize = 8;
const ROUNDS_P: usize = 60;

fn fq_from_be(bytes: &[u8; 32]) -> Fq {
    Fq::from_be_bytes_mod_order(bytes)
}

fn pow5(value: Fq) -> Fq {
    let square = value.square();
    square.square() * value
}

/// Hash five field elements. Inputs are canonical big-endian `Fr` bytes.
pub(crate) fn poseidon5(inputs: &[Fq; 5]) -> Fq {
    let mut round_constants = [Fq::from(0u64); 408];
    for (index, bytes) in POSEIDON5_C.iter().enumerate() {
        round_constants[index] = fq_from_be(bytes);
    }
    let mut mds = [Fq::from(0u64); 36];
    for (index, bytes) in POSEIDON5_M.iter().enumerate() {
        mds[index] = fq_from_be(bytes);
    }

    let mut state = [Fq::from(0u64); T];
    state[1] = inputs[0];
    state[2] = inputs[1];
    state[3] = inputs[2];
    state[4] = inputs[3];
    state[5] = inputs[4];

    for round in 0..(ROUNDS_F + ROUNDS_P) {
        for index in 0..T {
            state[index] += round_constants[round * T + index];
        }
        let full = round < ROUNDS_F / 2 || round >= ROUNDS_F / 2 + ROUNDS_P;
        if full {
            for index in 0..T {
                state[index] = pow5(state[index]);
            }
        } else {
            state[0] = pow5(state[0]);
        }
        let mut mixed = [Fq::from(0u64); T];
        for row in 0..T {
            for column in 0..T {
                mixed[row] += mds[row * T + column] * state[column];
            }
        }
        state = mixed;
    }
    state[0]
}

pub(crate) fn fq_to_be(value: &Fq) -> [u8; 32] {
    crate::babyjub_ops::fq_to_be(value)
}

pub(crate) fn fq_from_u128(value: u128) -> Fq {
    let mut bytes = [0u8; 32];
    bytes[16..].copy_from_slice(&value.to_be_bytes());
    fq_from_be(&bytes)
}
