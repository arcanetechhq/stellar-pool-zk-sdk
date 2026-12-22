// Proves both legs of the reference trade and checks what each party and the pool get from them.
// Needs `main_swap` artifacts: ZK_ARTIFACT_BASE_URL=<dir> node test/swap-leg.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { StrKey } from '@stellar/stellar-sdk';
import {
  commitSwapFill,
  decryptOutputNoteEvent,
  PrivacyPoolSDK,
  randomFrDecimal253,
  stellarContractAddressToAssetFrDecimals,
  SWAP_LEG_NONCE,
  SWAP_LEG_ZK_CIRCUITS,
  swapOwnerCommitment,
  withdrawObjectFromMerkleWitness,
} from '../dist/index.node.mjs';

const artifacts = process.env.ZK_ARTIFACT_BASE_URL;
assert.ok(artifacts, 'set ZK_ARTIFACT_BASE_URL to a directory with main_swap artifacts');
const snarkjs = createRequire(new URL('../../soroban-privacy-pools/package.json', import.meta.url))('snarkjs');
const vk = JSON.parse(readFileSync(join(artifacts, 'main_swap_verification_key.json'), 'utf8'));

const contract = (byte) => StrKey.encodeContract(Buffer.alloc(32, byte));
const units = (amount) => BigInt(amount) * 10_000_000n;
const APPLICATION_ID = '101';
const [USDC, EURC] = [contract(1), contract(2)];

const sdk = await PrivacyPoolSDK.init({
  zkCircuits: SWAP_LEG_ZK_CIRCUITS,
  zkConfigNonce: SWAP_LEG_NONCE,
  zkArtifactBaseUrl: artifacts,
});
const hex32 = (value) => BigInt(value).toString(16).padStart(64, '0');
const wallet = (scalar) => {
  const point = sdk.ecdhEphemeralPublicKeyFromScalarHex(hex32(scalar));
  return { scalar, point, nkCommit: sdk.nullifierKeyCommitmentFromSpendScalarDecimal(scalar) };
};
const alice = wallet('11');
const bob = wallet('7');
const audit = wallet('12345');
const noteAuditPublicKey = [audit.point.x, audit.point.y].map((v) => BigInt(`0x${v}`).toString());

const deposit = (owner, asset, amount) =>
  sdk.generateCoinForDepositWithOwnerPubHex(
    hex32(randomFrDecimal253()),
    { ...owner.point, nkCommit: owner.nkCommit },
    units(amount),
    ...stellarContractAddressToAssetFrDecimals(asset),
    APPLICATION_ID,
  ).coin;
const coins = [deposit(alice, USDC, 125), deposit(bob, EURC, 70), deposit(bob, EURC, 50), deposit(alice, USDC, 7)];
const state = { commitments: coins.map((coin) => coin.commitment) };

const at = { networkPassphrase: 'Test SDF Network ; September 2015', poolContract: contract(9), sessionId: 7n };
const party = async (owner, role, salt, sellAsset, sellAmount, sessionPublicKeyHex) => ({
  ownerCommitment: await swapOwnerCommitment(
    at, { x: BigInt(`0x${owner.point.x}`), y: BigInt(`0x${owner.point.y}`) }, role, salt,
  ),
  sellAsset, sellAmount, sessionPublicKeyHex, disclosesIdentity: false,
});
const fill = {
  ...at,
  salt: 1003n,
  expirationLedger: 1_000_000,
  maker: await party(alice, 'maker', 1001n, USDC, units(100), 'a1'.repeat(32)),
  taker: await party(bob, 'taker', 1002n, EURC, units(120), 'b2'.repeat(32)),
};
const legInput = (owner, role, ownerSalt, spent) => {
  const witnesses = spent.map((coin) => sdk.buildWithdrawMerkleWitness(coin, state));
  return {
    fill, role, ownerSalt, privKeyScalar: owner.scalar,
    notes: witnesses.map((w) => withdrawObjectFromMerkleWitness(w, owner.point, APPLICATION_ID, owner.scalar)),
    stateRoot: witnesses[0].stateRoot, applicationId: APPLICATION_ID, noteAuditPublicKey,
  };
};

const fields = (bytes) => {
  const buffer = Buffer.from(bytes);
  const count = buffer.readUInt32BE(0);
  assert.equal(buffer.length, 4 + 32 * count);
  return Array.from({ length: count }, (_, i) => buffer.subarray(4 + 32 * i, 36 + 32 * i).toString('hex'));
};
const g1 = (b) => [b.subarray(0, 32), b.subarray(32, 64)].map((v) => BigInt(`0x${v.toString('hex')}`).toString());
/** Checks the proof the way the pool does: with the four signals it adds itself. */
async function poolAccepts({ leg, fillId }, role) {
  const p = Buffer.from(leg.proof);
  const [b0, b1] = [g1(p.subarray(64, 128)), g1(p.subarray(128, 192))];
  const proof = {
    protocol: 'groth16', curve: 'bn128',
    pi_a: [...g1(p.subarray(0, 64)), '1'],
    pi_b: [[b0[1], b0[0]], [b1[1], b1[0]], ['1', '0']],
    pi_c: [...g1(p.subarray(192, 256)), '1'],
  };
  const signals = [...fields(leg.signals).map((v) => BigInt(`0x${v}`).toString()),
    String(role), fillId.toString(), ...noteAuditPublicKey];
  return snarkjs.groth16.verify(vk, signals, proof);
}
/** The two output notes as their owner reads them from the package. */
async function openNotes(owner, { leg }) {
  const signals = fields(leg.signals);
  const ciphertext = fields(leg.ciphertext);
  return Promise.all([0, 1].map((slot) =>
    decryptOutputNoteEvent({
      recipientScalarHex: hex32(owner.scalar),
      commitmentHashHex: signals[2 + slot],
      createdEphemeralKey: [signals[4 + 2 * slot], signals[5 + 2 * slot]],
      ciphertext: ciphertext.slice(52 + 7 * slot, 59 + 7 * slot),
      tag: signals[14 + slot],
    })));
}

const makerLeg = await sdk.proveSwapLeg(legInput(alice, 'maker', 1001n, [coins[0]]));
const takerLeg = await sdk.proveSwapLeg(legInput(bob, 'taker', 1002n, [coins[1], coins[2]]));
const { fillId } = await commitSwapFill(fill);
assert.equal(makerLeg.fillId, fillId);
assert.equal(takerLeg.fillId, fillId);
assert.ok(await poolAccepts(makerLeg, 1));
assert.ok(await poolAccepts(takerLeg, 2));
assert.ok(!(await poolAccepts(makerLeg, 2)), 'a leg is valid for its own role only');
assert.ok(!(await poolAccepts({ ...makerLeg, fillId: fillId + 1n }, 1)));

const values = async (owner, leg) => (await openNotes(owner, leg)).map((note) => BigInt(note.value));
assert.deepEqual(await values(alice, makerLeg), [units(120), units(25)]);
assert.deepEqual(await values(bob, takerLeg), [units(100), 0n]);
await assert.rejects(openNotes(bob, makerLeg), 'the counterparty cannot read the other leg');
// The spent notes are the ones the pool will consume.
assert.equal(`0x${fields(makerLeg.leg.signals)[0]}`, sdk.calculateNullifierHash('11', '0'));

await assert.rejects(sdk.proveSwapLeg(legInput(alice, 'maker', 1n, [coins[0]])), /owner key and salt/);
await assert.rejects(sdk.proveSwapLeg(legInput(alice, 'maker', 1001n, [coins[3]])), /do not cover/);
await assert.rejects(sdk.proveSwapLeg(legInput(alice, 'maker', 1001n, [coins[1]])), /another asset/);
console.log('swap-leg: ok');
process.exit(0);
