// Real proofs of a shared account: the circuit publishes what the client planned, the payee and the members read their money, and the
// change is spent. Needs `main_shared` artifacts: ZK_ARTIFACT_BASE_URL=<dir> node test/shared-account/proof.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import {
  decodeCiphertextBlob, decryptNoteAuditSlot, decryptOutputNoteEvent, PrivacyPoolSDK, SHARED_ACCOUNT_ZK_NONCE, DEFAULT_ZK_CIRCUITS,
} from '../../dist/index.node.mjs';
import { ASSET, accept, approveChange, deposit, device, land, look, payout, people, plan, prepare, purse, s, sign, sum, world } from './world.mjs';

const artifacts = process.env.ZK_ARTIFACT_BASE_URL;
assert.ok(artifacts, 'set ZK_ARTIFACT_BASE_URL to a directory with main_shared artifacts');
const snarkjs = createRequire(new URL('../../../soroban-privacy-pools/package.json', import.meta.url))('snarkjs');
const vk = JSON.parse(readFileSync(join(artifacts, 'main_shared_verification_key.json'), 'utf8'));
const sdk = await PrivacyPoolSDK.init({ zkCircuits: DEFAULT_ZK_CIRCUITS, zkConfigNonce: SHARED_ACCOUNT_ZK_NONCE, zkArtifactBaseUrl: artifacts });

const [anna, boris, vera, gleb] = people;
const hex32 = (value) => BigInt(value).toString(16).padStart(64, '0');
const point = (b) => [b.subarray(0, 32), b.subarray(32, 64)].map((v) => BigInt(`0x${v.toString('hex')}`).toString());
async function verified({ proof_hex, signals }) {
  const p = Buffer.from(proof_hex.replace(/^0x/, ''), 'hex');
  const [b0, b1] = [point(p.subarray(64, 128)), point(p.subarray(128, 192))];
  const proof = {
    protocol: 'groth16', curve: 'bn128', pi_a: [...point(p.subarray(0, 64)), '1'],
    pi_b: [[b0[1], b0[0]], [b1[1], b1[0]], ['1', '0']], pi_c: [...point(p.subarray(192, 256)), '1'],
  };
  return snarkjs.groth16.verify(vk, signals.map(String), proof);
}
async function send(w, by, request, approvals, notes) {
  const started = performance.now();
  const result = await sdk.proveSharedOperation(plan(w, by, request, approvals, notes));
  console.log(`proof in ${Math.round(performance.now() - started)} ms`);
  assert.ok(await verified(result));
  accept(w, result.signals);
  return result;
}
/** Output `slot` as an ordinary client reads it from the events of the pool. */
const read = (result, scalar, slot) => decryptOutputNoteEvent({
  recipientScalarHex: hex32(scalar),
  commitmentHashHex: hex32(result.signals[4 + slot]),
  createdEphemeralKey: [hex32(result.signals[8 + 2 * slot]), hex32(result.signals[9 + 2 * slot])],
  ciphertext: limbs(result).slice(104 + 7 * slot, 111 + 7 * slot),
  tag: hex32(result.signals[26 + slot]),
});
const limbs = (result) => decodeCiphertextBlob(Buffer.from(result.ciphertext_hex.replace(/^0x/, ''), 'hex'));

const w = world(anna, boris, vera);
deposit(w, 1000);
const shopKey = 31337n;
const escrow = { nonce: 9n, to: [5n, 6n] };
const first = s.createRequest({
  payouts: [payout(30, s.escrowOwner(escrow), { escrow }), payout(300, s.ownerOf(shopKey))],
  withdrawal: { value: 70n, asset: ASSET, to: [3n, 4n] },
});
const paid = await send(w, device(w, vera), first, sign(w, first, [anna, boris]));
assert.equal(limbs(paid).length, 8 * 13 + 4 * 7);

// The payee has an ordinary address and an ordinary client.
const got = await read(paid, shopKey, 3);
assert.deepEqual([got.value, got.assetHi, got.assetLo], ['300', ...ASSET.map(String)]);
await assert.rejects(read(paid, shopKey, 0));
// The auditor holds the audit key and sees the owner of every output.
const slot = async (at) => (await decryptNoteAuditSlot({
  auditPublicKey: paid.signals.slice(16, 18).map(String),
  auditEphemeralScalar: '4242',
  ciphertext: limbs(paid).slice(13 * at, 13 * at + 13),
  tag: hex32(paid.signals[18 + at]),
  slotIndex: at,
  ecdhShared: (scalar, x, y) => sdk.ecdhSharedKey(scalar, x, y),
})).plaintext;
const auditor = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(slot));
assert.equal(auditor[0][1], '1000');
assert.deepEqual(auditor[2].slice(6, 8), w.account.address.pub.map(String));
assert.deepEqual(auditor[7].slice(6, 8), s.ownerOf(shopKey).pub.map(String));
assert.deepEqual(auditor.slice(4).map((fields) => fields[1]), ['30', '600', '0', '300']);

// Vera is replaced. The change is the money of the next team, whoever sent the operation.
const { full, joined } = prepare(w, device(w, anna), [anna, boris, gleb]);
const before = look(w, device(w, anna)).record;
await send(w, device(w, anna), full, approveChange(w, full, [anna, vera]), []);
land(w, full, joined, before);
assert.equal(sum(purse(w, device(w, gleb))), 600n);
const rest = s.createRequest({ payouts: [payout(600, s.ownerOf(shopKey))] });
await send(w, device(w, gleb), rest, sign(w, rest, [boris, gleb]));
assert.equal(sum(purse(w, device(w, anna))), 0n);

// A client that plans one thing and proves another is stopped before anything is sent.
deposit(w, 50);
const small = s.createRequest({ payouts: [payout(50)] });
const spoiled = plan(w, device(w, gleb), small, sign(w, small, [boris, gleb]));
spoiled.expected.commitments[1] += 1n;
await assert.rejects(sdk.proveSharedOperation(spoiled), /proof is for another operation/);
console.log('shared account proofs: ok');
process.exit(0);
