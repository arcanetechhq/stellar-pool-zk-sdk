import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { StrKey } from '@stellar/stellar-sdk';
import { buildPoseidon } from 'circomlibjs';
import * as wasm from '../pkg/client_sdk_wasm.js';
import {
  assertSwapFillOwner,
  BN254_SCALAR_MOD,
  commitSwapFill,
  planSwapLeg,
  randomSwapSalt,
  randomSwapSessionId,
  swapOwnerCommitment,
} from '../dist/index.mjs';

const contract = (byte) => StrKey.encodeContract(Buffer.alloc(32, byte));
const units = (amount) => BigInt(amount) * 10_000_000n;

const USDC = contract(1);
const EURC = contract(2);
// BabyJubJub keys of spend scalars 11 and 7, and Ed25519 keys of seeds a1.. and b2..: the same
// trade is proved by the swap-leg circuit tests and settled by the pool tests.
const ALICE = {
  x: 21605515851820432880964235241069234202284600780825340516808373216881770219365n,
  y: 18856460861531942120859708048677603751294231190189224157283439874962410808705n,
};
const BOB = {
  x: 20092560661213339045022877747484245238324772779820628739268223482659246842641n,
  y: 12112450042127193446189577552007703839818242727902437791835414514847797088033n,
};
const context = {
  networkPassphrase: 'Test SDF Network ; September 2015',
  poolContract: contract(9),
  sessionId: 7n,
};
const ALICE_SALT = 1001n;
const BOB_SALT = 1002n;

// Reference trade: Alice sells 100 USDC for Bob's 90 EURC.
const fill = {
  ...context,
  maker: {
    ownerCommitment: await swapOwnerCommitment(context, ALICE, 'maker', ALICE_SALT),
    sellAsset: USDC,
    sellAmount: units(100),
    sessionPublicKeyHex: 'bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205a5',
    disclosesIdentity: false,
  },
  taker: {
    ownerCommitment: await swapOwnerCommitment(context, BOB, 'taker', BOB_SALT),
    sellAsset: EURC,
    sellAmount: units(90),
    sessionPublicKeyHex: '55154f42065ea5a1bea05463826be2684eb92df92c100027aabaae57ca554207',
    disclosesIdentity: false,
  },
  salt: 1003n,
  expirationLedger: 1_000_000,
};
const withParty = (role, change) => ({ ...fill, [role]: { ...fill[role], ...change } });

const committed = await commitSwapFill(fill);
// Known-answer vector shared with the circuit and pool tests in the contracts repository.
assert.equal(fill.maker.ownerCommitment, 1956433383060311992062412694034461868085524954795356726991790773983918702963n);
assert.equal(fill.taker.ownerCommitment, 13277987794864061293026516892916340255418398324570994022277911059983391268429n);
assert.deepEqual(committed, {
  fillId: 17413737173362244353751241094170640918748899123545942497115197617078734096965n,
  termsCommitment: 946199660986830518975082943034385620916666436484673643644642471015707752924n,
  sessionKeysCommitment: 6212953247714732807272385553547424262746531131797221232529699849977556022041n,
  disclosurePolicy: 0n,
});
assert.deepEqual(await commitSwapFill(structuredClone(fill)), committed, 'reproofs share one Fill ID');

// Every bound field moves the Fill ID, and no two single-field changes collide.
const variants = {
  network: { ...fill, networkPassphrase: 'Public Global Stellar Network ; September 2015' },
  pool: { ...fill, poolContract: contract(8) },
  makerOwner: withParty('maker', { ownerCommitment: await swapOwnerCommitment(context, ALICE, 'maker', 5n) }),
  takerOwner: withParty('taker', { ownerCommitment: await swapOwnerCommitment(context, BOB, 'taker', 5n) }),
  makerAsset: withParty('maker', { sellAsset: contract(3) }),
  takerAsset: withParty('taker', { sellAsset: contract(3) }),
  makerAmount: withParty('maker', { sellAmount: units(100) + 1n }),
  takerAmount: withParty('taker', { sellAmount: units(90) - 1n }),
  makerSessionKey: withParty('maker', { sessionPublicKeyHex: 'a2'.repeat(32) }),
  takerSessionKey: withParty('taker', { sessionPublicKeyHex: 'b3'.repeat(32) }),
  makerDisclosure: withParty('maker', { disclosesIdentity: true }),
  takerDisclosure: withParty('taker', { disclosesIdentity: true }),
  swappedRoles: { ...fill, maker: fill.taker, taker: fill.maker },
  session: { ...fill, sessionId: 8n },
  salt: { ...fill, salt: 1004n },
  expiry: { ...fill, expirationLedger: 1_000_001 },
};
const ids = new Set([committed.fillId]);
for (const [name, variant] of Object.entries(variants)) {
  const { fillId } = await commitSwapFill(variant);
  assert.ok(!ids.has(fillId), `${name} must change the Fill ID`);
  ids.add(fillId);
}

// Owner commitments: own key, role and salt open; anything else does not.
await assertSwapFillOwner(fill, 'maker', ALICE, ALICE_SALT);
await assertSwapFillOwner(fill, 'taker', BOB, BOB_SALT);
const doesNotOpen = /does not open to this wallet/;
await assert.rejects(assertSwapFillOwner(fill, 'maker', ALICE, BOB_SALT), doesNotOpen);
await assert.rejects(assertSwapFillOwner(fill, 'maker', BOB, ALICE_SALT), doesNotOpen);
await assert.rejects(assertSwapFillOwner(fill, 'taker', ALICE, ALICE_SALT), doesNotOpen);

// The commitment itself is bound to one network, pool and session.
for (const moved of [{ networkPassphrase: 'other' }, { poolContract: contract(8) }, { sessionId: 8n }]) {
  await assert.rejects(assertSwapFillOwner({ ...fill, ...moved }, 'maker', ALICE, ALICE_SALT), doesNotOpen);
}

// Malformed and non-canonical terms never get a Fill ID.
const invalid = {
  'sell the same asset': withParty('taker', { sellAsset: USDC }),
  'same owner commitment': withParty('taker', { ownerCommitment: fill.maker.ownerCommitment }),
  'same session key': withParty('taker', { sessionPublicKeyHex: fill.maker.sessionPublicKeyHex }),
  'maker asset is not a contract': withParty('maker', { sellAsset: 'USDC' }),
  'pool is not a contract': { ...fill, poolContract: StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 9)) },
  'taker amount is out of range': withParty('taker', { sellAmount: 0n }),
  'maker amount is out of range': withParty('maker', { sellAmount: 1n << 127n }),
  'salt is not a non-zero field': { ...fill, salt: fill.salt + BN254_SCALAR_MOD },
  'maker owner commitment is not': withParty('maker', {
    ownerCommitment: fill.maker.ownerCommitment + BN254_SCALAR_MOD,
  }),
  'session public key is not': withParty('maker', { sessionPublicKeyHex: 'A1'.repeat(32) }),
  'session id is out of range': { ...fill, sessionId: 1n << 128n },
  'expiration ledger is out of range': { ...fill, expirationLedger: 2 ** 32 },
  'network passphrase is empty': { ...fill, networkPassphrase: '' },
};
for (const [message, variant] of Object.entries(invalid)) {
  await assert.rejects(commitSwapFill(variant), new RegExp(message), message);
}

// Alice 125 USDC -> 25 USDC + 90 EURC. Bob 120 EURC -> 30 EURC + 100 USDC.
assert.deepEqual(planSwapLeg(fill, 'maker', [units(125)]), {
  receiveAsset: EURC,
  receiveAmount: units(90),
  changeAsset: USDC,
  changeAmount: units(25),
});
assert.deepEqual(planSwapLeg(fill, 'taker', [units(70), units(50)]), {
  receiveAsset: USDC,
  receiveAmount: units(100),
  changeAsset: EURC,
  changeAmount: units(30),
});
assert.equal(planSwapLeg(fill, 'maker', [units(100)]).changeAmount, 0n);
assert.throws(() => planSwapLeg(fill, 'maker', [units(99)]), /do not cover/);
assert.throws(() => planSwapLeg(fill, 'maker', []), /1 to 2 input notes/);
assert.throws(() => planSwapLeg(fill, 'maker', [units(50), units(50), units(25)]), /1 to 2 input notes/);

assert.notEqual(randomSwapSalt(), randomSwapSalt());
const sessionId = randomSwapSessionId();
assert.ok(sessionId > 0n && sessionId < 1n << 128n);

// The JS Poseidon here must equal the Rust one that builds note commitments:
// recompute the note commitment chain in JS and compare with the crate.
wasm.initSync({ module: await readFile(new URL('../pkg/client_sdk_wasm_bg.wasm', import.meta.url)) });
const poseidon = await buildPoseidon();
const p3 = (...inputs) => BigInt(poseidon.F.toString(poseidon(inputs)));
const DOM_COMMITMENT_V4 = 1_346_582_068n;
const crateChain = BigInt(wasm.commitmentChainHex('1', '2', '3', '4', '5', '0', '6', '7', '8'));
const expected = [[3n, 4n], [5n, 0n], [6n, 7n], [8n, 0n]].reduce(
  (link, pair) => p3(link, ...pair),
  p3(DOM_COMMITMENT_V4, 1n, 2n),
);
assert.equal(crateChain, expected);

console.log(`swap-fill: ok fillId=${committed.fillId.toString(16)}`);
