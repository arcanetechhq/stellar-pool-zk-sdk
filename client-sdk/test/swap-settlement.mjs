import assert from 'node:assert/strict';
import { hash, Keypair, StrKey } from '@stellar/stellar-sdk';
import {
  swapCancelMessage,
  swapConsentMessage,
  swapPackageHash,
  swapSettlementId,
} from '../dist/index.mjs';

const contract = (byte) => StrKey.encodeContract(Buffer.alloc(32, byte));
const at = { networkPassphrase: 'Test SDF Network ; September 2015', poolContract: contract(9) };
// The reference trade's Fill ID from swap-fill.mjs.
const fillId = 17413737173362244353751241094170640918748899123545942497115197617078734096965n;
const leg = (byte) => ({
  proof: Buffer.alloc(256, byte),
  signals: Buffer.alloc(740, byte + 1),
  ciphertext: Buffer.alloc(2116, byte + 2),
});
const maker = leg(0x10);
const taker = leg(0x20);
const relayer = StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 5));
const settlement = { fillId, relayer, maker, taker };
const digest = (message) => hash(message).toString('hex');

// Known-answer vectors asserted by `signed_messages_match_the_sdk` in the pool tests.
const actual = {
  makerPackage: swapPackageHash(maker).toString('hex'),
  makerConsent: digest(swapConsentMessage(at, fillId, 'maker', maker)),
  takerConsent: digest(swapConsentMessage(at, fillId, 'taker', taker)),
  cancel: digest(swapCancelMessage(at, fillId)),
  settlement: swapSettlementId(at, settlement),
};
assert.deepEqual(actual, {
  makerPackage: '2cd46fbb13d66a1b2ff6a6aefe91e20cea4a26c4e0cd466a68f17122016c6aa8',
  makerConsent: 'd8b627a92f6494f3445e102ec277242ce29ea3fa8273a2f1d920e26b30fd32b2',
  takerConsent: 'bb8f9f5536428cc8ce2ddaa54f1345d2a5febae3bc6545dd8a555894a726a2fc',
  cancel: '0836216ba0bc112a2aac80245f1c08aa2ce0955f8a531a326f3e8d99055b1804',
  settlement: '81d65ad8003a4bdd4cde85e62e3d74e03b197c4adf1aa5ac1684d1e90172c875',
});

// Every bound value moves the settlement ID.
const changed = (part, byte) => ({ ...maker, [part]: Buffer.alloc(maker[part].length, byte) });
const ids = [
  swapSettlementId(at, settlement),
  swapSettlementId({ ...at, networkPassphrase: 'other' }, settlement),
  swapSettlementId({ ...at, poolContract: contract(8) }, settlement),
  swapSettlementId(at, { ...settlement, fillId: fillId + 1n }),
  swapSettlementId(at, { ...settlement, relayer: contract(5) }),
  swapSettlementId(at, { ...settlement, maker: taker, taker: maker }),
  ...['proof', 'signals', 'ciphertext'].map((part) =>
    swapSettlementId(at, { ...settlement, maker: changed(part, 0x55) })),
];
assert.equal(new Set(ids).size, ids.length);

// A consent does not verify for the other role or another package.
const session = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0xa1));
const signature = session.sign(swapConsentMessage(at, fillId, 'maker', maker));
assert.ok(session.verify(swapConsentMessage(at, fillId, 'maker', maker), signature));
assert.ok(!session.verify(swapConsentMessage(at, fillId, 'taker', maker), signature));
assert.ok(!session.verify(swapConsentMessage(at, fillId, 'maker', taker), signature));

assert.throws(() => swapPackageHash({ ...maker, proof: Buffer.alloc(255) }), /256 bytes/);
assert.throws(() => swapCancelMessage(at, 0n), /non-zero field element/);

console.log('swap-settlement: ok');
