import assert from 'node:assert/strict';
import { hash, Keypair, StrKey } from '@stellar/stellar-sdk';
import {
  swapCancelMessage,
  swapConsentMessage,
  swapPackageHash,
  swapPassageId,
  swapRoleNumber,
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
const passage = { fillId, relayer, role: 'maker', leg: maker };
const digest = (message) => Buffer.from(hash(message)).toString('hex');

// Known-answer vectors asserted by `signed_messages_match_the_sdk` in the pool tests.
const actual = {
  makerPackage: swapPackageHash(maker).toString('hex'),
  makerConsent: digest(swapConsentMessage(at, fillId, 'maker', maker)),
  takerConsent: digest(swapConsentMessage(at, fillId, 'taker', taker)),
  cancel: digest(swapCancelMessage(at, fillId)),
  makerPassage: swapPassageId(at, passage),
  takerPassage: swapPassageId(at, { ...passage, role: 'taker', leg: taker }),
};
assert.deepEqual(actual, {
  makerPackage: '2cd46fbb13d66a1b2ff6a6aefe91e20cea4a26c4e0cd466a68f17122016c6aa8',
  makerConsent: 'd8b627a92f6494f3445e102ec277242ce29ea3fa8273a2f1d920e26b30fd32b2',
  takerConsent: 'bb8f9f5536428cc8ce2ddaa54f1345d2a5febae3bc6545dd8a555894a726a2fc',
  cancel: '0836216ba0bc112a2aac80245f1c08aa2ce0955f8a531a326f3e8d99055b1804',
  makerPassage: '6debd94e6b20f6a23e926cc8129fba6b3cac5dd46f23f2262299311106fd631c',
  takerPassage: '88cf8f3fd564e2b8aaeda0fbad847a2b3d3a24a75bae27764f467bb9e814fecc',
});

// Every bound value moves the passage ID, so an approval serves one role of one submission.
const ids = [
  swapPassageId(at, passage),
  swapPassageId({ ...at, networkPassphrase: 'other' }, passage),
  swapPassageId({ ...at, poolContract: contract(8) }, passage),
  swapPassageId(at, { ...passage, fillId: fillId + 1n }),
  swapPassageId(at, { ...passage, relayer: contract(5) }),
  swapPassageId(at, { ...passage, role: 'taker' }),
  ...['proof', 'signals', 'ciphertext'].map((part) =>
    swapPassageId(at, {
      ...passage,
      leg: { ...maker, [part]: Buffer.alloc(maker[part].length, 0x55) },
    })),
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

// `cancel_swap` takes the number of the role whose key signed.
assert.deepEqual([swapRoleNumber('maker'), swapRoleNumber('taker')], [1, 2]);
assert.throws(() => swapRoleNumber('Maker'), /maker or taker/);
assert.throws(() => swapPassageId(at, { ...passage, role: undefined }), /maker or taker/);

console.log('swap-settlement: ok');
