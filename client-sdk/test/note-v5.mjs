// V5 note format against values computed by the real circuits.
// Regenerate the fixture with scripts/generate-note-v5-fixture.mjs when the circuits change.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BABYJUB_SUBGROUP_ORDER,
  buildTransactionWitnessInput,
  decryptNoteAuditSlot,
  decryptOutputNoteEvent,
  derivedEscrowKey,
  encryptTransactionCiphertextBlob,
  generateRandomScalarHex32,
  nkCommitFromSpendScalar,
  scalarHexToFrDecimal,
  standardBindingLayout,
} from '../dist/index.node.mjs';
import * as wasm from '../pkg/client_sdk_wasm.js';
import {
  ESCROW_RECIPIENT,
  RECIPIENT_SCALAR,
  SPENDER_SCALAR,
  buildScenarios,
  scalarHex,
} from '../scripts/note-v5-scenarios.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
wasm.initSync({ module: readFileSync(join(root, 'pkg/client_sdk_wasm_bg.wasm')) });
const fixture = JSON.parse(
  readFileSync(join(root, 'test/fixtures/note-v5-known-answer.json'), 'utf8'),
);
const layout = standardBindingLayout();
const ecdhShared = (priv, x, y) => wasm.ecdhSharedKey(priv, x, y);
const toHex = (decimal) => BigInt(decimal).toString(16).padStart(64, '0');
const escrow = {
  nonce: BigInt(fixture.escrowNonce),
  key: await derivedEscrowKey(BigInt(fixture.escrowNonce), ...ESCROW_RECIPIENT.map(BigInt)),
};

// Slots without fresh randomness must be rebuilt exactly, so a changed witness builder is noticed.
const deterministic = [
  'stateRoot', 'publicDeposits', 'publicWithdrawals', 'publicDepositedAssets',
  'publicWithdrawnAssets', 'publicWithdrawalAccumulators', 'exitPayload', 'withdrawnValues',
  'withdrawnAccumulators', 'depositedAccumulators', 'outputInclusionMasks', 'withdrawnEscrowNonces',
  'depositedEscrowNonces', 'stateIndex', 'stateSiblings',
];
const rebuilt = buildScenarios(wasm, escrow);
assert.equal(rebuilt.length, fixture.scenarios.length);

let realInputs = 0;
let openedOutputs = 0;
for (const [position, { name, witness, circuit }] of fixture.scenarios.entries()) {
  for (const field of deterministic) {
    assert.deepEqual(rebuilt[position].witness[field], witness[field], `${name}: ${field}`);
  }

  const encrypted = await encryptTransactionCiphertextBlob({ witness, layout, ecdhShared });
  const openSlot = async (slotIndex) =>
    (
      await decryptNoteAuditSlot({
        auditPublicKey: witness.noteAuditPublicKey,
        auditEphemeralScalar: witness.auditEphemeralScalar,
        ciphertext: encrypted.auditCiphertexts[slotIndex].map(toHex),
        tag: toHex(circuit.auditTags[slotIndex]),
        slotIndex,
        ecdhShared,
      })
    ).plaintext;

  for (const [slot, value] of witness.withdrawnValues.entries()) {
    const plaintext = await openSlot(slot);
    const isEmpty = value === '0' ? 1n : 0n;
    assert.equal(plaintext.length, 13);
    assert.equal(BigInt(plaintext[0]), isEmpty + 2n * BigInt(witness.stateIndex[slot]));
    assert.equal(plaintext[5], circuit.nullifierHashes[slot], `${name}: audited nullifier ${slot}`);
    if (value !== '0') {
      realInputs += 1;
      assert.equal(
        BigInt(wasm.calculateNullifierHash(witness.privKeyScalars[slot], witness.stateIndex[slot])),
        BigInt(circuit.nullifierHashes[slot]),
      );
    }
  }

  for (const [output, value] of witness.depositedValues.entries()) {
    const plaintext = await openSlot(layout.nIns + output);
    assert.equal(plaintext[0], value === '0' ? '1' : '0');
    assert.equal(plaintext[5], witness.depositedNullifiers[output]);
    if (value === '0') {
      continue;
    }
    const escrowOutput = witness.depositedEscrowNonces[output] !== '0';
    const scalar = escrowOutput
      ? escrow.key.scalarHex
      : [SPENDER_SCALAR, RECIPIENT_SCALAR]
          .map(scalarHex)
          .find((hex) => {
            const point = wasm.ecdhEphemeralPublicKeyFromScalarHex(hex);
            return BigInt(`0x${point.x}`) === BigInt(witness.depositedRecipientPublicKeys[output][0]);
          });
    const note = await decryptOutputNoteEvent({
      recipientScalarHex: scalar,
      commitmentHashHex: toHex(circuit.commitmentHashes[output]),
      createdEphemeralKey: circuit.createdEphemeralKeys.slice(output * 2, output * 2 + 2).map(toHex),
      ciphertext: encrypted.outputNoteCiphertexts[output].map(toHex),
      tag: toHex(circuit.outputNoteTags[output]),
      ownerMode: escrowOutput ? 1n : 0n,
    });
    assert.equal(note.value, value);
    assert.equal(note.accumulator, '0');
    openedOutputs += 1;
  }
}
assert.equal(realInputs, 4);
assert.equal(openedOutputs, 5);

// A payment that commits to the wrong nullifier key cannot be spent. The recipient must notice it.
const transfer = structuredClone(fixture.scenarios[1]);
const badNkCommit = await nkCommitFromSpendScalar('12');
const badCommitment = wasm.commitmentChainHex(
  transfer.witness.depositedValues[0],
  wasm.poseidon1Decimal(transfer.witness.depositedEphemeralKeyScalars[0]),
  transfer.witness.depositedNullifiers[0],
  ...transfer.witness.depositedRecipientPublicKeys[0],
  '0',
  badNkCommit,
  ...transfer.witness.depositedAssets[0],
  transfer.witness.outputApplicationIds[0],
);
const { outputNoteCiphertexts } = await encryptTransactionCiphertextBlob({
  witness: transfer.witness,
  layout,
  ecdhShared,
});
await assert.rejects(
  decryptOutputNoteEvent({
    recipientScalarHex: scalarHex(RECIPIENT_SCALAR),
    commitmentHashHex: badCommitment,
    createdEphemeralKey: transfer.circuit.createdEphemeralKeys.slice(0, 2).map(toHex),
    ciphertext: outputNoteCiphertexts[0].map(toHex),
    tag: toHex(transfer.circuit.outputNoteTags[0]),
  }),
  /commitment checksum mismatch/,
);

// The builder refuses an output whose nkCommit is missing.
for (const nkCommit of [undefined, '', '0', '0x11']) {
  assert.throws(
    () =>
      buildTransactionWitnessInput(
        { stateRoot: '0', withdrawAddressHi: '0', withdrawAddressLo: '0', privKeyScalar: '11' },
        {
          publicWithdrawnAssets: [],
          publicDepositedAssets: [['1', '1']],
          publicDeposits: ['1'],
          publicWithdrawals: [],
        },
        [],
        [{
          value: '1',
          nullifier: '2',
          ephemeralKeyScalar: '3',
          asset: ['1', '1'],
          applicationId: '101',
          recipientPublicKeys: transfer.witness.depositedRecipientPublicKeys[0],
          nkCommit,
        }],
        { applicationId: '101', noteAuditPublicKey: ['0', '1'], auditEphemeralScalar: '5' },
        wasm,
      ),
    /nkCommit is required/,
  );
}

// Circuits accept only canonical BabyJub scalars.
for (let draw = 0; draw < 64; draw += 1) {
  const scalar = BigInt(`0x${generateRandomScalarHex32()}`);
  assert.ok(scalar > 0n && scalar < BABYJUB_SUBGROUP_ORDER);
}
assert.throws(() => scalarHexToFrDecimal(toHex(BABYJUB_SUBGROUP_ORDER)), /below the subgroup order/);
assert.throws(() => scalarHexToFrDecimal('00'), /nonzero/);

console.log(`note-v5: ok inputs=${realInputs} outputs=${openedOutputs}`);
