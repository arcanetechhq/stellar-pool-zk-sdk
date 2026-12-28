import { buildBabyjub, buildMimc7, buildPoseidon } from "circomlibjs";
import type {
  DepositObject,
  TransactionWitnessInput,
} from "./withdrawal-transaction-input.js";
import type { EcdhSharedKeyFn } from "./shared-secret.js";
import {
  DOM_ENC,
  DOM_AUDIT_TAG,
  DOM_OUTPUT_NOTE_TAG,
  DOM_PADDING,
} from "./domain-separators.js";
import { encodeTransactionCiphertextBlob } from "./ciphertext-blob.js";
import type { ZkLayoutParams } from "./zk-layout.js";
import { loadWasm } from "./wasm.js";

export const NOTE_OUTPUT_LEN = 6;
export const NOTE_AUDIT_LEN = 13;
export const STREAM_DOMAIN = 1n;
export const FR_SIZE = 32;

const FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const ONE = 1n;
const ZERO = 0n;
const BABYJUB_SCALAR_BITS = 253n;
const SCALAR_253_MASK = (ONE << BABYJUB_SCALAR_BITS) - ONE;

type Field = {
  e(value: bigint | number | string): unknown;
  toString(value: unknown): string;
};

type BabyJub = Awaited<ReturnType<typeof buildBabyjub>>;
type Mimc7 = Awaited<ReturnType<typeof buildMimc7>>;
type Poseidon = Awaited<ReturnType<typeof buildPoseidon>>;

type CryptoPrimitives = {
  babyJub: BabyJub;
  mimc7: Mimc7;
  poseidon: Poseidon;
};

export type OutputNotePlaintext = {
  value: string;
  assetHi: string;
  assetLo: string;
  nullifier: string;
  secret: string;
  applicationId: string;
};

export type OutputNoteEncryption = {
  ciphertext: [string, string, string, string, string, string];
  tag: string;
};

export type DecryptedOutputNote = OutputNotePlaintext & {
  /** Seventh limb, `0` for a six-limb note. */
  accumulator: string;
  commitmentHex: string;
  commitmentMatches: boolean;
};

export type OutputNoteEventInput = {
  recipientScalarHex: string;
  commitmentHashHex?: string;
  createdEphemeralKey: readonly [string, string];
  ciphertext: readonly string[];
  tag?: string;
  ownerMode?: bigint;
};

let primitivesPromise: Promise<CryptoPrimitives> | undefined;

function primitives(): Promise<CryptoPrimitives> {
  primitivesPromise ??= Promise.all([
    buildBabyjub(),
    buildMimc7(),
    buildPoseidon(),
  ]).then(([babyJub, mimc7, poseidon]) => ({ babyJub, mimc7, poseidon }));
  return primitivesPromise;
}

function normalizeHex(value: string): string {
  return value
    .trim()
    .replace(/^0x/i, "")
    .padStart(FR_SIZE * 2, "0");
}

function bigintFromHex(value: string): bigint {
  return BigInt(`0x${normalizeHex(value)}`);
}

function bigintFromDecimal(value: string): bigint {
  const parsed = BigInt(value);
  return parsed % FR_MODULUS;
}

function bigintToFrHex(value: bigint): string {
  let v = moduleFr(value);
  const buf = Buffer.alloc(FR_SIZE);
  for (let index = FR_SIZE - 1; index >= 0; index -= 1) {
    buf[index] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf.toString("hex");
}

function frDecimalToHex(value: string): string {
  return bigintToFrHex(bigintFromDecimal(value));
}

function frDecimalFromBigint(value: bigint): string {
  const reduced =
    value >= ZERO ? value % FR_MODULUS : (value % FR_MODULUS) + FR_MODULUS;
  return reduced.toString(10);
}

function fieldBigint(field: Field, value: unknown): bigint {
  return BigInt(field.toString(value));
}

function moduleFr(value: bigint): bigint {
  const reduced = value % FR_MODULUS;
  return reduced >= ZERO ? reduced : reduced + FR_MODULUS;
}

function mimcHash(parameters: {
  mimc7: Mimc7;
  message: bigint;
  key: bigint;
}): bigint {
  return fieldBigint(
    parameters.mimc7.F,
    parameters.mimc7.hash(
      parameters.mimc7.F.e(parameters.message),
      parameters.mimc7.F.e(parameters.key),
    ),
  );
}

function poseidonHash(poseidon: Poseidon, inputs: readonly bigint[]): bigint {
  return fieldBigint(
    poseidon.F,
    poseidon(inputs.map((input) => poseidon.F.e(input))),
  );
}

function deriveEncCipherKey(poseidon: Poseidon, sharedX: bigint): bigint {
  return poseidonHash(poseidon, [DOM_ENC, sharedX]);
}

function sharedKeyFromDepositor(parameters: {
  babyJub: BabyJub;
  ecdhShared: EcdhSharedKeyFn;
  ephemeralKeyScalarDecimal: string;
  recipientPublicKey: readonly [string, string];
}): readonly [bigint, bigint] {
  const scalarHex = frDecimalToHex(parameters.ephemeralKeyScalarDecimal);
  const shared = parameters.ecdhShared(
    scalarHex,
    frDecimalToHex(parameters.recipientPublicKey[0]),
    frDecimalToHex(parameters.recipientPublicKey[1]),
  );
  return [bigintFromHex(shared.x), bigintFromHex(shared.y)];
}

function sharedKeyFromRecipient(parameters: {
  babyJub: BabyJub;
  recipientScalarHex: string;
  ephemeralPublicKey: readonly [string, string];
}): readonly [bigint, bigint] {
  const { babyJub, recipientScalarHex, ephemeralPublicKey } = parameters;
  const point: [unknown, unknown] = [
    babyJub.F.e(bigintFromHex(ephemeralPublicKey[0])),
    babyJub.F.e(bigintFromHex(ephemeralPublicKey[1])),
  ];
  if (!babyJub.inCurve(point)) {
    throw new Error("Created ephemeral public key is not on BabyJubJub curve");
  }
  const product = babyJub.mulPointEscalar(
    point,
    bigintFromHex(recipientScalarHex) & SCALAR_253_MASK,
  );
  return [
    fieldBigint(babyJub.F, product[0]),
    fieldBigint(babyJub.F, product[1]),
  ];
}

export function poseidonMacTag(parameters: {
  poseidon: Poseidon;
  domain: bigint;
  key: bigint;
  nonce: bigint;
  message: readonly bigint[];
}): bigint {
  return poseidonHash(parameters.poseidon, [
    parameters.domain,
    parameters.key,
    parameters.nonce,
    ...parameters.message,
  ]);
}

function outputNoteTag(parameters: {
  poseidon: Poseidon;
  key: bigint;
  nonce: bigint;
  plaintext: readonly bigint[];
}): bigint {
  return poseidonMacTag({
    poseidon: parameters.poseidon,
    domain: DOM_OUTPUT_NOTE_TAG,
    key: parameters.key,
    nonce: parameters.nonce,
    message: parameters.plaintext,
  });
}

function keystreamForOutputNoteField(parameters: {
  poseidon: Poseidon;
  nonce: bigint;
  fieldIndex: number;
}): bigint {
  return poseidonHash(parameters.poseidon, [
    parameters.nonce,
    STREAM_DOMAIN,
    BigInt(parameters.fieldIndex),
  ]);
}

function keystreamForAuditSlotField(parameters: {
  poseidon: Poseidon;
  nonce: bigint;
  slotIndex: bigint;
  fieldIndex: number;
}): bigint {
  return poseidonHash(parameters.poseidon, [
    parameters.nonce,
    STREAM_DOMAIN,
    parameters.slotIndex,
    BigInt(parameters.fieldIndex),
  ]);
}

function encryptFields(parameters: {
  mimc7: Mimc7;
  poseidon: Poseidon;
  key: bigint;
  nonce: bigint;
  plaintext: readonly bigint[];
}): bigint[] {
  return parameters.plaintext.map((field, index) => {
    const keystream = mimcHash({
      mimc7: parameters.mimc7,
      message: keystreamForOutputNoteField({
        poseidon: parameters.poseidon,
        nonce: parameters.nonce,
        fieldIndex: index,
      }),
      key: parameters.key,
    });
    return moduleFr(field + keystream);
  });
}

function decryptFields(parameters: {
  mimc7: Mimc7;
  poseidon: Poseidon;
  key: bigint;
  nonce: bigint;
  ciphertext: readonly string[];
}): bigint[] {
  return parameters.ciphertext.map((field, index) => {
    const keystream = mimcHash({
      mimc7: parameters.mimc7,
      message: keystreamForOutputNoteField({
        poseidon: parameters.poseidon,
        nonce: parameters.nonce,
        fieldIndex: index,
      }),
      key: parameters.key,
    });
    return moduleFr(bigintFromHex(field) - keystream);
  });
}

function encryptAuditSlotFields(parameters: {
  mimc7: Mimc7;
  poseidon: Poseidon;
  key: bigint;
  nonce: bigint;
  slotIndex: bigint;
  plaintext: readonly bigint[];
}): bigint[] {
  return parameters.plaintext.map((field, index) => {
    const keystream = mimcHash({
      mimc7: parameters.mimc7,
      message: keystreamForAuditSlotField({
        poseidon: parameters.poseidon,
        nonce: parameters.nonce,
        slotIndex: parameters.slotIndex,
        fieldIndex: index,
      }),
      key: parameters.key,
    });
    return moduleFr(field + keystream);
  });
}

function decryptAuditSlotFields(parameters: {
  mimc7: Mimc7;
  poseidon: Poseidon;
  key: bigint;
  nonce: bigint;
  slotIndex: bigint;
  ciphertext: readonly string[];
}): bigint[] {
  return parameters.ciphertext.map((field, index) => {
    const keystream = mimcHash({
      mimc7: parameters.mimc7,
      message: keystreamForAuditSlotField({
        poseidon: parameters.poseidon,
        nonce: parameters.nonce,
        slotIndex: parameters.slotIndex,
        fieldIndex: index,
      }),
      key: parameters.key,
    });
    return moduleFr(bigintFromHex(field) - keystream);
  });
}

function plaintextLimbsForNote(parameters: {
  plaintext: OutputNotePlaintext;
  accumulator: string;
  noteOutputLen: number;
}): bigint[] {
  const limbs = plaintextBigints(parameters.plaintext);
  if (parameters.noteOutputLen > limbs.length) {
    limbs.push(bigintFromDecimal(parameters.accumulator));
  }
  return limbs;
}

function plaintextBigints(plaintext: OutputNotePlaintext): bigint[] {
  return [
    bigintFromDecimal(plaintext.value),
    bigintFromDecimal(plaintext.assetHi),
    bigintFromDecimal(plaintext.assetLo),
    bigintFromDecimal(plaintext.nullifier),
    bigintFromDecimal(plaintext.secret),
    bigintFromDecimal(plaintext.applicationId),
  ];
}

function plaintextFromBigints(fields: readonly bigint[]): OutputNotePlaintext {
  return {
    value: frDecimalFromBigint(fields[0] ?? ZERO),
    assetHi: frDecimalFromBigint(fields[1] ?? ZERO),
    assetLo: frDecimalFromBigint(fields[2] ?? ZERO),
    nullifier: frDecimalFromBigint(fields[3] ?? ZERO),
    secret: frDecimalFromBigint(fields[4] ?? ZERO),
    applicationId: frDecimalFromBigint(fields[5] ?? ZERO),
  };
}

export async function secretFromDepositEphemeralScalarDecimal(
  ephemeralKeyScalarDecimal: string,
): Promise<string> {
  const { poseidon } = await primitives();
  const secret = poseidonHash(poseidon, [
    bigintFromDecimal(ephemeralKeyScalarDecimal),
  ]);
  return frDecimalFromBigint(secret);
}

export async function encryptOutputNoteForDeposit(parameters: {
  /** `nkCommit` stays out of the ciphertext: the recipient derives it from the spend scalar. */
  deposit: Omit<DepositObject, "nkCommit">;
  ecdhShared: EcdhSharedKeyFn;
  noteOutputLen?: number;
}): Promise<OutputNoteEncryption> {
  const { babyJub, mimc7, poseidon } = await primitives();
  const secret = await secretFromDepositEphemeralScalarDecimal(
    parameters.deposit.ephemeralKeyScalar,
  );
  const plaintext: OutputNotePlaintext = {
    value: parameters.deposit.value,
    assetHi: parameters.deposit.asset[0],
    assetLo: parameters.deposit.asset[1],
    nullifier: parameters.deposit.nullifier,
    secret,
    applicationId: parameters.deposit.applicationId,
  };
  const [sharedX, sharedY] = sharedKeyFromDepositor({
    babyJub,
    ecdhShared: parameters.ecdhShared,
    ephemeralKeyScalarDecimal: parameters.deposit.ephemeralKeyScalar,
    recipientPublicKey: parameters.deposit.recipientPublicKeys,
  });
  const key = deriveEncCipherKey(poseidon, sharedX);
  const nonce = sharedY;
  const message = plaintextLimbsForNote({
    plaintext,
    accumulator: parameters.deposit.accumulator ?? "0",
    noteOutputLen: parameters.noteOutputLen ?? NOTE_OUTPUT_LEN,
  });
  const ciphertext = encryptFields({
    mimc7,
    poseidon,
    key,
    nonce,
    plaintext: message,
  });
  const tag = outputNoteTag({ poseidon, key, nonce, plaintext: message });
  return {
    ciphertext: ciphertext.map((field) =>
      frDecimalFromBigint(field),
    ) as OutputNoteEncryption["ciphertext"],
    tag: frDecimalFromBigint(tag),
  };
}

export async function buildOutputNoteEncryptionPublicInputs(parameters: {
  deposits: [DepositObject, DepositObject];
  ecdhShared: EcdhSharedKeyFn;
}): Promise<{
  outputNoteCiphertexts: [
    OutputNoteEncryption["ciphertext"],
    OutputNoteEncryption["ciphertext"],
  ];
  outputNoteTags: [string, string];
}> {
  const enc0 = await encryptOutputNoteForDeposit({
    deposit: parameters.deposits[0],
    ecdhShared: parameters.ecdhShared,
  });
  const enc1 = await encryptOutputNoteForDeposit({
    deposit: parameters.deposits[1],
    ecdhShared: parameters.ecdhShared,
  });
  return {
    outputNoteCiphertexts: [enc0.ciphertext, enc1.ciphertext],
    outputNoteTags: [enc0.tag, enc1.tag],
  };
}

function ownerPubFromRecipientScalar(
  babyJub: BabyJub,
  recipientScalarHex: string,
): readonly [bigint, bigint] {
  const product = babyJub.mulPointEscalar(
    babyJub.Base8,
    bigintFromHex(recipientScalarHex) & SCALAR_253_MASK,
  );
  return [
    fieldBigint(babyJub.F, product[0]),
    fieldBigint(babyJub.F, product[1]),
  ];
}

async function commitmentHexFromPlaintextAndOwnerPub(parameters: {
  plaintext: OutputNotePlaintext;
  ownerPub: readonly [bigint, bigint];
  ownerMode: bigint;
  recipientScalarHex: string;
  accumulator: string;
}): Promise<string> {
  const wasm = await loadWasm();
  const scalar = bigintFromHex(parameters.recipientScalarHex) & SCALAR_253_MASK;
  const commitment = wasm.commitmentChainHexWithAccumulator(
    parameters.plaintext.value,
    parameters.plaintext.secret,
    parameters.plaintext.nullifier,
    parameters.ownerPub[0].toString(10),
    parameters.ownerPub[1].toString(10),
    parameters.ownerMode.toString(10),
    wasm.nkCommitDecimal(scalar.toString(10)) as string,
    parameters.plaintext.assetHi,
    parameters.plaintext.assetLo,
    parameters.plaintext.applicationId,
    parameters.accumulator,
  ) as string;
  return normalizeHex(commitment);
}

export async function commitmentHexFromNoteOpening(input: {
  value: string;
  secret: string;
  nullifier: string;
  assetHi: string;
  assetLo: string;
  applicationId: string;
  recipientScalarHex: string;
  ownerMode?: bigint;
}): Promise<string> {
  const { babyJub } = await primitives();
  return commitmentHexFromPlaintextAndOwnerPub({
    plaintext: {
      value: input.value,
      secret: input.secret,
      nullifier: input.nullifier,
      assetHi: input.assetHi,
      assetLo: input.assetLo,
      applicationId: input.applicationId,
    },
    ownerPub: ownerPubFromRecipientScalar(babyJub, input.recipientScalarHex),
    ownerMode: input.ownerMode ?? ZERO,
    recipientScalarHex: input.recipientScalarHex,
    accumulator: "0",
  });
}

export async function decryptOutputNoteEvent(
  input: OutputNoteEventInput,
): Promise<DecryptedOutputNote> {
  const { babyJub, mimc7, poseidon } = await primitives();
  const [sharedX, sharedY] = sharedKeyFromRecipient({
    babyJub,
    recipientScalarHex: input.recipientScalarHex,
    ephemeralPublicKey: input.createdEphemeralKey,
  });
  const key = deriveEncCipherKey(poseidon, sharedX);
  const nonce = sharedY;
  const decrypted = decryptFields({
    mimc7,
    poseidon,
    key,
    nonce,
    ciphertext: input.ciphertext,
  });
  const expectedTag = outputNoteTag({
    poseidon,
    key,
    nonce,
    plaintext: decrypted,
  });
  if (input.tag !== undefined && expectedTag !== bigintFromHex(input.tag)) {
    throw new Error("Output note tag verification failed");
  }
  const plaintext = plaintextFromBigints(decrypted);
  const accumulator = frDecimalFromBigint(decrypted[6] ?? ZERO);
  // Uses the recipient's own nkCommit: a note that commits to another one is unspendable and fails here.
  const commitmentHex = await commitmentHexFromPlaintextAndOwnerPub({
    plaintext,
    ownerPub: ownerPubFromRecipientScalar(babyJub, input.recipientScalarHex),
    ownerMode: input.ownerMode ?? 0n,
    recipientScalarHex: input.recipientScalarHex,
    accumulator,
  });
  const commitmentMatches =
    input.commitmentHashHex === undefined ||
    normalizeHex(input.commitmentHashHex) === commitmentHex;
  if (!commitmentMatches) {
    throw new Error("Output note commitment checksum mismatch");
  }
  return {
    ...plaintext,
    accumulator,
    commitmentHex,
    commitmentMatches,
  };
}

function ownerModeFromEscrowNonce(escrowNonce: string): bigint {
  return bigintFromDecimal(escrowNonce) === ZERO ? ZERO : ONE;
}

function emptyFlagFromValue(value: string): bigint {
  return bigintFromDecimal(value) === ZERO ? ONE : ZERO;
}

function precommitmentFromOpening(parameters: {
  poseidon: Poseidon;
  secret: bigint;
  ownerMode: bigint;
  ownerPub: readonly [bigint, bigint];
}): bigint {
  const ownerKeyHash = poseidonHash(parameters.poseidon, [
    parameters.ownerPub[0],
    parameters.ownerPub[1],
  ]);
  return poseidonHash(parameters.poseidon, [
    parameters.secret,
    parameters.ownerMode,
    ownerKeyHash,
  ]);
}

function deriveSharedAuditKey(parameters: {
  babyJub: BabyJub;
  poseidon: Poseidon;
  auditPublicKey: readonly [string, string];
  auditEphemeralScalar: string;
  ecdhShared: EcdhSharedKeyFn;
}): { key: bigint; nonce: bigint } {
  const [sharedX, sharedY] = sharedKeyFromDepositor({
    babyJub: parameters.babyJub,
    ecdhShared: parameters.ecdhShared,
    ephemeralKeyScalarDecimal: parameters.auditEphemeralScalar,
    recipientPublicKey: parameters.auditPublicKey,
  });
  return {
    key: deriveEncCipherKey(parameters.poseidon, sharedX),
    nonce: sharedY,
  };
}

export async function encryptNoteAuditSlot(parameters: {
  auditPublicKey: readonly [string, string];
  auditEphemeralScalar: string;
  plaintext: readonly string[];
  slotIndex: number;
  /** Length of a record that is not a circuit slot. Circuit slots always have {@link NOTE_AUDIT_LEN} limbs. */
  expectedLength?: number;
  ecdhShared: EcdhSharedKeyFn;
}): Promise<{ ciphertext: string[]; tag: string }> {
  const expectedLength = parameters.expectedLength ?? NOTE_AUDIT_LEN;
  if (
    parameters.plaintext.length !== expectedLength ||
    expectedLength === 0
  ) {
    throw new Error(
      `encryptNoteAuditSlot: expected ${String(expectedLength)} limbs`,
    );
  }
  if (!Number.isInteger(parameters.slotIndex) || parameters.slotIndex < 0) {
    throw new Error(
      "encryptNoteAuditSlot: slotIndex must be a non-negative integer",
    );
  }
  const { babyJub, mimc7, poseidon } = await primitives();
  const { key, nonce } = deriveSharedAuditKey({
    babyJub,
    poseidon,
    auditPublicKey: parameters.auditPublicKey,
    auditEphemeralScalar: parameters.auditEphemeralScalar,
    ecdhShared: parameters.ecdhShared,
  });
  const message = parameters.plaintext.map((field) => bigintFromDecimal(field));
  const ciphertext = encryptAuditSlotFields({
    mimc7,
    poseidon,
    key,
    nonce,
    plaintext: message,
    slotIndex: BigInt(parameters.slotIndex),
  });
  const tag = poseidonMacTag({
    poseidon,
    domain: DOM_AUDIT_TAG,
    key,
    nonce,
    message,
  });
  return {
    ciphertext: ciphertext.map((field) => frDecimalFromBigint(field)),
    tag: frDecimalFromBigint(tag),
  };
}

export async function decryptNoteAuditSlot(parameters: {
  auditPublicKey: readonly [string, string];
  auditEphemeralScalar: string;
  ciphertext: readonly string[];
  /** Omit when the tag is not known yet, then compare the returned one. */
  tag?: string;
  slotIndex: number;
  ecdhShared: EcdhSharedKeyFn;
}): Promise<{ plaintext: string[]; tag: string }> {
  if (parameters.ciphertext.length !== NOTE_AUDIT_LEN) {
    throw new Error(
      `decryptNoteAuditSlot: expected ${String(NOTE_AUDIT_LEN)} limbs`,
    );
  }
  if (!Number.isInteger(parameters.slotIndex) || parameters.slotIndex < 0) {
    throw new Error(
      "decryptNoteAuditSlot: slotIndex must be a non-negative integer",
    );
  }
  const { babyJub, mimc7, poseidon } = await primitives();
  const { key, nonce } = deriveSharedAuditKey({
    babyJub,
    poseidon,
    auditPublicKey: parameters.auditPublicKey,
    auditEphemeralScalar: parameters.auditEphemeralScalar,
    ecdhShared: parameters.ecdhShared,
  });
  const decrypted = decryptAuditSlotFields({
    mimc7,
    poseidon,
    key,
    nonce,
    ciphertext: parameters.ciphertext,
    slotIndex: BigInt(parameters.slotIndex),
  });
  const expectedTag = poseidonMacTag({
    poseidon,
    domain: DOM_AUDIT_TAG,
    key,
    nonce,
    message: decrypted,
  });
  if (
    parameters.tag !== undefined &&
    expectedTag !== bigintFromHex(parameters.tag)
  ) {
    throw new Error("Audit slot tag verification failed");
  }
  return {
    plaintext: decrypted.map((field) => frDecimalFromBigint(field)),
    tag: frDecimalFromBigint(expectedTag),
  };
}

/** Public `nullifierHashes[index]`: the leaf-bound hash, or the padding hash for a zero-value slot. */
async function nullifierHashForWithdraw(parameters: {
  poseidon: Poseidon;
  witness: TransactionWitnessInput;
  index: number;
}): Promise<bigint> {
  const { poseidon, witness, index } = parameters;
  if (emptyFlagFromValue(witness.withdrawnValues[index] ?? "0") === ONE) {
    return poseidonHash(poseidon, [
      DOM_PADDING,
      bigintFromDecimal(witness.paddingRandoms[index] ?? "0"),
      BigInt(index),
    ]);
  }
  const wasm = await loadWasm();
  return BigInt(
    wasm.calculateNullifierHash(
      witness.privKeyScalars[index] ?? "0",
      witness.stateIndex[index] ?? "0",
    ),
  );
}

/** Input slot. Limb 0 is `isEmpty + 2 * leafIndex`, limb 5 is the public nullifier hash. */
async function auditPlaintextForWithdraw(parameters: {
  poseidon: Poseidon;
  witness: TransactionWitnessInput;
  index: number;
}): Promise<string[]> {
  const value = parameters.witness.withdrawnValues[parameters.index] ?? "0";
  const ownerPub = parameters.witness.ownerPubs[parameters.index] ?? ["0", "0"];
  const escrowNonce =
    parameters.witness.withdrawnEscrowNonces[parameters.index] ?? "0";
  const secret = bigintFromDecimal(
    parameters.witness.withdrawnSecrets[parameters.index] ?? "0",
  );
  const ownerMode = ownerModeFromEscrowNonce(escrowNonce);
  const precommitment = precommitmentFromOpening({
    poseidon: parameters.poseidon,
    secret,
    ownerMode,
    ownerPub: [bigintFromDecimal(ownerPub[0]), bigintFromDecimal(ownerPub[1])],
  });
  const asset = parameters.witness.withdrawnAssets[parameters.index] ?? [
    "0",
    "0",
  ];
  const stellar = parameters.witness.inputRecipientStellar[
    parameters.index
  ] ?? ["0", "0"];
  const leafIndex = bigintFromDecimal(
    parameters.witness.stateIndex[parameters.index] ?? "0",
  );
  return [
    frDecimalFromBigint(emptyFlagFromValue(value) + 2n * leafIndex),
    value,
    asset[0],
    asset[1],
    frDecimalFromBigint(precommitment),
    frDecimalFromBigint(await nullifierHashForWithdraw(parameters)),
    ownerPub[0],
    ownerPub[1],
    parameters.witness.inputApplicationIds[parameters.index] ?? "0",
    stellar[0],
    stellar[1],
    escrowNonce,
    parameters.witness.withdrawnAccumulators?.[parameters.index] ?? "0",
  ];
}

/** Output slot. Limb 0 is `isEmpty`, limb 5 is the sender-chosen note nullifier. */
async function auditPlaintextForDeposit(parameters: {
  poseidon: Poseidon;
  witness: TransactionWitnessInput;
  index: number;
}): Promise<string[]> {
  const value = parameters.witness.depositedValues[parameters.index] ?? "0";
  const ownerPub = parameters.witness.depositedRecipientPublicKeys[
    parameters.index
  ] ?? ["0", "0"];
  const escrowNonce =
    parameters.witness.depositedEscrowNonces[parameters.index] ?? "0";
  const secret = poseidonHash(parameters.poseidon, [
    bigintFromDecimal(
      parameters.witness.depositedEphemeralKeyScalars[parameters.index] ?? "0",
    ),
  ]);
  const ownerMode = ownerModeFromEscrowNonce(escrowNonce);
  const precommitment = precommitmentFromOpening({
    poseidon: parameters.poseidon,
    secret,
    ownerMode,
    ownerPub: [bigintFromDecimal(ownerPub[0]), bigintFromDecimal(ownerPub[1])],
  });
  const asset = parameters.witness.depositedAssets[parameters.index] ?? [
    "0",
    "0",
  ];
  const stellar = parameters.witness.outputRecipientStellar[
    parameters.index
  ] ?? ["0", "0"];
  return [
    frDecimalFromBigint(emptyFlagFromValue(value)),
    value,
    asset[0],
    asset[1],
    frDecimalFromBigint(precommitment),
    parameters.witness.depositedNullifiers[parameters.index] ?? "0",
    ownerPub[0],
    ownerPub[1],
    parameters.witness.outputApplicationIds[parameters.index] ?? "0",
    stellar[0],
    stellar[1],
    escrowNonce,
    parameters.witness.depositedAccumulators?.[parameters.index] ?? "0",
  ];
}

export async function encryptTransactionCiphertextBlob(parameters: {
  witness: TransactionWitnessInput;
  layout: ZkLayoutParams;
  ecdhShared: EcdhSharedKeyFn;
}): Promise<{
  ciphertextHex: string;
  auditCiphertexts: string[][];
  outputNoteCiphertexts: string[][];
}> {
  const { poseidon } = await primitives();
  const nIns = parameters.witness.withdrawnValues.length;
  const nOuts = parameters.witness.depositedValues.length;
  const nAuditSlots = parameters.layout.nAuditSlots;
  const auditCiphertexts: string[][] = [];
  for (let slot = 0; slot < nAuditSlots; slot += 1) {
    const plaintext =
      slot < nIns
        ? await auditPlaintextForWithdraw({
            poseidon,
            witness: parameters.witness,
            index: slot,
          })
        : await auditPlaintextForDeposit({
            poseidon,
            witness: parameters.witness,
            index: slot - nIns,
          });
    const encrypted = await encryptNoteAuditSlot({
      auditPublicKey: parameters.witness.noteAuditPublicKey,
      auditEphemeralScalar: parameters.witness.auditEphemeralScalar,
      plaintext,
      slotIndex: slot,
      ecdhShared: parameters.ecdhShared,
    });
    auditCiphertexts.push(encrypted.ciphertext);
  }
  const outputNoteCiphertexts: string[][] = [];
  for (let index = 0; index < nOuts; index += 1) {
    const deposit: Omit<DepositObject, "nkCommit"> = {
      value: parameters.witness.depositedValues[index] ?? "0",
      nullifier: parameters.witness.depositedNullifiers[index] ?? "0",
      ephemeralKeyScalar:
        parameters.witness.depositedEphemeralKeyScalars[index] ?? "0",
      asset: parameters.witness.depositedAssets[index] ?? ["0", "0"],
      applicationId: parameters.witness.outputApplicationIds[index] ?? "0",
      recipientPublicKeys: parameters.witness.depositedRecipientPublicKeys[
        index
      ] ?? ["0", "0"],
    };
    const encrypted = await encryptOutputNoteForDeposit({
      deposit: {
        ...deposit,
        accumulator: parameters.witness.depositedAccumulators?.[index] ?? "0",
      },
      ecdhShared: parameters.ecdhShared,
      noteOutputLen: parameters.layout.noteOutputLen,
    });
    outputNoteCiphertexts.push([...encrypted.ciphertext]);
  }
  const blob = encodeTransactionCiphertextBlob({
    layout: parameters.layout,
    auditCiphertexts,
    outputNoteCiphertexts,
  });
  return {
    ciphertextHex: blob.toString("hex"),
    auditCiphertexts,
    outputNoteCiphertexts,
  };
}
