import {
  commitSwapFill,
  packExpiryAndDisclosure,
  swapContextHash,
  swapOwnerCommitment,
  swapRoleNumber,
  type SwapFill,
  type SwapRole,
} from "./swap-fill";
import type { SwapLegPackage } from "./swap-settlement";
import type { AuditPublicKey } from "./transaction-audit";
import {
  BN254_SCALAR_MOD,
  coordHexToDecimal,
  randomFrDecimal,
  randomFrDecimal253,
  stellarContractAddressToAssetFrDecimals,
  TRANSACTION_TREE_DEPTH,
  type TransactionWitnessInput,
  type WasmEcdhPointFns,
  type WithdrawObject,
} from "./withdrawal-transaction-input";
import {
  BundledZkCircuit,
  type BundledZkCircuitConfig,
} from "./zk-layout";

/** Witness of `circuits/swap_leg.circom` in the contracts repository. */

const NOTES_PER_LEG = 2;
/** Role, Fill ID and the audit key: the pool appends them itself. */
const POOL_SIGNALS = 4;
const FIELD_BYTES = 32;
const COUNT_BYTES = 4;

export const SWAP_LEG_NONCE = 0n;

/** Pass as `zkCircuits` with `zkConfigNonce: SWAP_LEG_NONCE`. A leg has no public slots. */
export const SWAP_LEG_ZK_CIRCUITS: Record<string, BundledZkCircuitConfig> = {
  [SWAP_LEG_NONCE.toString()]: {
    nIns: NOTES_PER_LEG,
    nOuts: NOTES_PER_LEG,
    publicNInputs: 0,
    publicNOutputs: 0,
    circuit: BundledZkCircuit.SwapLeg,
  },
};

export interface SwapLegInput {
  fill: SwapFill;
  role: SwapRole;
  /** Opens this party's `ownerCommitment`. */
  ownerSalt: bigint;
  /** Decimal spend scalar of the notes. The received note and the change return to it. */
  privKeyScalar: string;
  /** One or two notes of the sold asset, from `withdrawObjectFromMerkleWitness`. */
  notes: WithdrawObject[];
  /** Decimal root that every note's path leads to. */
  stateRoot: string;
  applicationId: string;
  /** The audit key in the pool's swap configuration. */
  noteAuditPublicKey: AuditPublicKey;
}

export interface SwapLegProof {
  leg: SwapLegPackage;
  fillId: bigint;
}

function pair<T>(make: (slot: number) => T): [T, T] {
  return [make(0), make(1)];
}

function requireNotes(
  { notes }: SwapLegInput,
  asset: [string, string],
  sellAmount: bigint,
): bigint {
  if (notes.length === 0 || notes.length > NOTES_PER_LEG) {
    throw new Error(`swap leg: expected 1 to ${NOTES_PER_LEG} notes`);
  }
  if (notes.some((note) => note.asset[0] !== asset[0] || note.asset[1] !== asset[1])) {
    throw new Error("swap leg: a note holds another asset than the one sold");
  }
  const total = notes.reduce((sum, note) => sum + BigInt(note.value), 0n);
  if (total < sellAmount) {
    throw new Error("swap leg: the notes do not cover the sold amount");
  }
  return total - sellAmount;
}

export async function buildSwapLegWitness(
  input: SwapLegInput,
  wasm: WasmEcdhPointFns,
): Promise<{
  circuit: { fillId: string } & Record<string, unknown>;
  /** The same notes in the `Transaction` shape, for the ciphertexts. */
  notes: TransactionWitnessInput;
}> {
  const { fill, role, privKeyScalar, noteAuditPublicKey } = input;
  const [own, other] =
    role === "maker" ? [fill.maker, fill.taker] : [fill.taker, fill.maker];
  const committed = await commitSwapFill(fill);
  const point = wasm.ecdhEphemeralPublicKeyFromScalarHex(
    BigInt(privKeyScalar).toString(16).padStart(2 * FIELD_BYTES, "0"),
  );
  const ownerPub: [string, string] = [
    coordHexToDecimal(point.x),
    coordHexToDecimal(point.y),
  ];
  const owner = { x: BigInt(ownerPub[0]), y: BigInt(ownerPub[1]) };
  if (
    (await swapOwnerCommitment(fill, owner, role, input.ownerSalt)) !==
    own.ownerCommitment
  ) {
    throw new Error("swap leg: the Fill does not commit to this owner key and salt");
  }
  const sold = stellarContractAddressToAssetFrDecimals(own.sellAsset);
  const bought = stellarContractAddressToAssetFrDecimals(other.sellAsset);
  const change = requireNotes(input, sold, own.sellAmount);
  const nkCommit = wasm.nkCommitDecimal(privKeyScalar);

  const spent = pair((slot) => input.notes[slot]);
  const zeroPath = Array<string>(TRANSACTION_TREE_DEPTH).fill("0");
  const inputs = {
    withdrawnValues: spent.map((note) => note?.value ?? "0"),
    withdrawnNullifiers: spent.map((note) => note?.nullifier ?? "0"),
    withdrawnSecrets: spent.map((note) => note?.secret ?? "0"),
    inputApplicationIds: spent.map((note) => note?.applicationId ?? "0"),
    withdrawnNkCommits: spent.map(() => nkCommit),
    paddingRandoms: pair(() => randomFrDecimal()),
    stateSiblings: spent.map((note) => note?.stateSiblings ?? zeroPath),
    stateIndex: spent.map((note) => note?.stateIndex ?? "0"),
    depositedNullifiers: pair(() => randomFrDecimal()),
    outputApplicationIds: pair(() => input.applicationId),
    depositedEphemeralKeyScalars: pair(() => randomFrDecimal253()),
    auditEphemeralScalar: randomFrDecimal253(),
    noteAuditPublicKey,
    stateRoot: input.stateRoot,
  };
  const zeros = pair(() => "0");
  const noRecipient = pair(() => ["0", "0"] as [string, string]);

  return {
    circuit: {
      ...inputs,
      fillId: committed.fillId.toString(),
      unusedPublicFields: Array<string>(6).fill("0"),
      role: swapRoleNumber(role).toString(),
      context: (await swapContextHash(fill)).toString(),
      sessionId: fill.sessionId.toString(),
      termsSalt: fill.salt.toString(),
      ownerCommitments: [
        fill.maker.ownerCommitment.toString(),
        fill.taker.ownerCommitment.toString(),
      ],
      sellAssets: [
        stellarContractAddressToAssetFrDecimals(fill.maker.sellAsset),
        stellarContractAddressToAssetFrDecimals(fill.taker.sellAsset),
      ],
      sellAmounts: [
        fill.maker.sellAmount.toString(),
        fill.taker.sellAmount.toString(),
      ],
      expiryAndDisclosure: packExpiryAndDisclosure(
        fill.expirationLedger,
        committed.disclosurePolicy,
      ).toString(),
      sessionKeysCommitment: committed.sessionKeysCommitment.toString(),
      ownerSalt: input.ownerSalt.toString(),
      ownerPub,
      privKeyScalar,
      changeValue: change.toString(),
    },
    notes: {
      ...inputs,
      withdrawAddressHi: "0",
      withdrawAddressLo: "0",
      escrowRecipientHi: "0",
      escrowRecipientLo: "0",
      sweepOutputOwnerPubX: "0",
      sweepOutputOwnerPubY: "0",
      privKeyScalars: pair(() => privKeyScalar),
      ownerPubs: pair(() => ownerPub),
      withdrawnAssets: pair(() => sold),
      withdrawnEscrowNonces: zeros,
      inputRecipientStellar: noRecipient,
      depositedValues: [other.sellAmount.toString(), change.toString()],
      depositedAssets: [bought, sold],
      depositedRecipientPublicKeys: pair(() => ownerPub),
      depositedNkCommits: pair(() => nkCommit),
      depositedEscrowNonces: zeros,
      outputRecipientStellar: noRecipient,
      publicWithdrawnAssets: [],
      publicDepositedAssets: [],
      publicDeposits: [],
      publicWithdrawals: [],
    },
  };
}

/** Drops the signals that the pool appends, after checking the proof is for this Fill. */
export function swapLegSignals(publicHex: string, fillId: string): Uint8Array {
  const all = Buffer.from(publicHex.replace(/^0x/, ""), "hex");
  const count = all.readUInt32BE(0) - POOL_SIGNALS;
  const end = COUNT_BYTES + count * FIELD_BYTES;
  const provedFill = all.subarray(end + FIELD_BYTES, end + 2 * FIELD_BYTES);
  if (BigInt(`0x${provedFill.toString("hex")}`) !== BigInt(fillId) % BN254_SCALAR_MOD) {
    throw new Error("swap leg: the proof is for another Fill");
  }
  const signals = Buffer.from(all.subarray(0, end));
  signals.writeUInt32BE(count, 0);
  return signals;
}
