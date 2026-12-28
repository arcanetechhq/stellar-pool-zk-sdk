import { DOM_PADDING } from "../domain-separators";
import { encodeTransactionCiphertextBlob } from "../ciphertext-blob";
import type { ZkLayoutParams } from "../zk-layout";
import { BN254_SCALAR_MOD } from "../withdrawal-transaction-input";
import { encryptFields } from "./cipher";
import {
  AMOUNT,
  field,
  H,
  mod,
  pair,
  publicKey,
  randomScalar,
  samePoint,
  toBigInt,
  verify,
  type Pair,
  type Signature,
} from "./field";
import {
  changeMasks,
  derivedSecrets,
  markOf,
  NO_ASSET,
  noteLeaf,
  noteNullifier,
  precommitment,
  readNotes,
  recordOf,
  SIGNAL,
  stateLeaf,
  type Note,
  type NoteSecrets,
  type PlacedNote,
  type TeamRecord,
} from "./note";
import {
  approvalMessage,
  noteOfPayout,
  readRequest,
  type Payout,
  type SharedRequest,
} from "./request";
import { checkConfirmations } from "./team-change";
import {
  hasSecrets,
  MAX_SIGNERS,
  memberTree,
  membersRoot,
  readAccount,
  readTeam,
  refuseTeam,
  TEAM_PLACES,
  type OpenTeam,
  type SharedAccount,
} from "./team";

/** Inputs of `circuits/transaction_shared.circom` for one approved request. */

const MAX_NOTES = 2;
const TREE_DEPTH = 20;
const SIGNER_DEPTH = 4;
const NO_POINT: Pair = [0n, 0n];

/** The public tree of the pool at one moment. */
export interface PoolTree {
  root: bigint;
  /** The 20 siblings of a leaf. */
  siblings(index: number): readonly bigint[];
}
interface Output {
  note: Note;
  eph: bigint;
}
interface Slot extends Signature {
  enabled: bigint;
  index: number;
}
type Witness = Record<string, unknown>;

export interface SharedOperation {
  /** Circuit inputs as decimal strings. They hold secrets: never log or send them. */
  witness: Witness;
  /** What the proof must publish, compared before anything is sent. */
  expected: { nullifiers: bigint[]; commitments: bigint[] };
  /** Known before sending. The places in the pool are `at + 2` for the record and `at + 1` for the change. */
  next: Omit<TeamRecord, "index">;
  change: Note;
  payouts: readonly [Note, Note];
  /** Fields the auditor and the payees read, in the order of the ciphertext. */
  audit: bigint[][];
  notes: bigint[][];
  keys: { audit: Pair; auditEph: bigint; outputs: Output[] };
}

/** How much of each token comes back. The circuit has one place for change. */
function changeOf(notes: readonly PlacedNote[], request: SharedRequest): Pick<Note, "value" | "asset"> {
  const left = new Map<string, { asset: Pair; value: bigint }>();
  const add = (asset: Pair, value: bigint) => {
    const key = asset.join();
    left.set(key, { asset, value: (left.get(key)?.value ?? 0n) + value });
  };
  notes.forEach((note) => add(note.asset, note.value));
  [...request.payouts, request.withdrawal].forEach((out) => add(out.asset, -out.value));
  const rest = [...left.values()].filter(({ value }) => value !== 0n);
  if (rest.some(({ value }) => value < 0n)) {
    throw new Error("shared account: the notes do not cover the request");
  }
  if (rest.length > 1) {
    throw new Error("shared account: change in two tokens does not fit one operation");
  }
  return rest[0] ?? { value: 0n, asset: NO_ASSET };
}

/** Valid approvals of different members, in the order of the list, exactly as many as the rule needs. */
function quorum(
  team: OpenTeam,
  approvals: readonly Signature[],
  message: bigint,
): Slot[] {
  const slots = new Map<number, Slot>();
  for (const approval of approvals) {
    // Checked first: a damaged approval must not stop the good ones.
    if (!verify(approval, message)) continue;
    const index = team.pubs.findIndex((pub) => samePoint(pub, approval.pub));
    if (index >= 0) slots.set(index, { ...approval, enabled: 1n, index });
  }
  const needed = Number(team.threshold);
  if (slots.size < needed) {
    throw new Error(`shared account: ${slots.size} of ${needed} approvals`);
  }
  return [...slots.values()].slice(0, needed).sort((a, b) => a.index - b.index);
}

function signerInputs(team: OpenTeam, signers: readonly Slot[]): Witness {
  const rows = memberTree(team.pubs);
  const empty: Slot = {
    enabled: 0n,
    index: 0,
    pub: publicKey(1n),
    R8: [0n, 1n],
    S: 0n,
  };
  const slots = Array.from({ length: MAX_SIGNERS }, (_, i) => signers[i] ?? empty);
  return {
    signerEnabled: slots.map((s) => s.enabled),
    signerIndex: slots.map((s) => s.index),
    signerPub: slots.map((s) => s.pub),
    signerR8: slots.map((s) => s.R8),
    signerS: slots.map((s) => s.S),
    signerSiblings: slots.map((s) =>
      Array.from({ length: SIGNER_DEPTH }, (_, d) => rows[d]?.[(s.index >> d) ^ 1]),
    ),
  };
}

function outputInputs(outputs: readonly Output[]): Witness {
  const notes = outputs.map((o) => o.note);
  return {
    depositedValues: notes.map((n) => n.value),
    depositedNullifiers: notes.map((n) => n.nullifier),
    depositedAssets: notes.map((n) => n.asset),
    depositedEphemeralKeyScalars: outputs.map((o) => o.eph),
    depositedRecipientPublicKeys: notes.map((n) => n.pub),
    depositedNkCommits: notes.map((n) => n.nkCommit),
    depositedEscrowNonces: notes.map((n) => n.escrow?.nonce ?? 0n),
    outputRecipientStellar: notes.map((n) => n.escrow?.to ?? NO_ASSET),
    outputApplicationIds: notes.map((n) => n.app),
  };
}

function siblingsAt(tree: PoolTree, index: number): bigint[] {
  const path = tree.siblings(index).map((v) => field(v, "path in the pool"));
  if (path.length !== TREE_DEPTH) {
    throw new Error("shared account: bad path in the pool");
  }
  return path;
}

interface Money {
  spent: readonly (PlacedNote | undefined)[];
  paddings: bigint[];
  nullifiers: bigint[];
}

function moneyIn(account: SharedAccount, notes: readonly PlacedNote[]): Money {
  if (notes.length > MAX_NOTES || new Set(notes.map((n) => n.index)).size !== notes.length) {
    throw new Error("shared account: an operation spends at most two different notes");
  }
  const spent = Array.from({ length: MAX_NOTES }, (_, i) => notes[i]);
  const paddings = spent.map(() => randomScalar());
  const nullifiers = spent.map((note, i) =>
    note
      ? noteNullifier(account, note)
      : H(DOM_PADDING, paddings[i] as bigint, BigInt(i)),
  );
  return { spent, paddings, nullifiers };
}

function moneyInputs(tree: PoolTree, money: Money): Witness {
  const zeroPath = Array<bigint>(TREE_DEPTH).fill(0n);
  const { spent } = money;
  return {
    withdrawnValues: spent.map((n) => n?.value ?? 0n),
    withdrawnAssets: spent.map((n) => n?.asset ?? NO_ASSET),
    withdrawnNullifiers: spent.map((n) => n?.nullifier ?? 0n),
    withdrawnSecrets: spent.map((n) => n?.secret ?? 0n),
    inputApplicationIds: spent.map((n) => n?.app ?? 0n),
    ownerPubs: spent.map((n) => n?.pub ?? publicKey(1n)),
    stateIndex: spent.map((n) => n?.index ?? 0),
    stateSiblings: spent.map((n) => (n ? siblingsAt(tree, n.index) : zeroPath)),
    paddingRandoms: money.paddings,
  };
}

const emptyFlag = (value: bigint): bigint => (value === 0n ? 1n : 0n);

/** Eight audit slots of 13 fields: two notes, the account, the request, four outputs. */
function auditFields(
  account: SharedAccount,
  money: Money,
  nullifiers: readonly bigint[],
  outputs: readonly Output[],
): bigint[][] {
  const inputs = money.spent.map((n, i) => {
    const pub = n?.pub ?? publicKey(1n);
    const value = n?.value ?? 0n;
    return [
      emptyFlag(value) + 2n * BigInt(n?.index ?? 0),
      value,
      ...(n?.asset ?? NO_ASSET),
      precommitment({ secret: n?.secret ?? 0n, pub }),
      nullifiers[i] as bigint,
      ...pub,
      n?.app ?? 0n,
      ...[0n, 0n, 0n, 0n],
    ];
  });
  const [, , record, request] = nullifiers as [bigint, bigint, bigint, bigint];
  const zeros = (count: number) => Array<bigint>(count).fill(0n);
  return [
    ...inputs,
    [1n, ...zeros(3), account.id, record, ...account.address.pub, ...zeros(5)],
    [1n, ...zeros(4), request, ...zeros(7)],
    ...outputs.map(({ note, eph }) => [
      emptyFlag(note.value),
      note.value,
      ...note.asset,
      precommitment({ ...note, secret: H(eph) }),
      note.nullifier,
      ...note.pub,
      note.app,
      ...(note.escrow?.to ?? NO_ASSET),
      note.escrow?.nonce ?? 0n,
      0n,
    ]),
  ];
}

const strings = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(strings);
  return String(value);
};

/** Builds the inputs for one approved request. A team change without all confirmations is refused here, too. */
export function prepareOperation(input: {
  account: SharedAccount;
  /** The record in force, `null` before the first operation. */
  record: TeamRecord | null;
  request: SharedRequest;
  approvals: readonly Signature[];
  /** At most two notes of the account. */
  notes: readonly PlacedNote[];
  tree: PoolTree;
  /** The audit key of the pool for this circuit. */
  auditKey: Pair;
}): SharedOperation {
  const { record, tree } = input;
  const account = readAccount(input.account);
  const request = readRequest(input.request);
  const now = readTeam(record?.policy ?? account.genesis);
  const next = request.newTeam ? readTeam(request.newTeam) : now;
  if (!hasSecrets(now) || !hasSecrets(next)) {
    return refuseTeam("only somebody with the secrets of both teams can send the operation");
  }
  if (request.newTeam) {
    if (request.record !== recordOf(account, record)) {
      refuseTeam("it was signed for another record: prepare the change again");
    }
    checkConfirmations(account, request, now);
  }
  const signers = quorum(now, input.approvals, approvalMessage(account, request, now));
  const notes = readNotes(account, input.notes);
  const money = moneyIn(account, notes);
  const mark = markOf(account, request.id);
  const secrets = derivedSecrets(next.epochSecret, mark);
  const payout = (p: Payout, s: NoteSecrets): Output => ({ note: noteOfPayout(p, s), eph: s.eph });
  const first = payout(request.payouts[0], secrets.payouts[0]);
  const second = payout(request.payouts[1], secrets.payouts[1]);
  const back = {
    pub: next.viewPub,
    nkCommit: account.id,
    app: 0n,
    ...changeOf(notes, request),
  };
  const change: Output = { note: noteOfPayout({ ...back, to: back }, secrets), eph: secrets.eph };
  const recordEph = randomScalar();
  const recordNote: Note = {
    value: 0n,
    secret: H(recordEph),
    nullifier: 0n,
    pub: next.viewPub,
    nkCommit: 0n,
    asset: NO_ASSET,
    app: 0n,
  };
  const outputs = [first, change, { note: recordNote, eph: recordEph }, second];
  const masks = changeMasks(next.epochSecret, noteLeaf(change.note));
  const nullifiers = [...money.nullifiers, recordOf(account, record), mark];
  const auditEph = randomScalar();
  const auditKey = pair(input.auditKey, "audit key");
  const zeroPath = Array<bigint>(TREE_DEPTH).fill(0n);
  const witness = {
    ...moneyInputs(tree, money),
    ...outputInputs(outputs),
    ...signerInputs(now, signers),
    stateRoot: field(tree.root, "root of the pool"),
    withdrawAddressHi: request.withdrawal.to[0],
    withdrawAddressLo: request.withdrawal.to[1],
    publicWithdrawals: [request.withdrawal.value],
    publicWithdrawnAssets: [request.withdrawal.asset],
    escrowRecipientHi: 0n,
    escrowRecipientLo: 0n,
    sweepOutputOwnerPubX: 0n,
    sweepOutputOwnerPubY: 0n,
    publicDeposits: [0n],
    publicWithdrawalAccumulators: [0n],
    publicDepositedAssets: [
      [mod(change.note.value + masks[0]), mod(change.note.asset[1] + masks[1])],
    ],
    nullifierKey: account.nk,
    genesisPolicyHash: account.genesis.hash,
    genesisViewPub: account.genesis.viewPub,
    isGenesis: record ? 0n : 1n,
    membersRoot: membersRoot(now.pubs),
    threshold: now.threshold,
    epochSecret: now.epochSecret,
    viewPub: now.viewPub,
    stateBlind: record?.blind ?? 0n,
    stateLeafIndex: record?.index ?? 0,
    stateLeafSiblings: record ? siblingsAt(tree, record.index) : zeroPath,
    isTeamChange: request.newTeam ? 1n : 0n,
    newMembersRoot: membersRoot(next.pubs),
    newThreshold: next.threshold,
    newEpochSecret: next.epochSecret,
    newViewPub: next.viewPub,
    newMembers: Array.from({ length: TEAM_PLACES }, (_, i) => next.pubs[i] ?? NO_POINT),
    paymentId: request.id,
    auditEphemeralScalar: auditEph,
    noteAuditPublicKey: auditKey,
  };
  const recordLeaf = stateLeaf(account, next, secrets.blind);
  return {
    witness: Object.fromEntries(Object.entries(witness).map(([k, v]) => [k, strings(v)])),
    expected: {
      nullifiers,
      commitments: outputs.map(({ note }, i) => (i === 2 ? recordLeaf : noteLeaf(note))),
    },
    next: { policy: next, blind: secrets.blind },
    change: change.note,
    payouts: [first.note, second.note],
    audit: auditFields(account, money, nullifiers, outputs),
    notes: outputs.map(({ note }, i) =>
      i === 2
        ? [0n, 0n, 0n, next.hash, secrets.blind, 0n, 0n]
        : [note.value, ...note.asset, note.nullifier, note.secret, note.app, 0n],
    ),
    keys: { audit: auditKey, auditEph, outputs },
  };
}

/** The proof must publish what was planned, otherwise the members could not find their money afterwards. */
export function checkSignals(operation: SharedOperation, signals: readonly bigint[]): void {
  const planned = [...operation.expected.nullifiers, ...operation.expected.commitments];
  if (signals.length !== SIGNAL.count || planned.some((v, i) => v !== signals[i])) {
    throw new Error("shared account: the proof is for another operation");
  }
}

function randomField(): bigint {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(48));
  return toBigInt(bytes) % BN254_SCALAR_MOD;
}

/** The place of the change holds random numbers. Its key follows from the request, so the same request proved again with other
 *  notes would encrypt another amount with the same key. The team reads the change from the public fields instead. */
export function operationCiphertextHex(operation: SharedOperation, layout: ZkLayoutParams): string {
  const { audit, auditEph, outputs } = operation.keys;
  const text = (fields: bigint[]) => fields.map(String);
  return encodeTransactionCiphertextBlob({
    layout,
    auditCiphertexts: operation.audit.map((fields, slot) =>
      text(encryptFields(audit, auditEph, fields, slot)),
    ),
    outputNoteCiphertexts: operation.notes.map((fields, i) => {
      const { note, eph } = outputs[i] as Output;
      return text(i === 1 ? fields.map(randomField) : encryptFields(note.pub, eph, fields));
    }),
  }).toString("hex");
}
