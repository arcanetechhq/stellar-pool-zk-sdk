import {
  BABYJUB_SUBGROUP_ORDER,
  DOM_ESCROW,
  NULLIFIER_INDEX_SHIFT,
} from "../domain-separators";
import { AMOUNT, field, H, HALF, mod, pair, samePoint, type Pair } from "./field";
import {
  ownerOf,
  TAG,
  type NoteOwner,
  type OpenTeam,
  type PublicTeam,
  type SharedAccount,
} from "./team";

const TAG_COMMITMENT = 1346582070n;
export const NO_ASSET: Pair = [0n, 0n];
const NOTE_FIELDS = 7;
const MAX_PLACE = 1n << 20n;

/** Money that waits for a Stellar address without a private one. */
export interface Escrow {
  nonce: bigint;
  /** Halves of the 32-byte Stellar address. */
  to: Pair;
}
export interface Note {
  value: bigint;
  secret: bigint;
  nullifier: bigint;
  pub: Pair;
  nkCommit: bigint;
  asset: Pair;
  app: bigint;
  escrow?: Escrow;
}
/** A note in the pool: `index` is the place of its leaf. */
export type PlacedNote = Note & { index: number };
/** The record of the team in force. `null` stands for "no operation yet": then the address itself holds the first team. */
export interface TeamRecord {
  policy: OpenTeam;
  blind: bigint;
  index: number;
}

const escrowMode = (note: Pick<Note, "escrow">): bigint => (note.escrow ? 1n : 0n);

/** What the auditor sees in place of the secret of a note. */
export const precommitment = (
  note: Pick<Note, "secret" | "pub" | "escrow">,
): bigint => H(note.secret, escrowMode(note), H(...note.pub));

export function noteLeaf(note: Note): bigint {
  const money = H(
    TAG_COMMITMENT * 2n + escrowMode(note),
    note.value,
    precommitment(note),
  );
  const owner = H(H(money, note.nullifier, note.pub[0]), note.pub[1], note.nkCommit);
  return H(H(owner, ...note.asset), note.app, 0n);
}

export function escrowOwner(escrow: Escrow): NoteOwner {
  const secret = H(DOM_ESCROW, escrow.nonce, H(...escrow.to));
  return ownerOf(secret % BABYJUB_SUBGROUP_ORDER);
}

const place = (index: unknown): number =>
  Number(field(index, "place in the pool", MAX_PLACE));
const indexed = (tag: bigint, index: number): bigint =>
  tag * NULLIFIER_INDEX_SHIFT + BigInt(index);

export const stateLeaf = (
  account: Pick<SharedAccount, "id">,
  team: Pick<PublicTeam, "hash">,
  blind: bigint,
): bigint => H(H(TAG.state, H(account.id, team.hash), blind));

/** What the pool publishes for a request. Only the account can compute it, and the pool takes it once. */
export const markOf = (
  account: Pick<SharedAccount, "id" | "nk">,
  requestId: bigint,
): bigint => H(TAG.paymentNullifier, account.id, H(account.nk, requestId));

/** The nullifier of the record in force. A team change is signed for this record only. */
export const recordOf = (
  account: Pick<SharedAccount, "id" | "nk">,
  record?: TeamRecord | null,
): bigint =>
  record
    ? H(
        indexed(TAG.stateNullifier, place(record.index)),
        record.policy.epochCommit,
        field(record.blind, "record"),
      )
    : H(TAG.genesis, account.nk, account.id);

export const noteNullifier = (
  account: Pick<SharedAccount, "nk">,
  note: PlacedNote,
): bigint => H(indexed(TAG.noteNullifier, note.index), account.nk, note.secret);

export interface NoteSecrets {
  eph: bigint;
  nullifier: bigint;
}
export interface OperationSecrets extends NoteSecrets {
  blind: bigint;
  payouts: readonly [NoteSecrets, NoteSecrets];
}
/** Secrets of the next record, of the change and of the payouts. `mark` is the fourth public signal of the operation, so a member
 *  finds them from the pool alone, whatever the sender published or told. */
export function derivedSecrets(
  nextEpochSecret: bigint,
  mark: bigint,
): OperationSecrets {
  const from = (tag: bigint) => H(tag, nextEpochSecret, mark);
  const payout = (p: bigint): NoteSecrets => ({
    eph: from(TAG.payoutKey + p) % BABYJUB_SUBGROUP_ORDER,
    nullifier: from(TAG.payoutNullifier + p),
  });
  return {
    blind: from(TAG.nextState),
    eph: from(TAG.changeKey) % BABYJUB_SUBGROUP_ORDER,
    nullifier: from(TAG.changeNullifier),
    payouts: [payout(0n), payout(1n)],
  };
}

/** What hides the amount and the lower half of the asset of the change. `commitment` is its published leaf. */
export const changeMasks = (epochSecret: bigint, commitment: bigint): Pair => [
  H(TAG.changeValue, epochSecret, commitment),
  H(TAG.changeValue + 1n, epochSecret, commitment),
];

/** Places in the public signals of a shared operation. */
export const SIGNAL = {
  payment: 3,
  commitments: 4,
  change: 5,
  record: 6,
  ephemeralKeys: 8,
  maskedChange: 39,
  count: 44,
} as const;

export const signalAt = (signals: readonly bigint[], at: number): bigint =>
  field(signals[at], "public signal");

/** The change of a published operation, read by any member from public data alone. The pool shows a masked amount and half of the
 *  asset, so the leaf is computed again with every token the account may hold. */
export function readChange(
  signals: readonly bigint[],
  account: Pick<SharedAccount, "id">,
  next: Pick<OpenTeam, "epochSecret" | "viewPub">,
  assets: readonly Pair[],
): Note {
  const leaf = signalAt(signals, SIGNAL.change);
  const mark = signalAt(signals, SIGNAL.payment);
  const { eph, nullifier } = derivedSecrets(next.epochSecret, mark);
  const masked = signalAt(signals, SIGNAL.maskedChange);
  const value = mod(masked - changeMasks(next.epochSecret, leaf)[0]);
  const withAsset = (asset: Pair): Note => ({
    value,
    secret: H(eph),
    nullifier,
    pub: next.viewPub,
    nkCommit: account.id,
    asset,
    app: 0n,
  });
  // No money came back. The sender may write any token next to a zero, and it means nothing.
  if (value === 0n) return withAsset(NO_ASSET);
  const found = assets.map(withAsset).find((note) => noteLeaf(note) === leaf);
  if (!found) {
    throw new Error("shared account: the change is in an unknown token");
  }
  return found;
}

/** A note is credited only when the leaf computed from all its fields is the published one. `fields` is the decrypted text.
 *  A shared account spends only notes with a zero accumulator, so any other note would be lost money. */
export function receiveNote(
  to: NoteOwner,
  fields: readonly unknown[],
  leaf: bigint,
): Note {
  if (fields.length !== NOTE_FIELDS) {
    throw new Error("note refused: wrong number of fields");
  }
  const limits = [AMOUNT, HALF, HALF];
  const [value, hi, lo, nullifier, secret, app, accumulator] = fields.map(
    (v, i) => field(v, "field of a note", limits[i]),
  ) as [bigint, bigint, bigint, bigint, bigint, bigint, bigint];
  if (accumulator !== 0n) {
    throw new Error("note refused: the accumulator is not zero");
  }
  const { pub, nkCommit } = to;
  const note = { value, secret, nullifier, pub, nkCommit, asset: [hi, lo] as Pair, app };
  if (noteLeaf(note) !== leaf) {
    throw new Error("note refused: it does not match the published leaf");
  }
  return note;
}

/** Notes from a message, as notes of this account. */
export function readNotes(
  account: Pick<SharedAccount, "id">,
  list: unknown,
): PlacedNote[] {
  if (!Array.isArray(list)) {
    throw new Error("shared account: the list of money is missing");
  }
  return list.map((n: PlacedNote) => ({
    value: field(n.value, "amount", AMOUNT),
    secret: field(n.secret, "note"),
    nullifier: field(n.nullifier, "note"),
    pub: pair(n.pub, "key of a note"),
    nkCommit: account.id,
    asset: pair(n.asset, "asset", HALF),
    app: field(n.app, "application id"),
    index: place(n.index),
  }));
}

export const sameOwner = (a: NoteOwner, b: NoteOwner): boolean =>
  samePoint(a.pub, b.pub) && a.nkCommit === b.nkCommit;
