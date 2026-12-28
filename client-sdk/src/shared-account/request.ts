import { AMOUNT, chain, field, H, HALF, pair, publicKey, randomScalar, sign, type Pair, type Signature } from "./field";
import {
  derivedSecrets,
  escrowOwner,
  markOf,
  NO_ASSET,
  sameOwner,
  type Escrow,
  type Note,
  type NoteSecrets,
  type PlacedNote,
} from "./note";
import {
  TAG,
  type NoteOwner,
  type PublicTeam,
  type SharedAccount,
  type TeamSecrets,
} from "./team";

/** What people see and approve. A payment names no notes, no root and no team, so it stays valid while they change. */

export interface Payout {
  to: NoteOwner;
  value: bigint;
  asset: Pair;
  app: bigint;
  /** Only the first payout can wait for a Stellar address. */
  escrow?: Escrow;
}
export interface Withdrawal {
  value: bigint;
  asset: Pair;
  /** Halves of the 32-byte Stellar address. */
  to: Pair;
}
export interface Confirmation extends Signature {
  /** Where the next team will find its record. */
  leaf: bigint;
}
export interface SharedRequest {
  id: bigint;
  payouts: readonly [Payout, Payout];
  withdrawal: Withdrawal;
  /** Only in a team change, together with `record` and `money`. */
  newTeam?: PublicTeam & Partial<TeamSecrets>;
  /** The record in force it replaces, see `recordOf`. Any operation before it makes the change invalid. */
  record?: bigint;
  /** Unspent change that the next team cannot open itself. */
  money?: readonly PlacedNote[];
  confirmations?: readonly Confirmation[];
}

export const NO_WITHDRAWAL: Withdrawal = {
  value: 0n,
  asset: NO_ASSET,
  to: [0n, 0n],
};

/** An empty place. Its key is new every time: under a known key anybody could decrypt it and count the payouts. */
export const emptyPayout = (): Payout => ({
  to: { pub: publicKey(randomScalar()), nkCommit: 0n },
  value: 0n,
  asset: NO_ASSET,
  app: 0n,
});

export function createRequest(
  parts: {
    payouts?: readonly Payout[];
    withdrawal?: Withdrawal;
    newTeam?: SharedRequest["newTeam"];
    record?: bigint;
    money?: readonly PlacedNote[];
  } = {},
): SharedRequest {
  const { payouts = [], withdrawal = NO_WITHDRAWAL, newTeam, record, money } = parts;
  if (payouts.length > 2) {
    throw new Error("shared account: a request has two payouts at most");
  }
  return readRequest({
    id: randomScalar(),
    payouts: [payouts[0] ?? emptyPayout(), payouts[1] ?? emptyPayout()],
    withdrawal,
    ...(newTeam && { newTeam, record, money: money ?? [] }),
  });
}

function readPayout(payout: Payout, place: number): Payout {
  const value = field(payout.value, "amount", AMOUNT);
  const asset = pair(payout.asset, "asset", HALF);
  const app = field(payout.app, "application id");
  const to: NoteOwner = {
    pub: pair(payout.to.pub, "key of the payee"),
    nkCommit: field(payout.to.nkCommit, "address of the payee"),
  };
  if (value === 0n) {
    if (asset[0] || asset[1] || app || to.nkCommit || payout.escrow) {
      throw new Error("shared account: an empty payout names money");
    }
    return { to, value, asset, app };
  }
  if (to.nkCommit === 0n) {
    throw new Error("shared account: a payout without an owner would be lost");
  }
  if (!payout.escrow) return { to, value, asset, app };
  const escrow: Escrow = {
    nonce: field(payout.escrow.nonce, "escrow"),
    to: pair(payout.escrow.to, "Stellar address", HALF),
  };
  if (place !== 0 || escrow.nonce === 0n || !sameOwner(escrowOwner(escrow), to)) {
    throw new Error("shared account: nobody could claim the waiting payout");
  }
  return { to, value, asset, app, escrow };
}

/** A request as numbers of one form. The next team is checked separately, in `checkTeamChange`. */
export function readRequest(request: SharedRequest): SharedRequest {
  if (!Array.isArray(request.payouts) || request.payouts.length !== 2) {
    throw new Error("shared account: a request has two payouts");
  }
  const withdrawal: Withdrawal = {
    value: field(request.withdrawal.value, "amount", AMOUNT),
    asset: pair(request.withdrawal.asset, "asset", HALF),
    to: pair(request.withdrawal.to, "Stellar address", HALF),
  };
  const named = [...withdrawal.to, ...withdrawal.asset].some((v) => v > 0n);
  if (withdrawal.value === 0n ? named : !withdrawal.to[0] && !withdrawal.to[1]) {
    throw new Error("shared account: a withdrawal without an amount or an address");
  }
  const id = field(request.id, "request id");
  if (id === 0n) throw new Error("shared account: bad request id");
  const payouts = [
    readPayout(request.payouts[0], 0),
    readPayout(request.payouts[1], 1),
  ] as const;
  // The circuit allows both at once. People who approve a team do not expect a payment inside.
  if (request.newTeam && [...payouts, withdrawal].some(({ value }) => value > 0n)) {
    throw new Error("shared account: a team change moves no money");
  }
  return {
    id,
    payouts,
    withdrawal,
    ...(request.newTeam && {
      newTeam: request.newTeam,
      record: field(request.record, "record in force"),
      money: request.money,
      confirmations: request.confirmations,
    }),
  };
}

/** The message under every approval. `now` is the team in force, only a team change depends on it. */
export function approvalMessage(
  account: Pick<SharedAccount, "id">,
  given: SharedRequest,
  now: Pick<PublicTeam, "hash">,
): bigint {
  const request = readRequest(given);
  const { withdrawal, newTeam } = request;
  const change = newTeam
    ? H(now.hash, field(newTeam.hash, "team hash"), request.record as bigint)
    : 0n;
  const fields = [
    TAG.request,
    request.id,
    ...request.payouts.flatMap((p) => [
      p.value,
      ...p.asset,
      ...p.to.pub,
      p.to.nkCommit,
      p.escrow?.nonce ?? 0n,
      ...(p.escrow?.to ?? NO_ASSET),
      p.app,
    ]),
    withdrawal.value,
    ...withdrawal.asset,
    ...withdrawal.to,
    change,
  ];
  return H(TAG.approval, account.id, chain(fields));
}

/** Signs a payment. A team change is signed with `approveTeamChange`, which checks it first. */
export function approvePayment(
  account: Pick<SharedAccount, "id">,
  request: SharedRequest,
  secret: bigint,
): Signature {
  if (request.newTeam) {
    throw new Error("shared account: this request changes the team");
  }
  return sign(secret, approvalMessage(account, request, { hash: 0n }));
}

export const noteOfPayout = (payout: Payout, secrets: NoteSecrets): Note => ({
  value: payout.value,
  secret: H(secrets.eph),
  nullifier: secrets.nullifier,
  pub: payout.to.pub,
  nkCommit: payout.to.nkCommit,
  asset: payout.asset,
  app: payout.app,
  ...(payout.escrow && { escrow: payout.escrow }),
});

/** The full opening of payout 0 or 1. Any member can compute it and hand it to the payee when the sender published garbage. */
export function payoutNote(
  account: Pick<SharedAccount, "id" | "nk">,
  request: SharedRequest,
  nextEpochSecret: bigint,
  which: 0 | 1,
): Note {
  const secrets = derivedSecrets(nextEpochSecret, markOf(account, request.id));
  return noteOfPayout(readRequest(request).payouts[which], secrets.payouts[which]);
}
