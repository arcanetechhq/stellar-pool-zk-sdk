import { chain, field, H, publicKey, samePerson, samePoint, sign, verify, type Pair, type Signature } from "./field";
import {
  derivedSecrets,
  markOf,
  noteLeaf,
  readNotes,
  recordOf,
  stateLeaf,
  type PlacedNote,
  type TeamRecord,
} from "./note";
import { approvalMessage, readRequest, type Confirmation, type SharedRequest } from "./request";
import { requireLeaf, type LeafAt } from "./scan";
import {
  checkMembers,
  checkRegistration,
  checkTeam,
  hasSecrets,
  inTeam,
  joinedAccount,
  keysOfSecret,
  openTeam,
  createAccount,
  preparedSecrets,
  publicTeam,
  readAccount,
  readTeam,
  refuseTeam,
  sharedKeys,
  type OpenTeam,
  type PublicTeam,
  type RegistryEntry,
  type SharedAccount,
  type TeamSecrets,
} from "./team";

/**
 * A team change: first every member of the next team confirms, then the team in force signs.
 *
 * The circuit takes a next team whose secrets only the sender holds, and then nobody else could use the account. So nobody
 * signs or sends a change until every member of the next team has signed "I have the secrets and the openings of the money".
 */

/** "PSAK", used outside the circuits only. */
const TAG_CONFIRM = 0x5053414bn;
type AnyTeam = PublicTeam & Partial<TeamSecrets>;

/** A former team, to recognise its keys. It counts only if its record is in the pool, so nobody can put in a false one. */
export interface FormerTeam {
  team: PublicTeam;
  blind: bigint;
  index: number;
}
/** What this person sees alone: the result of the own `scan`, the known former teams and the public tree. */
export interface OwnView {
  record: TeamRecord | null | undefined;
  money: readonly PlacedNote[];
  history: readonly FormerTeam[];
  leafAt: LeafAt;
}
export interface ChangeContext {
  /** The team in force. */
  now: AnyTeam;
  /** The registry's answer for the wallet of each member of the next team, in the same order. */
  entries: readonly (RegistryEntry | undefined)[];
  view: OwnView;
}

const moneyFields = (note: PlacedNote): bigint[] => [
  BigInt(note.index),
  note.value,
  note.secret,
  note.nullifier,
  ...note.pub,
  ...note.asset,
  note.app,
];

const nextLeaf = (
  account: SharedAccount,
  next: OpenTeam,
  request: SharedRequest,
): bigint =>
  stateLeaf(
    account,
    next,
    derivedSecrets(next.epochSecret, markOf(account, request.id)).blind,
  );

/** Covers all that the quorum signs, and the pool, the next record, who prepared the team and the openings of the money. */
function confirmationMessage(
  account: SharedAccount,
  request: SharedRequest,
  now: AnyTeam,
  leaf: bigint,
): bigint {
  const { by } = request.newTeam as AnyTeam;
  const rest = [
    ...account.pool,
    leaf,
    ...(by as Pair),
    ...readNotes(account, request.money).flatMap(moneyFields),
  ];
  return H(TAG_CONFIRM, approvalMessage(account, request, now), chain(rest));
}

/** What is missing or false gives a warning and never stops a change.
 *  LIMIT: whether the list is complete cannot be seen. A key of a forgotten team is then not recognised. */
export function formerTeams(
  account: SharedAccount,
  now: AnyTeam,
  view: Pick<OwnView, "history" | "leafAt">,
): { teams: PublicTeam[]; warnings: string[] } {
  const teams: PublicTeam[] = [];
  const warnings: string[] = [];
  view.history.forEach((former, i) => {
    try {
      const team = readTeam(publicTeam(former.team));
      requireLeaf(
        view.leafAt,
        former.index,
        stateLeaf(account, team, field(former.blind, "record")),
        "not in the pool",
      );
      teams.push(team);
    } catch {
      warnings.push(`former team ${i + 1} is not in the pool and is not used`);
    }
  });
  if (
    now.hash !== account.genesis.hash &&
    !teams.some((team) => team.hash !== now.hash)
  ) {
    warnings.push(
      "no team between the first one and this one is known. If there was one, compare the keys of the members with special care",
    );
  }
  return { teams, warnings };
}

/** The list of money must be in the pool and must have every note this person can open. */
function checkMoney(
  account: SharedAccount,
  request: SharedRequest,
  view: OwnView,
): void {
  const listed = readNotes(account, request.money);
  const leaves = new Map(listed.map((note) => [note.index, noteLeaf(note)]));
  if (leaves.size !== listed.length) refuseTeam("the list of money names a note twice");
  for (const [index, leaf] of leaves) {
    requireLeaf(view.leafAt, index, leaf, "the list of money has a note that is not in the pool");
  }
  if (readNotes(account, view.money).some((n) => leaves.get(n.index) !== noteLeaf(n))) {
    refuseTeam("the next team does not get all the money of the account");
  }
}

function checkPreparer(
  account: SharedAccount,
  request: SharedRequest,
  next: AnyTeam,
  secret: bigint,
): void {
  const { by } = next;
  if (!by || !inTeam(next.pubs, by)) {
    return refuseTeam("it was not prepared by a member of the next team");
  }
  if (!samePoint(by, publicKey(secret))) return;
  const own = preparedSecrets(secret, account, request.record as bigint, next);
  if (own.epochSecret !== next.epochSecret || own.viewSk !== next.viewSk) {
    refuseTeam("this person did not prepare it for this list, threshold and record");
  }
}

/** Everyone sees the list, the threshold, the view key and a commitment to the secret, and that both are new. A member of the next
 *  team must also hold the secrets behind them. The change must be for the record this person sees in force. */
function checkNextTeam(
  account: SharedAccount,
  request: SharedRequest,
  { now: given, entries, view }: ChangeContext,
  secret: bigint,
): { now: AnyTeam; next: AnyTeam; warnings: string[] } {
  if (!request.newTeam) return refuseTeam("this request does not change the team");
  readRequest(request);
  const now = readTeam(given);
  const next = readTeam(request.newTeam);
  const former = formerTeams(account, now, view);
  const known: AnyTeam[] = [account.genesis, now, ...former.teams];
  if (!hasSecrets(next) && inTeam(next.pubs, publicKey(secret))) {
    refuseTeam("a member of the next team must check its secrets");
  }
  const shared = [
    ...known.flatMap(sharedKeys),
    ...[account.nk, account.incoming].flatMap(keysOfSecret),
  ];
  checkTeam(next.pubs, next.threshold, shared);
  if (
    known.some((team) => team.epochCommit === next.epochCommit) ||
    shared.some((key) => samePerson(key, next.viewPub))
  ) {
    refuseTeam("old secrets");
  }
  checkMembers(next.pubs, entries);
  checkPreparer(account, request, next, secret);
  // The sender needs the secrets of both teams. If nobody stays, somebody would have to see secrets that are not theirs.
  if (!next.pubs.some((pub) => inTeam(now.pubs, pub))) {
    refuseTeam("nobody stays: replace the whole team in two changes");
  }
  // Who holds the secrets of the team in force knows its record. A newcomer does not: those who sign compare it.
  if (hasSecrets(now)) {
    const { record } = view;
    const inForce = record ? record.policy.hash : account.genesis.hash;
    if (
      record === undefined ||
      inForce !== now.hash ||
      request.record !== recordOf(account, record)
    ) {
      refuseTeam("it was prepared for another record: look at the pool and prepare it again");
    }
  }
  checkMoney(account, request, view);
  return { now, next, warnings: former.warnings };
}

/** "I have the secrets of the next team and the openings of the money", signed by a member of that team, also by one who joins.
 *  Good for this request only. A newcomer has no money of the account yet: `view.money` is empty. */
export function confirmTeam(
  given: SharedAccount,
  request: SharedRequest,
  secret: bigint,
  context: ChangeContext,
): Confirmation {
  const account = readAccount(given);
  const { now, next } = checkNextTeam(account, request, context, secret);
  if (!hasSecrets(next) || !inTeam(next.pubs, publicKey(secret))) {
    return refuseTeam("only a member of the next team who has its secrets can confirm them");
  }
  const leaf = nextLeaf(account, next, request);
  return { leaf, ...sign(secret, confirmationMessage(account, request, now, leaf)) };
}

/** True when this member of the next team said it about this request. Whoever holds the secrets also compares the record. */
export function isConfirmation(
  account: SharedAccount,
  request: SharedRequest,
  now: AnyTeam,
  given: Confirmation,
): boolean {
  try {
    const next = readTeam(request.newTeam as AnyTeam);
    const leaf = field(given.leaf, "record");
    if (!next.pubs.some((pub) => samePoint(pub, given.pub))) return false;
    if (hasSecrets(next) && nextLeaf(account, next, request) !== leaf) return false;
    return verify(given, confirmationMessage(account, request, now, leaf));
  } catch {
    return false;
  }
}

/** Every member of the next team confirmed this request, and all of them the same record. Confirmations that are not valid are
 *  skipped, so nobody can push out a good one. Whoever holds the secrets also compares the record. */
export function checkConfirmations(
  account: SharedAccount,
  request: SharedRequest,
  now: AnyTeam,
): void {
  const next = readTeam(request.newTeam as AnyTeam);
  const byLeaf = new Map<bigint, Set<number>>();
  for (const given of request.confirmations ?? []) {
    if (!isConfirmation(account, request, now, given)) continue;
    const who = next.pubs.findIndex((pub) => samePoint(pub, given.pub));
    const leaf = field(given.leaf, "record");
    byLeaf.set(leaf, (byLeaf.get(leaf) ?? new Set()).add(who));
  }
  if (![...byLeaf.values()].some((who) => who.size === next.pubs.length)) {
    refuseTeam("not every member of the next team has confirmed its secrets");
  }
}

/** Checks a team change and signs it, also for somebody who leaves. `warnings` are shown before the signature. */
export function checkTeamChange(
  given: SharedAccount,
  request: SharedRequest,
  secret: bigint,
  context: ChangeContext,
): { warnings: string[]; approve: () => Signature } {
  const account = readAccount(given);
  const { now, warnings } = checkNextTeam(account, request, context, secret);
  if (!hasSecrets(now) || !inTeam(now.pubs, publicKey(secret))) {
    refuseTeam("only a member of the team in force can sign");
  }
  checkConfirmations(account, request, now);
  return {
    warnings,
    approve: () => sign(secret, approvalMessage(account, request, now)),
  };
}

/** What one member is asked to sign. Somebody who leaves does not receive the secrets of the next team. */
export const requestFor = (request: SharedRequest, member: Pair): SharedRequest =>
  request.newTeam && !inTeam(request.newTeam.pubs, member)
    ? { ...request, newTeam: publicTeam(request.newTeam) }
    : request;

// ---- invitations ----

/** The secrets for one member of the first team. */
export interface Invitation extends TeamSecrets {
  nk: bigint;
  pool: Pair;
  pubs: readonly Pair[];
  threshold: bigint;
}
/** There is no invitation until the registry has the right entry of the account and an entry of every member. */
export function invitation(
  given: SharedAccount,
  entry: RegistryEntry | undefined,
  entries: ChangeContext["entries"],
): Invitation {
  const account = readAccount(given);
  const { genesis, nk, pool } = account;
  if (!hasSecrets(genesis)) return refuseTeam("its secrets are missing");
  checkRegistration(account, entry);
  checkMembers(genesis.pubs, entries);
  const { pubs, threshold, epochSecret, viewSk } = genesis;
  return { nk, pool, pubs, threshold, epochSecret, viewSk };
}
/** The member's application rebuilds the account from the invitation and compares the registry itself. */
export function acceptInvitation(
  invite: Invitation,
  me: Pair,
  pool: Pair,
  entry: RegistryEntry | undefined,
  entries: ChangeContext["entries"],
): SharedAccount {
  if (!samePoint(invite.pool, pool)) refuseTeam("the invitation is for another pool");
  const genesis = openTeam(invite.pubs, invite.threshold, invite);
  const account = createAccount(genesis, pool, field(invite.nk, "account secret"));
  if (!inTeam(genesis.pubs, me)) refuseTeam("this person is not in the team");
  checkRegistration(account, entry);
  checkMembers(genesis.pubs, entries);
  return account;
}

/** For somebody who joins later. The secrets of former teams stay with them; the notes come with the request. */
export interface JoinInvitation {
  nk: bigint;
  incoming: bigint;
  pool: Pair;
  genesis: PublicTeam;
  now: PublicTeam;
  /** The record of the team in force, none before the first operation. */
  blind?: bigint;
  index?: number;
  history: readonly FormerTeam[];
}
export const joinInvitation = (
  account: SharedAccount,
  record: TeamRecord | null,
  history: readonly FormerTeam[],
): JoinInvitation => ({
  nk: account.nk,
  incoming: account.incoming,
  pool: account.pool,
  genesis: publicTeam(account.genesis),
  now: publicTeam(record?.policy ?? account.genesis),
  ...(record && { blind: record.blind, index: record.index }),
  history,
});
/** The registry proves the account, the pool proves the team. The newcomer then calls `confirmTeam` like everybody else. An old
 *  team shown as the present one makes that confirmation useless, because the others compare it with the team they know. */
export function acceptJoin(
  invite: JoinInvitation,
  pool: Pair,
  entry: RegistryEntry | undefined,
  leafAt: LeafAt,
): { account: SharedAccount; now: PublicTeam; warnings: string[] } {
  if (!samePoint(invite.pool, pool)) refuseTeam("the invitation is for another pool");
  const { nk, incoming } = invite;
  const account = joinedAccount(publicTeam(invite.genesis), pool, nk, incoming);
  const now = readTeam(publicTeam(invite.now));
  checkRegistration(account, entry);
  if (now.hash !== account.genesis.hash) {
    const leaf = stateLeaf(account, now, field(invite.blind, "record"));
    requireLeaf(leafAt, invite.index ?? -1, leaf, "the record of the team is not in the pool");
  }
  const { warnings } = formerTeams(account, now, { history: invite.history, leafAt });
  return { account, now, warnings };
}
