import { BABYJUB_SUBGROUP_ORDER } from "../domain-separators";
import {
  chain,
  field,
  H,
  HALF,
  halves,
  isKey,
  multiply,
  pair,
  publicKey,
  randomScalar,
  samePerson,
  samePoint,
  scalar,
  sign,
  type Pair,
  type Signature,
} from "./field";

/** Members, the account and its registry entry. Tags are ASCII, as in `circuits/shared_account.circom`. */
export const TAG = {
  account: 1347633475n,
  policy: 1347637324n,
  state: 1347638100n,
  stateNullifier: 1347638094n,
  genesis: 1347635022n,
  paymentNullifier: 1347637326n,
  noteNullifier: 1347636558n,
  member: 1347636546n,
  request: 1347637841n,
  approval: 1347633488n,
  nextState: 1347636824n,
  changeKey: 1347633995n,
  changeNullifier: 1347633998n,
  changeValue: 1347634006n,
  payoutKey: 1347637067n,
  payoutNullifier: 1347637070n,
  epoch: 1347634512n,
} as const;
const TAG_NULLIFIER_KEY = 1347308337n;
const TAG_NULLIFIER_KEY_COMMITMENT = 1347308355n;
/** "PREG", the registration message of the registry. */
const TAG_REGISTER = 0x50524547n;
/** "PSPR", used outside the circuits only. */
const TAG_PREPARE = 0x50535052n;

export const TEAM_PLACES = 16;
/** The largest number of signatures the circuit takes. */
export const MAX_SIGNERS = 10;
const MIN_THRESHOLD = 2n;

/** Who gets a note: the public key and the key commitment of the registry record. */
export interface NoteOwner {
  pub: Pair;
  nkCommit: bigint;
}
/** What everybody may see of a team: enough to check and sign a change, and to remember a former team. */
export interface PublicTeam {
  pubs: readonly Pair[];
  threshold: bigint;
  epochCommit: bigint;
  viewPub: Pair;
  hash: bigint;
  /** The member who prepared it. The first team has none. */
  by?: Pair;
}
export interface TeamSecrets {
  epochSecret: bigint;
  viewSk: bigint;
}
/** A team as its members hold it. */
export type OpenTeam = PublicTeam & TeamSecrets;
export interface SharedAccount {
  nk: bigint;
  id: bigint;
  genesis: PublicTeam & Partial<TeamSecrets>;
  /** Opens payments to the address. Somebody who joins later gets it, but not the other secret of the first team. */
  incoming: bigint;
  /** Halves of the pool address. An account lives in one pool. */
  pool: Pair;
  address: NoteOwner;
}
/** The registry's answer for one Stellar address. */
export interface RegistryEntry {
  pub: Pair;
  nkCommit: bigint;
}

export const refuseTeam = (why: string): never => {
  throw new Error(`team refused: ${why}`);
};

export const nullifierKeyOf = (secret: bigint): bigint =>
  H(TAG_NULLIFIER_KEY, secret);
/** An ordinary private address of a spend scalar. */
export const ownerOf = (secret: bigint): NoteOwner => ({
  pub: publicKey(secret),
  nkCommit: H(TAG_NULLIFIER_KEY_COMMITMENT, nullifierKeyOf(secret)),
});

function teamKey(key: unknown): Pair {
  const point = pair(key, "key of a member");
  return isKey(point) ? point : refuseTeam("unusable key");
}

/** Rows of the member tree, from 16 leaves up to the root. */
export function memberTree(pubs: readonly Pair[]): bigint[][] {
  let row = Array.from({ length: TEAM_PLACES }, (_, place) => {
    const pub = pubs[place];
    return pub ? H(TAG.member, ...pub) : 0n;
  });
  const rows = [row];
  while (row.length > 1) {
    const below = row;
    row = Array.from({ length: below.length / 2 }, (_, i) =>
      H(below[2 * i] as bigint, below[2 * i + 1] as bigint),
    );
    rows.push(row);
  }
  return rows;
}
export const membersRoot = (pubs: readonly Pair[]): bigint =>
  memberTree(pubs)[4]?.[0] as bigint;

/** Keys whose secret every member can compute from what all members share. Such a key in the list is a vote for anyone.
 *  LIMIT: other computations are possible, so people also compare whose key each one is. */
export const keysOfSecret = (secret: bigint): Pair[] =>
  [secret, 2n * secret, 8n * secret, H(secret), nullifierKeyOf(secret)].map(
    publicKey,
  );
export const sharedKeys = (
  team: Pick<PublicTeam, "viewPub"> & Partial<TeamSecrets>,
): Pair[] => [
  ...[1n, 2n, 8n].map((k) => multiply(team.viewPub, k)),
  ...[team.viewSk, team.epochSecret]
    .filter((secret): secret is bigint => secret !== undefined)
    .flatMap(keysOfSecret),
];

/** Rules for every new list. It has no gaps, so the open exit can show it. */
export function checkTeam(
  pubs: unknown,
  threshold: unknown,
  known: readonly Pair[] = [],
): { pubs: Pair[]; threshold: bigint } {
  if (!Array.isArray(pubs) || pubs.length > TEAM_PLACES) {
    return refuseTeam("more than 16 members");
  }
  const keys = Array.from(pubs, teamKey);
  if (new Set(keys.map((key) => key[1])).size !== keys.length) {
    refuseTeam("one member twice");
  }
  if (keys.some((key) => known.some((shared) => samePerson(key, shared)))) {
    refuseTeam("a key that every member can use is in the list");
  }
  const needed = field(threshold, "threshold");
  const most = BigInt(Math.min(keys.length, MAX_SIGNERS));
  if (needed < MIN_THRESHOLD || needed > most) refuseTeam("threshold");
  return { pubs: keys, threshold: needed };
}

export const epochCommitOf = (epochSecret: bigint): bigint =>
  H(TAG.epoch, epochSecret, 0n);

function teamHash(team: Omit<PublicTeam, "hash" | "by">): bigint {
  const rule = H(TAG.policy, membersRoot(team.pubs), team.threshold);
  return H(rule, team.epochCommit, H(...team.viewPub));
}

/** A team with its secrets. Without `secrets` they are random. */
export function openTeam(
  pubs: unknown,
  threshold: unknown,
  secrets?: { epochSecret: unknown; viewSk: unknown },
): OpenTeam {
  const epochSecret = field(secrets?.epochSecret ?? randomScalar(), "team secret");
  const viewSk = scalar(secrets?.viewSk ?? randomScalar(), "view key");
  if (epochSecret === 0n) refuseTeam("empty secret");
  const viewPub = publicKey(viewSk);
  const known = sharedKeys({ viewPub, viewSk, epochSecret });
  const checked = checkTeam(pubs, threshold, known);
  const team = { ...checked, epochCommit: epochCommitOf(epochSecret), viewPub };
  return { ...team, hash: teamHash(team), epochSecret, viewSk };
}

/** For one change only: the account, the record it replaces, the list and the threshold. So the secrets of a proposal
 *  are known to nobody outside its own list, and they do not fit another list, threshold or record. */
export function preparedSecrets(
  secret: bigint,
  account: Pick<SharedAccount, "id">,
  record: bigint,
  team: { pubs: readonly Pair[]; threshold: bigint },
): TeamSecrets {
  const plan = chain([
    account.id,
    record,
    membersRoot(team.pubs),
    team.threshold,
  ]);
  return {
    epochSecret: H(TAG_PREPARE, secret, plan),
    viewSk: H(TAG_PREPARE + 1n, secret, plan) % BABYJUB_SUBGROUP_ORDER,
  };
}

export const inTeam = (pubs: readonly Pair[], key: Pair): boolean =>
  pubs.some((pub) => samePoint(pub, key));

/** The next team, prepared by a member of it for the record in force. The secrets come from the own key, so the application of
 *  that person recognises its own work without storing anything. Whoever leaves must not prepare: they would keep the secrets. */
export function prepareTeam(
  secret: bigint,
  account: Pick<SharedAccount, "id">,
  record: bigint,
  pubs: unknown,
  threshold: unknown,
): OpenTeam {
  const by = publicKey(scalar(secret));
  const team = checkTeam(pubs, threshold);
  if (!inTeam(team.pubs, by)) {
    refuseTeam("only a member of the next team can prepare it");
  }
  const secrets = preparedSecrets(secret, account, field(record, "record"), team);
  return { ...openTeam(team.pubs, team.threshold, secrets), by };
}

export const publicTeam = (team: PublicTeam): PublicTeam => ({
  pubs: team.pubs,
  threshold: team.threshold,
  epochCommit: team.epochCommit,
  viewPub: team.viewPub,
  hash: team.hash,
  ...(team.by && { by: team.by }),
});

export const hasSecrets = (
  team: PublicTeam & Partial<TeamSecrets>,
): team is OpenTeam =>
  team.epochSecret !== undefined && team.viewSk !== undefined;

/** Teams and accounts that were computed here. They are frozen, so the slow checks of the keys run once for each. */
const computed = new WeakSet<object>();
function remember<T extends object>(value: T): T {
  computed.add(Object.freeze(value));
  return value;
}

/** Computes a received team again from its parts, with the secrets or without them. Every part must agree with the hash. */
export function readTeam(
  team: PublicTeam & Partial<TeamSecrets>,
): PublicTeam & Partial<TeamSecrets> {
  if (computed.has(team)) return team;
  if ((team.epochSecret === undefined) !== (team.viewSk === undefined)) {
    refuseTeam("one of its secrets is missing");
  }
  const epochCommit = field(team.epochCommit, "commitment of the team");
  const viewPub = teamKey(team.viewPub);
  const by = team.by && { by: teamKey(team.by) };
  let read: PublicTeam & Partial<TeamSecrets>;
  if (hasSecrets(team)) {
    read = openTeam(team.pubs, team.threshold, team);
  } else {
    const known = sharedKeys({ viewPub });
    const parts = {
      ...checkTeam(team.pubs, team.threshold, known),
      epochCommit,
      viewPub,
    };
    read = { ...parts, hash: teamHash(parts) };
  }
  if (
    field(team.hash, "team hash") !== read.hash ||
    read.epochCommit !== epochCommit ||
    !samePoint(read.viewPub, viewPub)
  ) {
    refuseTeam("the hash belongs to another team");
  }
  return remember({ ...read, ...by, pubs: Object.freeze(read.pubs) });
}

function assemble(
  genesisGiven: PublicTeam & Partial<TeamSecrets>,
  nkGiven: unknown,
  incomingGiven: unknown,
  poolGiven: unknown,
): SharedAccount {
  const genesis = readTeam(genesisGiven);
  const nk = field(nkGiven, "account secret");
  const incoming = scalar(incomingGiven, "view key");
  const pool = pair(poolGiven, "pool", HALF);
  if (nk === 0n) throw new Error("shared account: bad account secret");
  if (!samePoint(publicKey(incoming), genesis.viewPub)) {
    throw new Error("shared account: the view key of the address is another one");
  }
  checkTeam(
    genesis.pubs,
    genesis.threshold,
    [nk, incoming].flatMap(keysOfSecret),
  );
  const id = H(TAG.account, nk, H(genesis.hash, H(...genesis.viewPub)));
  const address = { pub: genesis.viewPub, nkCommit: id };
  return remember({ nk, id, genesis, incoming, pool, address: Object.freeze(address) });
}

export function createAccount(
  genesis: OpenTeam,
  pool: Pair,
  nk: bigint = randomScalar(),
): SharedAccount {
  if (!hasSecrets(genesis)) refuseTeam("its secrets are missing");
  return assemble(genesis, nk, genesis.viewSk, pool);
}

/** The account of somebody who joins later and never sees the secrets of the first team. */
export const joinedAccount = (
  genesis: PublicTeam,
  pool: Pair,
  nk: bigint,
  incoming: bigint,
): SharedAccount => assemble(genesis, nk, incoming, pool);

/** An account that comes from a file or a message. */
export function readAccount(account: SharedAccount): SharedAccount {
  if (computed.has(account)) return account;
  const again = assemble(
    account.genesis,
    account.nk,
    account.incoming,
    account.pool,
  );
  if (field(account.id, "account") !== again.id) {
    throw new Error("shared account: it does not match its parts");
  }
  return again;
}

/** Proof for `register_private_address`. Both arguments are raw 32-byte addresses. The entry is permanent and every member holds
 *  the view key, so the creator registers the address before the view key leaves the device. */
export const registrationProof = (
  account: SharedAccount,
  owner: Uint8Array,
  registry: Uint8Array,
): Signature =>
  sign(
    account.incoming,
    H(TAG_REGISTER, ...halves(owner), ...halves(registry)),
  );

export function checkRegistration(
  account: SharedAccount,
  entry: RegistryEntry | undefined,
): void {
  if (!entry) {
    throw new Error("shared account: its address is not registered yet");
  }
  if (
    !samePoint(pair(entry.pub, "key in the registry"), account.address.pub) ||
    field(entry.nkCommit, "record in the registry") !== account.id
  ) {
    throw new Error("shared account: the registry has another entry for its address");
  }
}

/** Every member must already have a private address: without it their wallet does not count in the open exit. `entries[i]` is the
 *  registry's answer for the wallet of `pubs[i]`. */
export function checkMembers(
  pubs: readonly Pair[],
  entries: readonly (RegistryEntry | undefined)[] | undefined,
): void {
  pubs.forEach((pub, place) => {
    const entry = entries?.[place];
    if (!entry || !samePoint(pair(entry.pub, "key in the registry"), pub)) {
      throw new Error(
        `shared account: member ${place + 1} has no private address in the registry`,
      );
    }
  });
}
