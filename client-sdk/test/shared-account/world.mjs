// A pool in memory, one account and the devices of its members. A device holds only what a real one would get, and every message went
// through text. Operations are published without a proof: `proof.mjs` checks that the circuit publishes the same.
import * as sdk from '../../dist/index.node.mjs';

export const s = sdk.sharedAccount;
await s.loadSharedAccounts();

export const wire = (x) => s.fromMessage(s.toMessage(x));
export const POOL = [11n, 12n];
export const ASSET = [21n, 22n];
export const AUDIT_KEY = s.publicKey(4242n);
export const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const L = sdk.BABYJUB_SUBGROUP_ORDER;
export const people = Array.from({ length: 6 }, () => s.randomScalar());
export const shop = s.ownerOf(s.randomScalar());
export const sum = (notes) => notes.reduce((a, n) => a + n.value, 0n);
export const payout = (value, to = shop, extra = {}) => ({ to, value: BigInt(value), asset: ASSET, app: 101n, ...extra });
export const pay = (value, to) => s.createRequest({ payouts: [payout(value, to)] });
export const entries = (pubs) => pubs.map((pub) => ({ pub, nkCommit: 1n }));
export const entryOf = (account) => ({ pub: account.address.pub, nkCommit: account.id });

export class Tree {
  leaves = [];
  push(...leaves) {
    return this.leaves.push(...leaves) - leaves.length;
  }
  row(depth) {
    let row = this.leaves;
    let zero = 0n;
    for (let d = 0; d < depth; d++) {
      const below = row;
      row = Array.from({ length: Math.ceil(below.length / 2) }, (_, i) => s.poseidon(below[2 * i], below[2 * i + 1] ?? zero));
      zero = s.poseidon(zero, zero);
    }
    return { row, zero };
  }
  siblings = (index) => Array.from({ length: 20 }, (_, depth) => {
    const { row, zero } = this.row(depth);
    return row[Math.floor(index / 2 ** depth) ^ 1] ?? zero;
  });
  get root() {
    const { row, zero } = this.row(20);
    return row[0] ?? zero;
  }
}

/** The public signals the circuit makes of these inputs, as far as anybody reads them. */
export function publish(operation) {
  const { expected, witness } = operation;
  const signals = Array(44).fill(0n);
  [...expected.nullifiers, ...expected.commitments].forEach((v, i) => { signals[i] = v; });
  witness.publicDepositedAssets[0].forEach((v, i) => { signals[39 + i] = BigInt(v); });
  signals[42] = BigInt(witness.publicWithdrawals[0]);
  return signals;
}

export function world(...keys) {
  const team = s.openTeam(keys.map(s.publicKey), 2);
  const account = s.createAccount(team, POOL);
  const devices = new Map(keys.map((sk) => [sk, { sk, account: s.readAccount(wire(account)), teams: [s.readTeam(wire(team))], handed: [], history: [] }]));
  return { tree: new Tree(), account, operations: [], deposits: [], devices };
}
export const device = (w, sk) => w.devices.get(sk);
export const leafAt = (w) => (index) => w.tree.leaves[index];

/** An ordinary payer funds the address. */
export function deposit(w, value, asset = ASSET) {
  const note = { value: BigInt(value), secret: s.randomScalar(), nullifier: s.randomScalar(), ...w.account.address, asset, app: 101n };
  const placed = { ...note, index: w.tree.push(s.noteLeaf(note), 0n) };
  w.deposits.push(placed);
  return placed;
}
/** One person looks at the pool. Nobody tells them anything. */
export const look = (w, d) => s.scan(d.account, d.teams, wire(w.operations), { assets: [ASSET], handed: d.handed });
export function now(w, d) {
  const { record } = look(w, d);
  if (record === undefined) throw new Error('this person is not in the team');
  return record?.policy ?? d.account.genesis;
}
export function purse(w, d) {
  const used = new Set(w.operations.flatMap((o) => o.signals.slice(0, 2)));
  return [...w.deposits.filter((n) => !used.has(s.noteNullifier(w.account, n))), ...look(w, d).change];
}
export const sign = (w, request, keys) => keys.map((sk) => wire(s.approvePayment(device(w, sk).account, wire(request), sk)));
export function plan(w, by, request, approvals, notes = purse(w, by).slice(0, 2)) {
  const { record } = look(w, by);
  return s.prepareOperation({ account: by.account, record, request, approvals, notes, tree: w.tree, auditKey: AUDIT_KEY });
}
export function accept(w, signals) {
  const used = new Set(w.operations.flatMap((o) => o.signals.slice(0, 4)));
  if (signals.slice(0, 4).some((v) => used.has(v))) throw new Error('the pool refuses a used nullifier');
  w.operations.push({ signals, at: w.tree.push(...signals.slice(4, 8)) });
}
export const send = (w, by, request, approvals, notes) => accept(w, publish(plan(w, by, request, approvals, notes)));

const view = (w, d) => {
  const { record, change } = look(w, d);
  return { record, money: change, history: d.history, leafAt: leafAt(w) };
};
export const context = (w, d, request, over = {}) => ({
  now: now(w, d), entries: entries(request.newTeam.pubs), view: { ...view(w, d), ...over },
});
/** The change as `by` shows it. Newcomers join by an invitation. `over` spoils the request, `blind`: people whose application is
 *  changed and checks no money. */
export function prepare(w, by, keys, { over = {}, blind = [], preparer = keys.includes(by.sk) ? by.sk : keys[0] } = {}) {
  const pubs = keys.map(s.publicKey);
  const { record, change: money } = look(w, by);
  const inForce = s.recordOf(by.account, record);
  const newTeam = s.prepareTeam(preparer, by.account, inForce, pubs, 2);
  const request = { ...s.createRequest({ newTeam, record: inForce, money }), ...over };
  const joined = new Map();
  const confirmations = keys.map((sk) => {
    const old = device(w, sk);
    if (old) {
      const spoiled = blind.includes(sk) ? { money: [] } : {};
      return wire(s.confirmTeam(old.account, wire(request), sk, context(w, old, request, spoiled)));
    }
    const invite = wire(s.joinInvitation(by.account, record, by.history));
    const { account, now: team } = s.acceptJoin(invite, POOL, wire(entryOf(w.account)), leafAt(w));
    joined.set(sk, { sk, account, teams: [], handed: [], history: invite.history });
    return wire(s.confirmTeam(account, wire(request), sk, {
      now: team, entries: entries(pubs), view: { record: undefined, money: [], history: invite.history, leafAt: leafAt(w) },
    }));
  });
  return { request, full: { ...request, confirmations }, joined };
}
export const approveChange = (w, full, keys) => keys.map((sk) => {
  const d = device(w, sk);
  const shown = wire(s.requestFor(full, s.publicKey(sk)));
  return wire(s.checkTeamChange(d.account, shown, sk, context(w, d, shown)).approve());
});
/** Every member of the next team keeps its secrets, the notes of the request and the record of the team before. */
export function land(w, request, joined, before) {
  for (const sk of [...w.devices.keys()]) {
    if (!s.requestFor(request, s.publicKey(sk)).newTeam.epochSecret) w.devices.delete(sk);
  }
  for (const [sk, d] of joined) w.devices.set(sk, d);
  for (const d of w.devices.values()) {
    if (before) d.history = [...d.history, wire({ team: s.publicTeam(before.policy), blind: before.blind, index: before.index })];
    d.teams = [...d.teams, s.readTeam(wire(request.newTeam))];
    d.handed = wire(request.money);
  }
}
export function change(w, by, keys, signers, notes) {
  const { full, joined } = prepare(w, by, keys);
  const { record } = look(w, by);
  send(w, by, full, approveChange(w, full, signers), notes);
  land(w, full, joined, record);
}
