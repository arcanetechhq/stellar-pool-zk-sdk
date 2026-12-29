// The rules of a shared account against dishonest members, senders and preparers of a team change. No proofs here, see proof.mjs.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  ASSET, AUDIT_KEY, L, P, POOL, accept, approveChange, change, context, deposit, device, entries, entryOf, land, leafAt, look, pay,
  payout, people, plan, prepare, publish, purse, s, send, shop, sign, sum, wire, world,
} from './world.mjs';

const [anna, boris, carl, dina, eve, frank] = people;
const keysOf = (...keys) => keys.map(s.publicKey);
const base = () => { const w = world(anna, boris, carl); deposit(w, 1000); return w; };

test('two of three pay; one alone, one twice and a stranger do not', () => {
  const w = base();
  const r = pay(300);
  const [a, b] = sign(w, r, [anna, boris]);
  const by = device(w, carl);
  const alien = s.approvePayment(w.account, r, dina);
  for (const few of [[], [a], [a, a], [a, alien]]) assert.throws(() => plan(w, by, r, few), /of 2 approvals/);
  const junk = [{ ...a, S: 1n }, { ...a, S: a.S + L }, { ...a, R8: b.R8 }, { ...a, R8: undefined }, { pub: a.pub }, {}, null];
  send(w, by, r, [...junk, b, a]);
  assert.equal(sum(purse(w, device(w, anna))), 700n);
});

test('an approval covers every field a person sees, and no other account', () => {
  const w = base();
  const r = s.createRequest({ payouts: [payout(300), payout(50)], withdrawal: { value: 20n, asset: ASSET, to: [3n, 4n] } });
  const approvals = sign(w, r, [anna, boris]);
  plan(w, device(w, anna), r, approvals);
  const [one, two] = r.payouts;
  const other = s.ownerOf(77n);
  const lies = [
    { id: r.id + 1n },
    ...[{ value: 301n }, { asset: [21n, 23n] }, { app: 5n }, { to: other }, { to: { ...one.to, nkCommit: 5n } }].map((lie) => ({ payouts: [{ ...one, ...lie }, two] })),
    { payouts: [two, one] },
    ...[{ value: 21n }, { asset: [21n, 23n] }, { to: [3n, 5n] }].map((lie) => ({ withdrawal: { ...r.withdrawal, ...lie } })),
  ];
  for (const lie of lies) assert.throws(() => plan(w, device(w, anna), { ...r, ...lie }, approvals), /0 of 2 approvals/);
  const twin = world(anna, boris, carl);
  deposit(twin, 1000);
  assert.throws(() => plan(twin, device(twin, anna), r, approvals), /0 of 2 approvals/);
});

test('a request that would lose money or say something else than people see is refused', () => {
  const escrow = { nonce: 9n, to: [5n, 6n] };
  const waiting = payout(10, s.escrowOwner(escrow), { escrow });
  s.createRequest({ payouts: [waiting] });
  const bad = [
    [payout(10, { pub: shop.pub, nkCommit: 0n })],
    [payout(10, shop, { escrow })],
    [payout(1), waiting],
    [payout(10, s.escrowOwner(escrow), { escrow: { ...escrow, to: [5n, 7n] } })],
    [payout(0)],
    [payout(1n << 127n)],
    [payout(1, shop, { asset: [1n << 128n, 0n] })],
    [payout(1), payout(1), payout(1)],
  ];
  for (const payouts of bad) assert.throws(() => s.createRequest({ payouts }), /shared account/);
  for (const withdrawal of [{ value: 5n, asset: ASSET, to: [0n, 0n] }, { value: 0n, asset: ASSET, to: [0n, 0n] }, { value: 0n, asset: [0n, 0n], to: [1n, 1n] }]) {
    assert.throws(() => s.createRequest({ withdrawal }), /withdrawal/);
  }
  // Two empty places never share a key: a known key would show how many payouts there are.
  const { payouts } = s.createRequest();
  assert.notDeepEqual(payouts[0].to.pub, payouts[1].to.pub);
});

test('a team change never carries a payment or a withdrawal', () => {
  const w = base();
  const { full } = prepare(w, device(w, anna), [anna, boris]);
  const paid = pay(10);
  const out = s.createRequest({ withdrawal: { value: 5n, asset: ASSET, to: [1n, 2n] } });
  for (const { payouts, withdrawal } of [paid, out]) {
    const mixed = { ...full, payouts, withdrawal };
    assert.throws(() => s.readRequest(mixed), /moves no money/);
    assert.throws(() => s.createRequest({ ...mixed }), /moves no money/);
    assert.throws(() => approveChange(w, mixed, [boris]), /moves no money/);
    assert.throws(() => plan(w, device(w, anna), mixed, []), /moves no money/);
  }
  const fee = [s.createRequest().payouts[0], paid.payouts[0]];
  assert.throws(() => s.readRequest({ ...full, payouts: fee }), /moves no money/);
});

test('numbers have one form', () => {
  const w = base();
  for (const id of [P, -1n, String(P), '07', '0x7', ' 7', '', 1.5, 2 ** 60, null, undefined, true, 0n]) {
    assert.throws(() => s.readRequest({ ...pay(1), id }), /bad request id/, String(id));
  }
  const text = s.toMessage({ a: 5n, b: ['7', 7, 'x5n', '05n'] });
  assert.deepEqual(s.fromMessage(text), { a: 5n, b: ['7', 7, 'x5n', '05n'] });
  assert.equal(s.readAccount(wire(w.account)).id, w.account.id);
  assert.throws(() => s.readAccount({ ...w.account, id: 5n }), /does not match/);
});

test('keys that everybody can use, repeated people and impossible thresholds are refused in a list', () => {
  const [a, b] = keysOf(anna, boris);
  const refuse = (pubs, threshold, why) => assert.throws(() => s.openTeam(pubs, threshold), why);
  refuse([a, a], 2, /twice/);
  refuse([a, [P - a[0], a[1]]], 2, /twice/);
  for (const odd of [[0n, 1n], [0n, P - 1n], [5n, 5n], [a[0], P - a[1]]]) refuse([a, odd], 2, /unusable key/);
  for (const threshold of [0, 1, 3]) refuse([a, b], threshold, /threshold/);
  const many = Array.from({ length: 17 }, (_, i) => s.publicKey(BigInt(i + 100)));
  refuse(many, 2, /16/);
  refuse(many.slice(0, 16), 11, /threshold/);
  s.openTeam(many.slice(0, 16), 10);
  const secrets = { epochSecret: 1001n, viewSk: 1002n };
  for (const k of [1001n, 1002n, 2004n, 8016n, s.poseidon(1001n)]) {
    assert.throws(() => s.openTeam([a, b, s.publicKey(k)], 2, secrets), /every member can use/);
  }
  assert.throws(() => s.createAccount(s.openTeam([a, b, s.publicKey(777n)], 2), POOL, 777n), /every member can use/);
});

test('a team change brings in no shared key and no old secret of any known team', () => {
  const w = base();
  change(w, device(w, anna), [anna, boris, dina], [anna, boris]);
  change(w, device(w, anna), [anna, boris, carl], [anna, boris]);
  const by = device(w, anna);
  const [first, second, third] = by.teams;
  for (const k of [first.viewSk, first.epochSecret, second.viewSk, third.viewSk, third.epochSecret, w.account.nk]) {
    assert.throws(() => prepare(w, by, [anna, boris, k]), /every member can use/);
  }
  const { record } = look(w, by);
  for (const old of [{ epochSecret: first.epochSecret }, { viewSk: second.viewSk }]) {
    const team = { ...s.openTeam(keysOf(anna, dina), 2, { epochSecret: 5n, viewSk: 6n, ...old }), by: s.publicKey(anna) };
    const request = s.createRequest({ newTeam: team, record: s.recordOf(w.account, record), money: look(w, by).change });
    assert.throws(() => s.confirmTeam(w.account, request, anna, context(w, by, request)), /old secrets/);
  }
});

test('nobody signs or sends a change until everybody in the next team has confirmed exactly this one', () => {
  const w = base();
  const by = device(w, carl);
  const { full, request } = prepare(w, by, [anna, carl, dina]);
  const refused = (r) => {
    for (const sk of [anna, boris]) assert.throws(() => approveChange(w, r, [sk]), /not every member/);
    assert.throws(() => plan(w, by, r, []), /not every member/);
  };
  const all = full.confirmations;
  refused(request);
  for (let i = 0; i < 3; i++) refused({ ...full, confirmations: all.filter((_, j) => j !== i) });
  refused({ ...full, confirmations: [all[1], all[1], all[1]] });
  const hers = all[0];
  const forged = [{ ...all[1], pub: hers.pub }, { ...hers, S: hers.S + 1n }, { ...hers, S: hers.S + L }, { ...hers, leaf: hers.leaf + 1n }, { pub: hers.pub }, {}, null];
  for (const f of forged) refused({ ...full, confirmations: [f, ...all.slice(1)] });
  // Everybody confirmed something, but another request, list or person who prepared it.
  refused({ ...full, id: full.id + 1n });
  const renamed = { ...full, newTeam: { ...full.newTeam, by: s.publicKey(anna) } };
  assert.throws(() => approveChange(w, renamed, [anna]), /did not prepare it/);
  assert.throws(() => approveChange(w, renamed, [boris]), /not every member/);
  refused({ ...full, confirmations: prepare(w, by, [anna, carl, dina]).full.confirmations });
  approveChange(w, { ...full, confirmations: [...forged, ...all] }, [boris, anna]);
  // A member may send the record as text or as a number, it is the same record.
  approveChange(w, { ...full, confirmations: all.map((given, i) => (i ? given : { ...given, leaf: String(BigInt(given.leaf)) })) }, [boris, anna]);
});

test('a leaving member signs without the next secrets, and who stays does not', () => {
  const w = base();
  const { full } = prepare(w, device(w, anna), [anna, boris]);
  const shown = s.requestFor(full, s.publicKey(carl));
  const text = s.toMessage(shown);
  for (const secret of [full.newTeam.epochSecret, full.newTeam.viewSk]) assert(!text.includes(String(secret)));
  approveChange(w, full, [carl]);
  const d = device(w, boris);
  assert.throws(() => s.checkTeamChange(d.account, shown, boris, context(w, d, shown)), /must check its secrets/);
  const { newTeam } = shown;
  const other = s.publicTeam(s.openTeam(keysOf(anna, dina), 2));
  for (const lie of [{ pubs: other.pubs }, { threshold: 1n }, { epochCommit: 5n }, { viewPub: other.viewPub }, { hash: 5n }]) {
    const spoiled = { ...shown, newTeam: { ...newTeam, ...lie } };
    assert.throws(() => approveChange(w, spoiled, [carl]), /team refused/);
  }
  assert.throws(() => plan(w, device(w, anna), shown, []), /secrets of both teams/);
});

test('the preparer stays in the team, and secrets of one proposal fit no other', () => {
  const w = base();
  const by = device(w, carl);
  assert.throws(() => prepare(w, by, [anna, boris], { preparer: carl }), /only a member of the next team can prepare/);
  const own = s.openTeam(keysOf(anna, boris), 2);
  const [a] = own.pubs;
  for (const [team, why] of [[own, /not prepared by a member/], [{ ...own, by: s.publicKey(carl) }, /not prepared by a member/], [{ ...own, by: a }, /did not prepare it/]]) {
    assert.throws(() => prepare(w, by, [anna, boris], { over: { newTeam: team } }), why);
  }
  const record = s.recordOf(w.account, null);
  const secretOf = (account, rec, pubs, threshold) => s.prepareTeam(anna, account, rec, pubs, threshold).epochSecret;
  const three = keysOf(anna, boris, dina);
  const twin = s.createAccount(w.account.genesis, POOL);
  const secrets = [secretOf(w.account, record, three, 2), secretOf(w.account, record, three, 3), secretOf(w.account, 5n, three, 2),
    secretOf(w.account, record, keysOf(anna, boris, carl), 2), secretOf(twin, record, three, 2)];
  assert.equal(new Set(secrets).size, secrets.length);
  assert.throws(() => prepare(w, device(w, anna), [dina, eve]), /nobody stays/);
});

test('a hidden payment before a change makes it invalid; prepared again, it hands everything on', () => {
  const w = base();
  const hidden = pay(10);
  const signed = sign(w, hidden, [boris, carl]);
  const { full } = prepare(w, device(w, anna), [anna, carl, dina]);
  const approvals = approveChange(w, full, [anna, carl]);
  const early = publish(plan(w, device(w, anna), full, approvals, []));
  send(w, device(w, carl), hidden, signed);
  assert.throws(() => plan(w, device(w, anna), full, approvals, []), /another record/);
  assert.throws(() => approveChange(w, full, [anna]), /another record/);
  assert.throws(() => accept(w, early), /used nullifier/);
  assert.throws(() => send(w, device(w, carl), hidden, signed), /used nullifier/);
  change(w, device(w, anna), [anna, carl, dina], [anna, carl], []);
  for (const sk of [anna, dina]) assert.equal(sum(purse(w, device(w, sk))), 990n);
  const all = pay(990);
  send(w, device(w, dina), all, sign(w, all, [anna, dina]));
});

test('a list of money with a gap or a wrong note is signed by nobody who knows better', () => {
  const w = base();
  const p = pay(10);
  send(w, device(w, anna), p, sign(w, p, [anna, carl]));
  const next = [carl, dina, eve];
  const c = device(w, carl);
  const [good] = look(w, c).change;
  assert.throws(() => prepare(w, c, next, { over: { money: [] } }), /does not get all the money/);
  const { full } = prepare(w, c, next, { over: { money: [] }, blind: [carl] });
  for (const sk of [anna, boris]) assert.throws(() => approveChange(w, full, [sk]), /does not get all the money/);
  for (const lie of [{ value: 991n }, { secret: 5n }, { index: 0 }, { index: 999 }, { app: 5n }]) {
    assert.throws(() => prepare(w, c, next, { over: { money: [{ ...good, ...lie }] }, blind: [carl] }), /not in the pool/);
  }
  assert.throws(() => prepare(w, c, next, { over: { money: [good, good] } }), /twice/);
  assert.throws(() => prepare(w, c, next, { over: { money: undefined } }), /list of money/);
  assert.throws(() => approveChange(w, { ...full, money: [good] }, [anna]), /not every member/);
});

test('invitations are compared with the registry and the pool', () => {
  const w = base();
  const { account } = w;
  const all = entries(account.genesis.pubs);
  const entry = entryOf(account);
  assert.throws(() => s.invitation(account, undefined, all), /not registered yet/);
  assert.throws(() => s.invitation(account, { ...entry, nkCommit: 5n }, all), /another entry/);
  assert.throws(() => s.invitation(account, entry, all.slice(0, 2)), /member 3 has no private address/);
  const invite = wire(s.invitation(account, entry, all));
  const me = s.publicKey(boris);
  assert.equal(s.acceptInvitation(invite, me, POOL, entry, all).id, account.id);
  assert.throws(() => s.acceptInvitation(invite, me, [1n, 2n], entry, all), /another pool/);
  assert.throws(() => s.acceptInvitation(invite, s.publicKey(dina), POOL, entry, all), /not in the team/);
  assert.throws(() => s.acceptInvitation({ ...invite, epochSecret: 5n }, me, POOL, entry, all), /another entry/);
  // Somebody joins after a change.
  change(w, device(w, anna), [anna, carl], [anna, boris]);
  const d = device(w, anna);
  const { record } = look(w, d);
  const join = wire(s.joinInvitation(d.account, record, d.history));
  for (const secret of [account.genesis.epochSecret, record.policy.epochSecret, anna]) assert(!s.toMessage(join).includes(String(secret)));
  assert.equal(s.acceptJoin(join, POOL, entry, leafAt(w)).now.hash, record.policy.hash);
  const alien = s.publicTeam(s.openTeam(keysOf(carl, dina), 2));
  for (const lie of [{ index: 0 }, { index: 99 }, { index: undefined }, { blind: 5n }, { now: alien }]) {
    assert.throws(() => s.acceptJoin({ ...join, ...lie }, POOL, entry, leafAt(w)), /not in the pool|bad place/);
  }
});

test('false or lost former teams give a warning and stop nobody', () => {
  const w = base();
  change(w, device(w, anna), [anna, carl], [anna, boris]);
  change(w, device(w, anna), [anna, dina], [anna, carl]);
  const d = device(w, anna);
  const seen = look(w, d);
  const now = seen.record.policy;
  // The own secrets are enough to find the records of the former teams in the pool.
  const found = seen.records.filter((r) => r.policy.hash !== now.hash).map((r) => ({ team: s.publicTeam(r.policy), blind: r.blind, index: r.index }));
  assert.equal(found.length, 1);
  assert.equal(s.formerTeams(d.account, now, { history: found, leafAt: leafAt(w) }).warnings.length, 0);
  const warn = (history, at = leafAt(w)) => s.formerTeams(d.account, now, { history, leafAt: at }).warnings.length;
  assert.equal(warn(d.history), 0);
  assert.equal(warn([]), 1);
  for (const history of [[{ ...d.history[0], index: 0 }], [null, 'x', {}]]) assert(warn(history) >= 1);
  assert(warn(d.history, () => undefined) >= 1);
  for (const x of w.devices.values()) x.history = [];
  const { full } = prepare(w, d, [anna, dina]);
  assert.equal(s.checkTeamChange(d.account, full, anna, context(w, d, full)).warnings.length, 1);
  change(w, d, [anna, dina, eve], [anna, dina]);
});

test('a member who was told nothing finds the record and the change; a removed member finds nothing new', () => {
  const w = base();
  const gone = wire(device(w, carl));
  for (let i = 0; i < 3; i++) { const p = pay(10); send(w, device(w, carl), p, sign(w, p, [boris, carl])); }
  assert.equal(sum(purse(w, device(w, anna))), 970n);
  change(w, device(w, anna), [anna, boris], [anna, boris]);
  const p = pay(70);
  send(w, device(w, boris), p, sign(w, p, [anna, boris]));
  const seen = look(w, gone);
  assert.equal(seen.record, undefined);
  assert.equal(seen.change.length, 0);
  assert.equal(sum(purse(w, device(w, anna))), 900n);
  const { signals } = w.operations.at(-1);
  assert.throws(() => s.readChange(signals, gone.account, { ...gone.teams[0], viewPub: device(w, anna).teams[1].viewPub }, [ASSET]), /unknown token/);
});

test('money spent by the open exit is not counted', () => {
  const w = base();
  const p = pay(10);
  send(w, device(w, anna), p, sign(w, p, [anna, boris]));
  const d = device(w, anna);
  const { change: [note], record } = look(w, d);
  const spent = [s.noteNullifier(d.account, note)];
  assert.equal(s.scan(d.account, d.teams, w.operations, { assets: [ASSET], spent }).change.length, 0);
  const opening = s.exitOpening(d.account, record, note);
  assert.equal(BigInt(`0x${opening.note.value}`), 990n);
  assert.equal(opening.account.state_leaf, record.index);
  assert(!JSON.stringify(opening).includes(device(w, anna).teams[0].epochSecret.toString(16)));
  assert.throws(() => s.exitOpening(d.account, record, { ...note, nkCommit: 5n }), /not money of the account/);
});

test('change in an unknown token is reported and does not hide the record', () => {
  const w = base();
  const strange = [1n, 2n];
  const note = deposit(w, 500, strange);
  const r = s.createRequest({ payouts: [payout(100, shop, { asset: strange })] });
  send(w, device(w, anna), r, sign(w, r, [anna, boris]), [note]);
  const seen = look(w, device(w, boris));
  assert.equal(seen.record.index, w.operations[0].at + 2);
  assert.deepEqual(seen.unread, [w.operations[0].at + 1]);
  const d = device(w, boris);
  assert.equal(sum(s.scan(d.account, d.teams, w.operations, { assets: [ASSET, strange] }).change), 400n);
});

test('notes that do not cover the request, change in two tokens and one note twice are refused', () => {
  const w = base();
  const other = deposit(w, 500, [1n, 2n]);
  const by = device(w, anna);
  const [note] = w.deposits;
  const attempt = (value, notes) => { const r = pay(value); return plan(w, by, r, sign(w, r, [anna, boris]), notes); };
  assert.throws(() => attempt(1001, [note]), /do not cover/);
  assert.throws(() => attempt(10, [note, other]), /two tokens/);
  assert.throws(() => attempt(10, [note, note]), /two different notes/);
  assert.throws(() => attempt(10, [note, other, note]), /two different notes/);
  attempt(1000, [note, other]);
});

test('a payment to the address is opened by every member, and a note that could never be spent throws', async () => {
  const w = base();
  const d = device(w, boris);
  const eph = 99n;
  const fields = (value, accumulator) => [value, ...ASSET, 7n, s.poseidon(eph), 101n, accumulator];
  const incoming = (to, value, accumulator = 0n) => {
    const plain = fields(value, accumulator);
    const note = { value, secret: s.poseidon(eph), nullifier: 7n, ...to, asset: ASSET, app: 101n };
    return { leaf: s.noteLeaf(note), index: 4, ephemeralKey: s.publicKey(eph), ...s.encryptNote(to.pub, eph, plain) };
  };
  const got = s.openIncomingNote(d.account, incoming(w.account.address, 25n));
  assert.equal(got.value, 25n);
  assert.equal(got.index, 4);
  // A copy kept without the tag: the owner computes it, for a stranger it stays meaningless.
  const { tag, ...kept } = incoming(w.account.address, 25n);
  assert.equal(s.noteTag(d.account, kept), tag);
  assert.throws(() => { const other = incoming(shop, 25n); s.openIncomingNote(d.account, { ...other, tag: s.noteTag(d.account, other) }); });
  assert.equal(s.openIncomingNote(d.account, incoming(shop, 25n)), undefined);
  assert.equal(s.openIncomingNote(d.account, incoming(w.account.address, 0n)), undefined);
  assert.throws(() => s.openIncomingNote(d.account, incoming(w.account.address, 25n, 1n)), /accumulator/);
  assert.throws(() => s.openIncomingNote(d.account, { ...incoming(w.account.address, 25n), leaf: 5n }), /published leaf/);
  assert.throws(() => s.openIncomingNote(d.account, incoming({ ...w.account.address, nkCommit: 6n }, 25n)), /published leaf/);
});

test('a payout to the account with a garbage ciphertext is opened from the request', () => {
  const w = base();
  const p = s.createRequest({ payouts: [payout(10), payout(200, w.account.address)] });
  send(w, device(w, carl), p, sign(w, p, [boris, carl]));
  const d = device(w, boris);
  const own = s.ownPayouts(d.account, look(w, d).record.policy, wire(p), w.operations[0]);
  assert.equal(sum(own), 200n);
  assert.equal(own[0].index, w.operations[0].at + 3);
  const { full, joined } = prepare(w, d, [anna, boris, dina], { over: { money: [...look(w, d).change, ...own] } });
  send(w, d, full, approveChange(w, full, [anna, boris]), []);
  land(w, full, joined, null);
  for (const sk of [anna, dina]) assert.equal(sum(purse(w, device(w, sk))), 990n);
});

test('eight changes in a row: every member finds all the money, and the list holds only unspent notes', () => {
  const w = base();
  const all = [anna, boris, carl, dina, eve, frank];
  let spent = 0n;
  let team = [anna, boris, carl];
  for (let i = 0; i < 8; i++) {
    if (i % 4 === 0) {
      const p = pay(1);
      send(w, device(w, team[0]), p, sign(w, p, team.slice(0, 2)), purse(w, device(w, team[0])).slice(-1));
      spent += 1n;
    }
    const next = [0, 1, 2].map((k) => all[(i + k + 1) % 6]);
    const by = device(w, team[1]);
    const { full, joined } = prepare(w, by, next);
    const before = look(w, by).record;
    assert(full.money.length <= 1);
    send(w, by, full, approveChange(w, full, team.slice(0, 2)), i % 7 === 3 ? undefined : []);
    land(w, full, joined, before);
    team = next;
    for (const sk of team) assert.equal(sum(purse(w, device(w, sk))), 1000n - spent, `change ${i + 1}`);
  }
});

test('every secret of an operation is new, and nothing secret is in the ciphertext places anybody can read', () => {
  const w = base();
  const r = pay(100);
  const approvals = sign(w, r, [anna, boris]);
  const [one, two] = [plan(w, device(w, anna), r, approvals), plan(w, device(w, anna), r, approvals)];
  assert.notEqual(one.keys.auditEph, two.keys.auditEph);
  assert.notDeepEqual(one.witness.paddingRandoms, two.witness.paddingRandoms);
  assert.deepEqual(one.change, two.change);
  assert.deepEqual(one.keys.audit, AUDIT_KEY);
});
