// The numbers of one account, computed by the model of the circuit tests (tests/shared-account/known-answers.mjs of the contracts).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sharedAccount as s } from '../../dist/index.node.mjs';

await s.loadSharedAccounts();
const known = JSON.parse(readFileSync(new URL('./known-answers.json', import.meta.url), 'utf8'));
const same = (name, value) => assert.deepEqual(JSON.parse(JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? String(v) : v))), known[name], name);
const keys = (...secrets) => secrets.map((k) => s.publicKey(k));

const team = s.openTeam(keys(101n, 102n, 103n), 2, { epochSecret: 201n, viewSk: 202n });
const newTeam = s.openTeam(keys(101n, 104n), 2, { epochSecret: 203n, viewSk: 204n });
const account = s.createAccount(team, [1n, 2n], 301n);
const record = { policy: team, blind: 401n, index: 6 };
const shop = s.ownerOf(302n);
const asset = known.asset.map(BigInt);
const escrow = { nonce: 501n, to: [502n, 503n] };
const app = 101n;
const payment = s.readRequest({
  id: 601n,
  payouts: [{ to: s.escrowOwner(escrow), value: 30n, asset, app, escrow }, { to: shop, value: 40n, asset, app }],
  withdrawal: { value: 5n, asset, to: [504n, 505n] },
});
const empty = (secret) => ({ to: { pub: s.publicKey(secret), nkCommit: 0n }, value: 0n, asset: [0n, 0n], app: 0n });
const change = {
  id: 602n, payouts: [empty(701n), empty(702n)], withdrawal: { value: 0n, asset: [0n, 0n], to: [0n, 0n] },
  newTeam, record: s.recordOf(account, record), money: [],
};
const note = { value: 70n, secret: 801n, nullifier: 802n, ...account.address, asset, app, index: 9 };

same('viewPub', team.viewPub);
same('teamHash', team.hash);
same('accountId', account.id);
same('shop', shop);
same('escrowOwner', s.escrowOwner(escrow).pub);
same('noteLeaf', s.noteLeaf(note));
same('escrowLeaf', s.noteLeaf({ ...note, escrow }));
same('noteNullifier', s.noteNullifier(account, note));
same('stateLeaf', s.stateLeaf(account, team, 401n));
same('genesisRecord', s.recordOf(account, null));
same('laterRecord', s.recordOf(account, record));
same('mark', s.markOf(account, 601n));
same('payment', s.approvalMessage(account, payment, team));
same('teamChange', s.approvalMessage(account, change, team));
same('payouts', [0, 1].map((k) => s.noteLeaf(s.payoutNote(account, payment, team.epochSecret, k))));
console.log('shared account known answers: ok');
process.exit(0);
