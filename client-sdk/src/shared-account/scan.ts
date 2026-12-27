import { field, type Pair } from "./field";
import {
  derivedSecrets,
  markOf,
  noteLeaf,
  noteNullifier,
  readChange,
  readNotes,
  recordOf,
  signalAt,
  SIGNAL,
  stateLeaf,
  type PlacedNote,
  type TeamRecord,
} from "./note";
import { payoutNote, type SharedRequest } from "./request";
import { hasSecrets, readAccount, readTeam, refuseTeam, type OpenTeam, type SharedAccount } from "./team";

/** One accepted operation of the pool with the shared circuit. `at` is the place of its first leaf. */
export interface PublishedOperation {
  signals: readonly bigint[];
  at: number;
}
export interface ScanResult {
  /** `null` before the first operation, `undefined` if the team in force is one this person has no secrets of. */
  record: TeamRecord | null | undefined;
  /** Records found with the given teams, in the order of the operations. The teams of the earlier ones are the former teams. */
  records: TeamRecord[];
  /** Unspent change. Payments to the address are opened with `openIncomingNote`, not here. */
  change: PlacedNote[];
  /** Places of a change in an unknown token. */
  unread: number[];
}

const NULLIFIERS = 4;

/** Everything a member finds alone in the published operations. No request and no help of the sender is needed.
 *  `handed`: the notes from the list of the last team change. `spent`: nullifiers used by the open exit. */
export function scan(
  given: SharedAccount,
  teams: readonly OpenTeam[],
  operations: readonly PublishedOperation[],
  options: {
    assets: readonly Pair[];
    handed?: readonly PlacedNote[];
    spent?: readonly bigint[];
  },
): ScanResult {
  const account = readAccount(given);
  const open = teams.map(readTeam).filter(hasSecrets);
  const used = new Set([
    ...operations.flatMap((o) => o.signals.slice(0, NULLIFIERS)),
    ...(options.spent ?? []),
  ]);
  const notes = new Map(
    readNotes(account, options.handed ?? []).map((n) => [n.index, n]),
  );
  const records: TeamRecord[] = [];
  const unread: number[] = [];
  for (const { signals, at } of operations) {
    const mark = signalAt(signals, SIGNAL.payment);
    const leaf = signalAt(signals, SIGNAL.record);
    const mine = open
      .map((policy) => ({
        policy,
        blind: derivedSecrets(policy.epochSecret, mark).blind,
      }))
      .find(({ policy, blind }) => stateLeaf(account, policy, blind) === leaf);
    if (!mine) continue;
    records.push({ ...mine, index: at + 2 });
    const index = at + 1;
    try {
      notes.set(index, {
        ...readChange(signals, account, mine.policy, options.assets),
        index,
      });
    } catch {
      unread.push(index);
    }
  }
  const first =
    open.some((team) => team.hash === account.genesis.hash) &&
    !used.has(recordOf(account, null));
  return {
    record: first ? null : records.find((r) => !used.has(recordOf(account, r))),
    records,
    change: [...notes.values()].filter(
      (n) => n.value > 0n && !used.has(noteNullifier(account, n)),
    ),
    unread,
  };
}

/** Payouts of a known request to the account itself. Everybody opens them with `openIncomingNote`; this is for the case that the
 *  sender published garbage. */
export function ownPayouts(
  account: SharedAccount,
  next: Pick<OpenTeam, "epochSecret">,
  request: SharedRequest,
  { signals, at }: PublishedOperation,
): PlacedNote[] {
  if (signalAt(signals, SIGNAL.payment) !== markOf(account, request.id)) return [];
  return ([0, 1] as const)
    .map((which) => ({
      ...payoutNote(account, request, next.epochSecret, which),
      index: at + which * 3,
    }))
    .filter(
      (note, which) =>
        note.value > 0n &&
        note.nkCommit === account.id &&
        noteLeaf(note) === signalAt(signals, SIGNAL.commitments + which * 3),
    );
}

/** The public tree of the pool, as far as the rules of a shared account need it. */
export type LeafAt = (index: number) => bigint | undefined;

export function requireLeaf(leafAt: LeafAt, index: number, leaf: bigint, why: string): void {
  const stored = leafAt(Number(field(index, "place in the pool")));
  if (stored === undefined || stored !== leaf) refuseTeam(why);
}
