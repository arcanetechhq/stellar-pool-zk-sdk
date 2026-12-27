import { field } from "./field";
import type { Note, PlacedNote, TeamRecord } from "./note";
import { hasSecrets, publicTeam, readAccount, readTeam, refuseTeam, type SharedAccount } from "./team";

/**
 * The open exit of the pool: no proof, no server, the members sign with their Stellar wallets. It publishes who the members are,
 * the threshold, the secret of the account and one note. The secrets of the teams stay hidden.
 */

const FIELD_HEX = 64;
const hex = (value: bigint): string => field(value).toString(16).padStart(FIELD_HEX, "0");
export interface KeyHex {
  x: string;
  y: string;
}
const key = ([x, y]: readonly [bigint, bigint]): KeyHex => ({ x: hex(x), y: hex(y) });

/** Arguments `note`, `leaf_index` and `account` of the pool method `public_output_shared`; 32-byte numbers are hex. */
export interface ExitOpening {
  note: Record<string, string>;
  leafIndex: number;
  account: {
    nullifier_key: string;
    genesis_policy: string;
    genesis_view: KeyHex;
    members: KeyHex[];
    threshold: number;
    epoch_commit: string;
    view: KeyHex;
    state_leaf: number | undefined;
    state_blind: string;
  };
}

const noteOpening = (note: Note): Record<string, string> => ({
  value: hex(note.value),
  secret: hex(note.secret),
  nullifier: hex(note.nullifier),
  owner_pub_x: hex(note.pub[0]),
  owner_pub_y: hex(note.pub[1]),
  owner_mode: hex(0n),
  nk_commit: hex(note.nkCommit),
  asset_hi: hex(note.asset[0]),
  asset_lo: hex(note.asset[1]),
  application_id: hex(note.app),
});

export function exitOpening(
  given: SharedAccount,
  record: TeamRecord | null,
  note: PlacedNote,
): ExitOpening {
  const account = readAccount(given);
  if (note.value <= 0n || note.nkCommit !== account.id) {
    throw new Error("shared account: this note is not money of the account");
  }
  const team = readTeam(record?.policy ?? account.genesis);
  if (!record && !hasSecrets(team)) refuseTeam("the record of the team in force is missing");
  const { pubs, threshold, epochCommit, viewPub } = publicTeam(team);
  return {
    note: noteOpening(note),
    leafIndex: note.index,
    account: {
      nullifier_key: hex(account.nk),
      genesis_policy: hex(account.genesis.hash),
      genesis_view: key(account.genesis.viewPub),
      members: pubs.map(key),
      threshold: Number(threshold),
      epoch_commit: hex(epochCommit),
      view: key(viewPub),
      state_leaf: record?.index,
      state_blind: hex(record?.blind ?? 0n),
    },
  };
}
