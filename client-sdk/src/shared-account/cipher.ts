import { DOM_ENC, DOM_OUTPUT_NOTE_TAG } from "../domain-separators";
import { field, H, isKey, mimc, mod, multiply, type Pair } from "./field";
import { receiveNote, type PlacedNote } from "./note";
import type { SharedAccount } from "./team";

/** The same encryption as in `output-note-encryption.ts`, over the fields of a shared operation. */

const STREAM = 1n;

interface MessageKey {
  key: bigint;
  nonce: bigint;
}
/** ECDH is symmetric: the reader uses the own secret with the published key. */
function messageKey(point: Pair, secret: bigint): MessageKey {
  const [x, y] = multiply(point, secret);
  return { key: H(DOM_ENC, x), nonce: y };
}
/** All audit slots share one key, so each of them mixes in its number. */
const stream = ({ key, nonce }: MessageKey, at: number, slot?: number): bigint =>
  mimc(
    slot === undefined
      ? H(nonce, STREAM, BigInt(at))
      : H(nonce, STREAM, BigInt(slot), BigInt(at)),
    key,
  );

export function encryptFields(
  to: Pair,
  secret: bigint,
  fields: readonly bigint[],
  slot?: number,
): bigint[] {
  const key = messageKey(to, secret);
  return fields.map((value, at) => mod(value + stream(key, at, slot)));
}

/** A note for its owner. `fields`: amount, asset, nullifier, secret, application id, accumulator. */
export function encryptNote(
  to: Pair,
  secret: bigint,
  fields: readonly bigint[],
): Pick<PublishedNote, "ciphertext" | "tag"> {
  const { key, nonce } = messageKey(to, secret);
  return {
    ciphertext: encryptFields(to, secret, fields),
    tag: H(DOM_OUTPUT_NOTE_TAG, key, nonce, ...fields),
  };
}

/** One output of any operation of the pool. */
export interface PublishedNote {
  leaf: bigint;
  index: number;
  ephemeralKey: Pair;
  ciphertext: readonly bigint[];
  tag: bigint;
}

function readFields(
  incoming: bigint,
  { ephemeralKey, ciphertext }: Pick<PublishedNote, "ephemeralKey" | "ciphertext">,
): { plain: bigint[]; tag: bigint } {
  const key = messageKey(ephemeralKey, incoming);
  const plain = ciphertext.map((value, at) =>
    mod(field(value, "ciphertext") - stream(key, at)),
  );
  return { plain, tag: H(DOM_OUTPUT_NOTE_TAG, key.key, key.nonce, ...plain) };
}

/** The tag of a note that somebody else kept without it. It proves nothing: whether the note is real is seen from its leaf. */
export function noteTag(
  account: Pick<SharedAccount, "incoming">,
  note: Pick<PublishedNote, "ephemeralKey" | "ciphertext">,
): bigint | undefined {
  return isKey(note.ephemeralKey)
    ? readFields(account.incoming, note).tag
    : undefined;
}

/** A payment to the address of the account, or `undefined` if the note is for somebody else. A note for this account that could
 *  never be spent throws, so that it is not lost without a word. */
export function openIncomingNote(
  account: Pick<SharedAccount, "incoming" | "address">,
  note: PublishedNote,
): PlacedNote | undefined {
  if (!isKey(note.ephemeralKey)) return undefined;
  const { plain, tag } = readFields(account.incoming, note);
  if (tag !== note.tag) return undefined;
  // The address gets empty notes too: the record of a team with the same view key is one.
  if (plain[0] === 0n) return undefined;
  return { ...receiveNote(account.address, plain, note.leaf), index: note.index };
}
