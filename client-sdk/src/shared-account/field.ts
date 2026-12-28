import { buildBabyjub, buildMimc7, buildPoseidon } from "circomlibjs";
import { BABYJUB_SUBGROUP_ORDER } from "../domain-separators";
import { BN254_SCALAR_MOD } from "../withdrawal-transaction-input";

/** Numbers, hashes and signatures of a shared account. Everything after {@link loadSharedAccounts} is synchronous. */

export type Pair = readonly [bigint, bigint];
/** EdDSA-Poseidon by a bare scalar, the form the circuits verify. */
export interface Signature {
  pub: Pair;
  R8: Pair;
  S: bigint;
}

type Element = unknown;
interface Field {
  e(value: bigint): Element;
  toObject(value: Element): bigint;
}
interface Curve {
  F: Field;
  Base8: [Element, Element];
  mulPointEscalar(point: Element[], scalar: bigint): [Element, Element];
  addPoint(a: Element[], b: Element[]): [Element, Element];
  inSubgroup(point: Element[]): boolean;
}
interface Primitives {
  curve: Curve;
  poseidon: (inputs: Element[]) => Element;
  mimc7: { F: Field; hash(message: Element, key: Element): Element };
}

export const HALF = 1n << 128n;
/** The pool counts money in `i128`. */
export const AMOUNT = 1n << 127n;
const COFACTOR = 8n;
const IDENTITY: Pair = [0n, 1n];

let loaded: Primitives | undefined;
let loading: Promise<void> | undefined;

/** Call once and wait before any other function of a shared account. */
export function loadSharedAccounts(): Promise<void> {
  loading ??= Promise.all([
    buildBabyjub(),
    buildPoseidon(),
    buildMimc7(),
  ]).then(([curve, poseidon, mimc7]) => {
    loaded = { curve, poseidon, mimc7 } as unknown as Primitives;
  });
  return loading;
}

function primitives(): Primitives {
  if (!loaded) {
    throw new Error("shared account: wait for loadSharedAccounts() first");
  }
  return loaded;
}

/** The only way a number from outside gets in: a whole number below `limit`, in one written form. */
export function field(
  value: unknown,
  name = "number",
  limit: bigint = BN254_SCALAR_MOD,
): bigint {
  const canonical =
    typeof value === "bigint" ||
    (typeof value === "number" && Number.isSafeInteger(value)) ||
    (typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value));
  const parsed = canonical ? BigInt(value as bigint | number | string) : -1n;
  if (parsed < 0n || parsed >= limit) {
    throw new Error(`shared account: bad ${name}`);
  }
  return parsed;
}

export function pair(
  value: unknown,
  name = "pair of numbers",
  limit?: bigint,
): Pair {
  if (!Array.isArray(value) || value.length !== 2) {
    throw new Error(`shared account: bad ${name}`);
  }
  return [field(value[0], name, limit), field(value[1], name, limit)];
}

export const scalar = (value: unknown, name = "key"): bigint => {
  const parsed = field(value, name, BABYJUB_SUBGROUP_ORDER);
  if (parsed === 0n) {
    throw new Error(`shared account: bad ${name}`);
  }
  return parsed;
};

export const mod = (value: bigint, by: bigint = BN254_SCALAR_MOD): bigint =>
  ((value % by) + by) % by;

/** Uniform below the subgroup order: 384 random bits leave no usable bias. Fits a field element too. */
export function randomScalar(): bigint {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(48));
  return (toBigInt(bytes) % (BABYJUB_SUBGROUP_ORDER - 1n)) + 1n;
}

export const toBigInt = (bytes: Uint8Array): bigint =>
  bytes.reduce((sum, byte) => (sum << 8n) | BigInt(byte), 0n);

/** The two halves of a raw 32-byte Stellar address. */
export function halves(bytes: Uint8Array): Pair {
  if (bytes.length !== 32) {
    throw new Error("shared account: an address has 32 bytes");
  }
  return [toBigInt(bytes.subarray(0, 16)), toBigInt(bytes.subarray(16))];
}

export function H(...inputs: bigint[]): bigint {
  const { curve, poseidon } = primitives();
  return curve.F.toObject(poseidon(inputs.map((v) => curve.F.e(v))));
}
export function mimc(message: bigint, key: bigint): bigint {
  const { F, hash } = primitives().mimc7;
  return F.toObject(hash.call(primitives().mimc7, F.e(message), F.e(key)));
}
export const chain = (inputs: bigint[]): bigint =>
  inputs.reduce((link, next) => H(link, next));

const inner = (p: Pair): Element[] => p.map((v) => primitives().curve.F.e(v));
const outer = (p: [Element, Element]): Pair => {
  const { F } = primitives().curve;
  return [F.toObject(p[0]), F.toObject(p[1])];
};

export const multiply = (point: Pair, by: bigint): Pair =>
  outer(primitives().curve.mulPointEscalar(inner(point), by));
const REMEMBERED = 512;

/** Teams are read again and again, and a curve multiplication is slow. Only pure functions of their one argument belong here. */
function remember<In, Out>(compute: (input: In) => Out, key: (input: In) => string): (input: In) => Out {
  const known = new Map<string, Out>();
  return (input) => {
    const name = key(input);
    const found = known.get(name);
    if (found !== undefined) return found;
    const result = compute(input);
    if (known.size >= REMEMBERED) known.clear();
    known.set(name, result);
    return result;
  };
}

const basePoint = (secret: bigint): Pair =>
  outer(primitives().curve.mulPointEscalar(primitives().curve.Base8, secret));
export const publicKey = remember(basePoint, String);
export const samePoint = (a: Pair, b: Pair): boolean =>
  a[0] === b[0] && a[1] === b[1];
/** A key and its mirror `(-x, y)` belong to one person: the secret of one gives the other. */
export const samePerson = (a: Pair, b: Pair): boolean => a[1] === b[1];

/** On the curve, in the subgroup of prime order, not the identity and not the point of order two. */
export const isKey = remember(
  (point: Pair) => point[0] !== 0n && primitives().curve.inSubgroup(inner(point)),
  String,
);

const challenge = (R8: Pair, pub: Pair, message: bigint): bigint =>
  COFACTOR * H(...R8, ...pub, message);

export function sign(secret: bigint, message: bigint): Signature {
  const pub = publicKey(secret);
  const nonce = randomScalar();
  const R8 = basePoint(nonce);
  const S = mod(
    nonce + challenge(R8, pub, message) * secret,
    BABYJUB_SUBGROUP_ORDER,
  );
  return { pub, R8, S };
}

export function verify(signature: Signature, message: bigint): boolean {
  try {
    const pub = pair(signature.pub, "key of a signer");
    const R8 = pair(signature.R8, "signature");
    const S = field(signature.S, "signature", BABYJUB_SUBGROUP_ORDER);
    if (!isKey(pub) || samePoint(R8, IDENTITY)) return false;
    const { curve } = primitives();
    if (!curve.inSubgroup(inner(R8))) return false;
    const right = curve.addPoint(
      inner(R8),
      inner(multiply(pub, challenge(R8, pub, message))),
    );
    return samePoint(basePoint(S), outer(right));
  } catch {
    return false;
  }
}
