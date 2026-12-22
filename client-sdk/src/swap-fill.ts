import { StrKey } from "@stellar/stellar-sdk";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { buildPoseidon } from "circomlibjs";
import {
  DOM_SWAP_CONTEXT_V1,
  DOM_SWAP_FILL_V1,
  DOM_SWAP_OWNER_V1,
  DOM_SWAP_SESSION_KEYS_V1,
  DOM_SWAP_TERMS_V1,
} from "./domain-separators";
import {
  BN254_SCALAR_MOD,
  ed25519PubkeyPayloadHexToWithdrawFrDecimals,
  randomFrDecimal,
  stellarContractAddressToAssetFrDecimals,
} from "./withdrawal-transaction-input";

/**
 * Exact two-party swap terms that both leg proofs open to one public Fill ID.
 *
 * The encoding is a proposal until the swap-leg circuit and the pool reproduce it;
 * see `docs/adr/0002-dual-proof-fill.md`.
 */

/** Input notes one participant can spend in the 2x2 leg. */
export const SWAP_LEG_MAX_INPUT_NOTES = 2;

const MAX_AMOUNT_EXCLUSIVE = 1n << 127n;
const MAX_SESSION_ID_EXCLUSIVE = 1n << 128n;
const MAX_LEDGER = 0xffff_ffff;
const DISCLOSURE_SHIFT = 1n << 32n;

export type SwapRole = "maker" | "taker";

export interface SwapOwnerPublicKey {
  x: bigint;
  y: bigint;
}

export interface SwapFillParty {
  /** From {@link swapOwnerCommitment}. The counterparty sees this, never the owner key. */
  ownerCommitment: bigint;
  /** Asset contract (`C...`) this party gives. */
  sellAsset: string;
  /** Exact quantity this party gives, in base units. */
  sellAmount: bigint;
  /**
   * One-time Ed25519 public key (64 hex chars) that consents to this party's leg.
   * Either party's key can also cancel the Fill before it settles.
   */
  sessionPublicKeyHex: string;
  /** Whether this party consented to disclose a verified identity to the counterparty. */
  disclosesIdentity: boolean;
}

export interface SwapFill {
  networkPassphrase: string;
  poolContract: string;
  maker: SwapFillParty;
  taker: SwapFillParty;
  sessionId: bigint;
  /** Hides low-entropy terms behind the public Fill ID. Shared by the two parties only. */
  salt: bigint;
  /** The Fill is executable only while the current ledger is below this one. */
  expirationLedger: number;
}

/** Where and in which negotiation an owner commitment is valid. */
export type SwapContext = Pick<
  SwapFill,
  "networkPassphrase" | "poolContract" | "sessionId"
>;

/** Everything a pool needs to recompute the Fill ID without learning the terms. */
export interface SwapFillCommitment {
  fillId: bigint;
  termsCommitment: bigint;
  sessionKeysCommitment: bigint;
  disclosurePolicy: bigint;
}

export interface SwapLegPlan {
  receiveAsset: string;
  receiveAmount: bigint;
  changeAsset: string;
  changeAmount: bigint;
}

type Limbs = [bigint, bigint];

interface Poseidon {
  (inputs: bigint[]): unknown;
  F: { toString(value: unknown): string };
}

let poseidonPromise: Promise<Poseidon> | undefined;

function hash(poseidon: Poseidon, inputs: bigint[]): bigint {
  return BigInt(poseidon.F.toString(poseidon(inputs)));
}

/** `Poseidon3` chain: each link absorbs one pair, like the note commitment. */
function chain(poseidon: Poseidon, domain: bigint, pairs: Limbs[]): bigint {
  return pairs.reduce((link, pair) => hash(poseidon, [link, ...pair]), domain);
}

function loadPoseidon(): Promise<Poseidon> {
  poseidonPromise ??= buildPoseidon() as Promise<Poseidon>;
  return poseidonPromise;
}

function limbsFromHex32(hex: string): Limbs {
  const { hi, lo } = ed25519PubkeyPayloadHexToWithdrawFrDecimals(hex);
  return [BigInt(hi), BigInt(lo)];
}

function contractLimbs(address: string, label: string): Limbs {
  if (!StrKey.isValidContract(address)) {
    throw new Error(`swap fill: ${label} is not a contract address`);
  }
  const [hi, lo] = stellarContractAddressToAssetFrDecimals(address);
  return [BigInt(hi), BigInt(lo)];
}

/** Rejects non-canonical values: two integers equal mod r must not share a Fill ID. */
function requireNonZeroField(value: bigint, label: string): bigint {
  if (value <= 0n || value >= BN254_SCALAR_MOD) {
    throw new Error(`swap fill: ${label} is not a non-zero field element`);
  }
  return value;
}

function requireAmount(value: bigint, label: string): bigint {
  if (value <= 0n || value >= MAX_AMOUNT_EXCLUSIVE) {
    throw new Error(`swap fill: ${label} is out of range`);
  }
  return value;
}

function sessionKeyLimbs(hex: string): Limbs {
  if (!/^[0-9a-f]{64}$/.test(hex) || /^0{64}$/.test(hex)) {
    throw new Error("swap fill: session public key is not 32 lowercase hex bytes");
  }
  return limbsFromHex32(hex);
}

/** The role number used in both proofs, the signed messages and `cancel_swap`. */
export function swapRoleNumber(role: SwapRole): 1 | 2 {
  switch (role) {
    case "maker":
      return 1;
    case "taker":
      return 2;
    default:
      throw new Error("swap role must be maker or taker");
  }
}

function assertDistinctParties({ maker, taker }: SwapFill): void {
  if (maker.sellAsset === taker.sellAsset) {
    throw new Error("swap fill: both parties sell the same asset");
  }
  if (maker.ownerCommitment === taker.ownerCommitment) {
    throw new Error("swap fill: both parties use the same owner commitment");
  }
  if (maker.sessionPublicKeyHex === taker.sessionPublicKeyHex) {
    throw new Error("swap fill: both parties use the same session key");
  }
}

function requireSessionId(sessionId: bigint): bigint {
  if (sessionId <= 0n || sessionId >= MAX_SESSION_ID_EXCLUSIVE) {
    throw new Error("swap fill: session id is out of range");
  }
  return sessionId;
}

function requireExpiration(ledger: number): bigint {
  if (!Number.isInteger(ledger) || ledger <= 0 || ledger > MAX_LEDGER) {
    throw new Error("swap fill: expiration ledger is out of range");
  }
  return BigInt(ledger);
}

/** The pool derives this value itself, so no caller can move a Fill to another pool or network. */
function contextHash(poseidon: Poseidon, context: SwapContext): bigint {
  if (context.networkPassphrase.length === 0) {
    throw new Error("swap fill: network passphrase is empty");
  }
  const network = bytesToHex(
    sha256(new TextEncoder().encode(context.networkPassphrase)),
  );
  return chain(poseidon, DOM_SWAP_CONTEXT_V1, [
    limbsFromHex32(network),
    contractLimbs(context.poolContract, "pool"),
  ]);
}

function termsPairs({ maker, taker, sessionId, salt }: SwapFill): Limbs[] {
  return [
    [requireSessionId(sessionId), requireNonZeroField(salt, "salt")],
    [
      requireNonZeroField(maker.ownerCommitment, "maker owner commitment"),
      requireNonZeroField(taker.ownerCommitment, "taker owner commitment"),
    ],
    contractLimbs(maker.sellAsset, "maker asset"),
    contractLimbs(taker.sellAsset, "taker asset"),
    [
      requireAmount(maker.sellAmount, "maker amount"),
      requireAmount(taker.sellAmount, "taker amount"),
    ],
  ];
}

/** Uniform non-zero salt for an owner commitment or a Fill. Never reuse one across swaps. */
export function randomSwapSalt(): bigint {
  const salt = BigInt(randomFrDecimal());
  return salt === 0n ? randomSwapSalt() : salt;
}

/** Random non-zero 128-bit session id. */
export function randomSwapSessionId(): bigint {
  const id = randomSwapSalt() % MAX_SESSION_ID_EXCLUSIVE;
  return id === 0n ? randomSwapSessionId() : id;
}

/**
 * Salted commitment to a private owner key for one network, pool, session and role.
 * A fresh salt per swap keeps two swaps by one owner unlinkable.
 */
export async function swapOwnerCommitment(
  context: SwapContext,
  owner: SwapOwnerPublicKey,
  role: SwapRole,
  salt: bigint,
): Promise<bigint> {
  const poseidon = await loadPoseidon();
  return chain(poseidon, DOM_SWAP_OWNER_V1, [
    [contextHash(poseidon, context), requireSessionId(context.sessionId)],
    [
      requireNonZeroField(owner.x, "owner x"),
      requireNonZeroField(owner.y, "owner y"),
    ],
    [BigInt(swapRoleNumber(role)), requireNonZeroField(salt, "owner salt")],
  ]);
}

/**
 * Validates the Fill and derives its public ID.
 *
 * Private terms sit under a salted inner commitment. Network, pool, expiry, disclosure
 * and both session keys sit in the outer links, so a pool can supply the first two itself
 * and check expiry, consent and cancellation without seeing an asset, amount or owner.
 */
export async function commitSwapFill(fill: SwapFill): Promise<SwapFillCommitment> {
  assertDistinctParties(fill);
  const { maker, taker } = fill;
  const makerSessionKey = sessionKeyLimbs(maker.sessionPublicKeyHex);
  const takerSessionKey = sessionKeyLimbs(taker.sessionPublicKeyHex);
  const expiration = requireExpiration(fill.expirationLedger);
  const terms = termsPairs(fill);

  const poseidon = await loadPoseidon();
  const termsCommitment = chain(poseidon, DOM_SWAP_TERMS_V1, terms);
  const sessionKeysCommitment = chain(poseidon, DOM_SWAP_SESSION_KEYS_V1, [
    [hash(poseidon, makerSessionKey), hash(poseidon, takerSessionKey)],
  ]);
  const disclosurePolicy =
    (maker.disclosesIdentity ? 1n : 0n) | (taker.disclosesIdentity ? 2n : 0n);
  const fillId = chain(poseidon, DOM_SWAP_FILL_V1, [
    [contextHash(poseidon, fill), termsCommitment],
    [expiration + DISCLOSURE_SHIFT * disclosurePolicy, sessionKeysCommitment],
  ]);
  return { fillId, termsCommitment, sessionKeysCommitment, disclosurePolicy };
}

/** Throws unless this wallet's own key and salt open its side of the Fill. */
export async function assertSwapFillOwner(
  fill: SwapFill,
  role: SwapRole,
  owner: SwapOwnerPublicKey,
  salt: bigint,
): Promise<void> {
  const expected = await swapOwnerCommitment(fill, owner, role, salt);
  if (fill[role].ownerCommitment !== expected) {
    throw new Error("swap fill: owner commitment does not open to this wallet");
  }
}

/** Output values of one participant's 2x2 leg. A zero change becomes a padding note. */
export function planSwapLeg(
  fill: SwapFill,
  role: SwapRole,
  inputAmounts: readonly bigint[],
): SwapLegPlan {
  if (
    inputAmounts.length === 0 ||
    inputAmounts.length > SWAP_LEG_MAX_INPUT_NOTES
  ) {
    throw new Error(
      `swap leg: expected 1 to ${SWAP_LEG_MAX_INPUT_NOTES} input notes`,
    );
  }
  const own = fill[role];
  const counterparty = fill[role === "maker" ? "taker" : "maker"];
  const available = inputAmounts.reduce(
    (sum, amount) => sum + requireAmount(amount, "input note amount"),
    0n,
  );
  const sold = requireAmount(own.sellAmount, `${role} amount`);
  if (available < sold) {
    throw new Error("swap leg: input notes do not cover the sold amount");
  }
  return {
    receiveAsset: counterparty.sellAsset,
    receiveAmount: requireAmount(counterparty.sellAmount, "received amount"),
    changeAsset: own.sellAsset,
    changeAmount: available - sold,
  };
}
