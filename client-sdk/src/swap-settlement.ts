import { Address, hash, StrKey } from "@stellar/stellar-sdk";
import { swapRoleNumber, type SwapFill, type SwapRole } from "./swap-fill";
import { BN254_SCALAR_MOD } from "./withdrawal-transaction-input";

/**
 * Byte strings that session keys and the KYT service sign for a private swap.
 *
 * The pool rebuilds each of them in `contract/pool/src/private_swap/mod.rs`. Signing needs only the
 * public Fill ID and one leg's package, never note openings, owner keys or salts.
 */

const CONSENT_DOMAIN = "ArcanePrivateSwapConsent/v1";
const CANCEL_DOMAIN = "ArcanePrivateSwapCancel/v1";
const PASSAGE_DOMAIN = "ArcanePrivateSwapPassage/v1";

/** The Stellar SDK returns a plain `Uint8Array`, whose `toString("hex")` is not hex. */
const sha256Buffer = (bytes: Uint8Array): Buffer => Buffer.from(hash(bytes));

const HASH_BYTES = 32;
const PROOF_BYTES = 256;

export type SwapDomain = Pick<SwapFill, "networkPassphrase" | "poolContract">;

/** What one participant hands to the relay. `signals` stop before the four the pool appends. */
export interface SwapLegPackage {
  proof: Uint8Array;
  signals: Uint8Array;
  ciphertext: Uint8Array;
}

export interface SwapPassage {
  fillId: bigint;
  /** The account that submits and pays. An approval for one relayer is useless to another. */
  relayer: string;
  role: SwapRole;
  leg: SwapLegPackage;
}

function fillIdBytes(fillId: bigint): Buffer {
  if (fillId <= 0n || fillId >= BN254_SCALAR_MOD) {
    throw new Error("swap settlement: Fill ID is not a non-zero field element");
  }
  return Buffer.from(fillId.toString(16).padStart(2 * HASH_BYTES, "0"), "hex");
}

function domainMessage(domain: string, at: SwapDomain, fillId: bigint): Buffer {
  if (at.networkPassphrase.length === 0) {
    throw new Error("swap settlement: network passphrase is empty");
  }
  return Buffer.concat([
    Buffer.from(domain, "utf8"),
    sha256Buffer(Buffer.from(at.networkPassphrase, "utf8")),
    StrKey.decodeContract(at.poolContract),
    fillIdBytes(fillId),
  ]);
}

/** Commits to the exact proof, public signals and ciphertext of one leg. */
export function swapPackageHash(leg: SwapLegPackage): Buffer {
  if (leg.proof.length !== PROOF_BYTES) {
    throw new Error(`swap settlement: proof is not ${PROOF_BYTES} bytes`);
  }
  const parts = [leg.proof, leg.signals, leg.ciphertext];
  return sha256Buffer(
    Buffer.concat(parts.map((part) => sha256Buffer(Buffer.from(part)))),
  );
}

/** The message a participant's one-time session key signs to consent to their own leg. */
export function swapConsentMessage(
  at: SwapDomain,
  fillId: bigint,
  role: SwapRole,
  leg: SwapLegPackage,
): Buffer {
  return Buffer.concat([
    domainMessage(CONSENT_DOMAIN, at, fillId),
    Buffer.from([swapRoleNumber(role)]),
    swapPackageHash(leg),
  ]);
}

/**
 * The message either party's session key signs to close an unsettled Fill. Pass the signer's
 * `swapRoleNumber` to `cancel_swap` with the signature.
 */
export function swapCancelMessage(at: SwapDomain, fillId: bigint): Buffer {
  return domainMessage(CANCEL_DOMAIN, at, fillId);
}

/**
 * The 32-byte passage ID (hex) that KYT approves for one leg: this Fill, relayer, role and exact
 * package. A settlement needs one approval per leg. Pass each ID to
 * `buildKytPassageAuthorization`.
 */
export function swapPassageId(at: SwapDomain, passage: SwapPassage): string {
  return sha256Buffer(
    Buffer.concat([
      domainMessage(PASSAGE_DOMAIN, at, passage.fillId),
      Address.fromString(passage.relayer).toScVal().toXDR(),
      Buffer.from([swapRoleNumber(passage.role)]),
      swapPackageHash(passage.leg),
    ]),
  ).toString("hex");
}
