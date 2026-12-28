import { measureStage } from "./measure-stage";
import { loadWasm } from "./wasm";
import { proveGroth16Parallel } from "./groth16/prove";
import { createGroth16Pool } from "./groth16/pool";
import { openProver } from "./groth16/prover-host";
import type { ProverHost } from "./groth16/prover-protocol";
import type { Groth16Pool } from "./groth16/protocol";
import { resolveCircuitArtifacts } from "./circuit-artifacts";
import type {
  CoinData,
  GeneratedCoin,
  LeanImtProof,
  LeanImtSnapshot,
  SDKOptions,
  StateFile,
  WithdrawMerkleWitness,
  WithdrawResult,
} from "./types";
import {
  decodeDecodedEphemeralKey as decodeDecodedEphemeralKeyBech,
  decodeDepositorSharedSecretPreimage as decodeDepositorPreimageBech,
  encodeDecodedEphemeralKey as encodeDecodedEphemeralKeyBech,
  encodeDepositorSharedSecretPreimage as encodeDepositorPreimageBech,
  generateRandomScalarHex32,
  type DecodedDepositorSharedSecretPreimage,
  type DecodedEphemeralKey,
  type EncodedDepositorSharedSecretPreimage,
  type EncodedEphemeralKey,
} from "./ephemeral-key";
import {
  sharedSecretFromDepositorPreimage as sharedSecretFromDepositorPreimageFn,
  sharedSecretFromRecipientPreimage as sharedSecretFromRecipientPreimageFn,
  type SharedSecret,
} from "./shared-secret";
import { encodeStealthAddress } from "./stealth-address";
import {
  buildStealthAddressSignMessage as formatStealthAddressSignMessage,
  DEFAULT_STEALTH_SIGN_NONCE,
  type SpendScalarDomain,
} from "./stealth-sign-message";
import { requireNkCommit } from "./nullifier-key";
import { stealthAddressFromStellarSignature } from "./stealth-signature";
import type { DecodedRecipientSharedSecretPreimage } from "./stealth-address";
import {
  buildTransactionWitnessInput,
  randomFrDecimal,
  randomFrDecimal253,
  recipientPublicKeysDecimalFromStealthAddress,
  withdrawObjectFromMerkleWitness,
  type DepositObject,
  type DepositSlot,
  type TransactionPublicLegParams,
  type WasmEcdhPointFns,
  type WithdrawalProofPublicParams,
  type WithdrawSlot,
} from "./withdrawal-transaction-input";
import {
  DEFAULT_APPLICATION_ID,
  DEMO_AUDIT_PUBLIC_KEY,
  resolveTransactionAuditParams,
  type TransactionAuditParams,
} from "./transaction-audit";
import {
  layoutFromCircuitConfig,
  resolveZkCircuitConfig,
  SHARED_ACCOUNT_ZK_NONCE,
  type ZkCircuitConfig,
  type ZkLayoutParams,
} from "./zk-layout";
import { encryptTransactionCiphertextBlob } from "./output-note-encryption";
import {
  checkSignals,
  operationCiphertextHex,
  type SharedOperation,
} from "./shared-account/operation";
import { decodeCiphertextBlob } from "./ciphertext-blob";
import {
  buildSwapLegWitness,
  swapLegSignals,
  type SwapLegInput,
  type SwapLegProof,
} from "./swap-leg";

/** Stroops amount as a decimal field string. Reject JS `number` so 18-decimal values cannot silently narrow. */
function coinValueDecimal(amount: unknown): string {
  if (typeof amount === "number") {
    throw new TypeError(
      "coin value must be bigint or decimal string, not number",
    );
  }
  if (typeof amount === "bigint") {
    if (amount < 0n) {
      throw new RangeError("amount must be a non-negative integer");
    }
    return amount.toString(10);
  }
  if (typeof amount !== "string") {
    throw new TypeError(
      "coin value must be bigint or decimal string, not number",
    );
  }
  const trimmed = amount.trim();
  if (!/^[0-9]+$/.test(trimmed)) {
    throw new TypeError(
      "coin value decimal string must be a non-negative integer",
    );
  }
  return trimmed;
}

function generatedCoinFromWasm(value: unknown): GeneratedCoin {
  const raw = value as {
    coin: CoinData;
    commitment_hex: string;
    precommitement_hex?: string;
    precommitementHex?: string;
  };
  const precommitementHex = raw.precommitementHex ?? raw.precommitement_hex;
  if (!precommitementHex) {
    throw new Error("generated coin missing precommitement hex");
  }
  return {
    coin: raw.coin,
    commitment_hex: raw.commitment_hex,
    precommitement_hex: precommitementHex,
    precommitementHex,
  };
}

export class PrivacyPoolSDK {
  private wasm: any;
  private options: SDKOptions;
  private zkConfigNonce: bigint;
  private circuitConfig: ZkCircuitConfig;
  private layout: ZkLayoutParams;
  private circuitArtifacts:
    | Awaited<ReturnType<typeof resolveCircuitArtifacts>>
    | undefined;
  private groth16Pool: Groth16Pool | null = null;
  private proverHost: ProverHost | null = null;
  private basesExport: Promise<Uint8Array | null> | null = null;
  private msmBases: Uint8Array | null = null;

  private constructor(
    wasm: any,
    options: SDKOptions,
    resolved: ReturnType<typeof resolveZkCircuitConfig>,
  ) {
    this.wasm = wasm;
    this.options = options;
    this.zkConfigNonce = resolved.nonce;
    this.circuitConfig = resolved.config;
    this.layout = layoutFromCircuitConfig(resolved.config);
  }

  getZkConfigNonce(): bigint {
    return this.zkConfigNonce;
  }

  getLayout(): ZkLayoutParams {
    return this.layout;
  }

  /**
   * Initialize the SDK by loading WASM modules.
   *
   * In Node.js, proving artifacts load from `zkArtifactBaseUrl` or
   * `ZK_ARTIFACT_BASE_URL`, defaulting to this package's CDN
   * (`defaultZkArtifactBaseUrl()`). In browser, pass pre-loaded WASM via options:
   * ```ts
   * const sdk = await PrivacyPoolSDK.init({
   *   wasmBinary: await fetch('/pkg/client_sdk_wasm_bg.wasm').then(r => r.arrayBuffer()),
   *   zkArtifactBaseUrl: 'https://cdn.example.com/stellar/0.10.0',
   * });
   * ```
   */
  static async init(options?: SDKOptions): Promise<PrivacyPoolSDK> {
    const opts = options ?? {};
    const wasm = await loadWasm(opts.wasmBinary);
    const resolved = resolveZkCircuitConfig(
      opts.zkCircuits,
      opts.zkConfigNonce,
    );
    const sdk = new PrivacyPoolSDK(wasm, opts, resolved);
    sdk.circuitArtifacts = await resolveCircuitArtifacts(
      resolved.config,
      opts.zkArtifactBaseUrl,
    );
    sdk.startBaseExport();
    return sdk;
  }

  /** Decompress the proving key off the UI thread as soon as artifacts exist. */
  private startBaseExport(): void {
    const artifacts = this.circuitArtifacts;
    if (!artifacts) {
      return;
    }
    try {
      const session = openProver(
        this.options.wasmBinary,
        artifacts.provingKey,
        artifacts.r1cs,
      );
      this.proverHost = session.host;
      this.basesExport = session.bases
        .then((bases) => {
          this.msmBases = bases;
          return bases;
        })
        .catch((error: unknown) => {
          console.warn("Groth16 base export failed", error);
          return null;
        });
    } catch (error) {
      console.warn("Groth16 base export failed", error);
    }
  }

  /**
   * Uniform 32-byte scalar as lowercase hex (Web Crypto). Same in browser and Node 19+.
   */
  static generateRandomScalarHex32(): string {
    return generateRandomScalarHex32();
  }

  /**
   * Text to sign with a Stellar wallet for spend-key derivation (UTF-8). No WASM required.
   * The message binds network, pool, registry, and schema version (H6).
   */
  static buildStealthAddressSignMessage(
    address: string,
    domain: SpendScalarDomain,
    nonce: string = DEFAULT_STEALTH_SIGN_NONCE,
  ): string {
    return formatStealthAddressSignMessage(address, domain, nonce);
  }

  /**
   * Generate a new coin with random nullifier, secret, and random owner-pub field elements (dev / self-contained tests).
   * @param amount Decimal field element as `bigint` or decimal `string` (never JS `number`).
   * @param assetHiDecimal / assetLoDecimal Decimal Fr strings for Stellar asset contract id (two limbs).
   */
  generateCoin(
    amount: bigint | string,
    assetHiDecimal: string,
    assetLoDecimal: string,
    applicationIdDecimal: string = "0",
  ): GeneratedCoin {
    return generatedCoinFromWasm(
      this.wasm.generateCoin(
        coinValueDecimal(amount),
        assetHiDecimal,
        assetLoDecimal,
        applicationIdDecimal,
      ),
    );
  }

  /**
   * Generate a coin with the same commitment shape as on-chain deposit: pass owner public key (hex x, y) and decimal nkCommit.
   * @param amount Decimal field element (`bigint` | `string`).
   */
  generateCoinWithOwnerPub(
    ownerPub: { x: string; y: string; nkCommit: string },
    amount: bigint | string,
    assetHiDecimal: string,
    assetLoDecimal: string,
    applicationIdDecimal: string = "0",
  ): GeneratedCoin {
    return generatedCoinFromWasm(
      this.wasm.generateCoinWithOwnerPubHex(
        ownerPub.x,
        ownerPub.y,
        requireNkCommit(ownerPub.nkCommit, "generateCoinWithOwnerPub"),
        coinValueDecimal(amount),
        assetHiDecimal,
        assetLoDecimal,
        applicationIdDecimal,
      ),
    );
  }

  /**
   * Coin for a depositor `ephemeralKeyScalar` (32-byte hex): `coin.secret = Poseidon255(1)(scalar)` as in `deposit.circom`.
   * @param amount Decimal field element (`bigint` | `string`).
   */
  generateCoinFromDepositEphemeralScalarHex(
    scalarHex: string,
    amount: bigint | string,
    assetHiDecimal: string,
    assetLoDecimal: string,
    applicationIdDecimal: string = "0",
  ): GeneratedCoin {
    return generatedCoinFromWasm(
      this.wasm.generateCoinFromDepositEphemeralScalarHex(
        scalarHex,
        coinValueDecimal(amount),
        assetHiDecimal,
        assetLoDecimal,
        applicationIdDecimal,
      ),
    );
  }

  /**
   * Aligned deposit coin: `secret = Poseidon₁(scalar)`, owned by the recipient.
   * @param amount Decimal field element (`bigint` | `string`).
   */
  generateCoinForDepositWithOwnerPubHex(
    scalarHex: string,
    owner: { x: string; y: string; nkCommit: string },
    amount: bigint | string,
    assetHiDecimal: string,
    assetLoDecimal: string,
    applicationIdDecimal: string = "0",
  ): GeneratedCoin {
    return generatedCoinFromWasm(
      this.wasm.generateCoinForDepositWithOwnerPubHex(
        scalarHex,
        owner.x,
        owner.y,
        requireNkCommit(
          owner.nkCommit,
          "generateCoinForDepositWithOwnerPubHex",
        ),
        coinValueDecimal(amount),
        assetHiDecimal,
        assetLoDecimal,
        applicationIdDecimal,
      ),
    );
  }

  /**
   * Merkle root, path, and coin fields for the first withdraw leg (Rust LeanIMT + Poseidon).
   * When `state.nodes` and `state.root` are present, WASM restores the sparse cache instead of
   * inserting every leaf pair.
   */
  buildWithdrawMerkleWitness(
    coin: CoinData,
    state: StateFile,
  ): WithdrawMerkleWitness {
    const coinJson = JSON.stringify(coin);
    const stateJson = JSON.stringify(state);
    const resultJson = this.wasm.buildWithdrawMerkleWitness(
      coinJson,
      stateJson,
    );
    return JSON.parse(resultJson);
  }

  importLeanImt(snapshot: LeanImtSnapshot): number {
    return this.wasm.importLeanImt(JSON.stringify(snapshot));
  }

  importLeanImtFromState(state: StateFile): number {
    return this.wasm.importLeanImtFromState(JSON.stringify(state));
  }

  exportLeanImt(handle: number): LeanImtSnapshot {
    return JSON.parse(this.wasm.exportLeanImt(handle)) as LeanImtSnapshot;
  }

  insertTwoLeanImt(handle: number, leafA: string, leafB: string): string {
    return this.wasm.insertTwoLeanImt(handle, leafA, leafB);
  }

  generateLeanImtProof(handle: number, leafIndex: number): LeanImtProof {
    return JSON.parse(
      this.wasm.generateLeanImtProof(handle, leafIndex),
    ) as LeanImtProof;
  }

  buildWithdrawMerkleWitnessFromHandle(
    coin: CoinData,
    handle: number,
  ): WithdrawMerkleWitness {
    return JSON.parse(
      this.wasm.buildWithdrawMerkleWitnessFromHandle(
        JSON.stringify(coin),
        handle,
      ),
    ) as WithdrawMerkleWitness;
  }

  dropLeanImt(handle: number): void {
    this.wasm.dropLeanImt(handle);
  }

  /**
   * Full `Transaction(20,2,2)` withdrawal proof: one real withdraw + dummies, using coin/state and depositor ECDH point (hex).
   *
   * Optional **partial public withdraw**: spend the full coin commitment `coin.value` (V), send `publicWithdrawStroops` (W) to the
   * Stellar receiver, and re-deposit the remainder (V−W) as a new private note to `changeRecipientStealthAddress` (same circuit balance).
   */
  async proveWithdrawal(
    coin: CoinData,
    state: StateFile,
    params: {
      withdrawAddressHi: string;
      withdrawAddressLo: string;
      privKeyScalar: string;
      ephemeralXHex: string;
      ephemeralYHex: string;
      /** If set, public leg amount W (stroops). Must satisfy 0 < W < V. Remainder (V−W) stays in the pool as a new commitment. */
      publicWithdrawStroops?: bigint;
      /** Required when `publicWithdrawStroops` is set: stealth recipient for the change note (typically same as deposit). */
      changeRecipientStealthAddress?: string;
      /** Decimal nkCommit of the change recipient. May be omitted when the change returns to the spender. */
      changeRecipientNkCommit?: string;
      applicationId?: string;
      audit?: TransactionAuditParams;
    },
  ): Promise<WithdrawResult> {
    const witness = this.buildWithdrawMerkleWitness(coin, state);
    const ownerPubHex = this.ecdhEphemeralPublicKeyFromScalarHex(
      BigInt(params.privKeyScalar).toString(16).padStart(64, "0"),
    );
    const w0 = withdrawObjectFromMerkleWitness(
      witness,
      ownerPubHex,
      params.applicationId ?? coin.application_id ?? "0",
      params.privKeyScalar,
    );
    const fullV = BigInt(coin.value);
    let publicWithdrawals: string[];
    let deposits: DepositSlot[];

    if (params.publicWithdrawStroops !== undefined) {
      const W = params.publicWithdrawStroops;
      if (params.changeRecipientStealthAddress === undefined) {
        throw new Error(
          "proveWithdrawal: changeRecipientStealthAddress is required when publicWithdrawStroops is set",
        );
      }
      if (W <= 0n || W >= fullV) {
        throw new Error(
          "proveWithdrawal: publicWithdrawStroops must be strictly between 0 and coin.value",
        );
      }
      const change = fullV - W;
      const changeOwner = recipientPublicKeysDecimalFromStealthAddress(
        params.changeRecipientStealthAddress,
      );
      const returnsToSpender =
        changeOwner[0] === w0.ownerPub[0] && changeOwner[1] === w0.ownerPub[1];
      publicWithdrawals = [W.toString()];
      const changeDeposit: DepositObject = {
        value: change.toString(),
        nullifier: randomFrDecimal(),
        ephemeralKeyScalar: randomFrDecimal253(),
        asset: [coin.asset_hi, coin.asset_lo],
        applicationId: params.applicationId ?? "0",
        recipientPublicKeys: changeOwner,
        nkCommit: returnsToSpender
          ? this.wasm.nkCommitDecimal(params.privKeyScalar)
          : requireNkCommit(
              params.changeRecipientNkCommit,
              "proveWithdrawal changeRecipientNkCommit",
            ),
      };
      deposits = [changeDeposit];
    } else {
      publicWithdrawals = [coin.value];
      deposits = [];
    }

    // On-chain `transact` sends `publicWithdrawals` / `publicWithdrawnAssets` to the withdraw account.
    const publicLegs: TransactionPublicLegParams = {
      publicWithdrawnAssets: [[coin.asset_hi, coin.asset_lo]],
      publicDepositedAssets: [["0", "0"]],
      publicDeposits: ["0"],
      publicWithdrawals,
    };
    return this.proveTransactionSlots(
      {
        stateRoot: witness.stateRoot,
        withdrawAddressHi: params.withdrawAddressHi,
        withdrawAddressLo: params.withdrawAddressLo,
        privKeyScalar: params.privKeyScalar,
      },
      publicLegs,
      [w0],
      deposits,
      params.audit ??
        resolveTransactionAuditParams(
          params.applicationId ?? coin.application_id ?? DEFAULT_APPLICATION_ID,
          DEMO_AUDIT_PUBLIC_KEY,
          this.layout.nAuditSlots,
        ),
    );
  }

  /**
   * Convert a snarkjs proof JSON to hex bytes for Soroban.
   */
  proofToHex(proof: object): string {
    return this.wasm.proofToHex(JSON.stringify(proof));
  }

  /**
   * Convert snarkjs public signals to hex bytes for Soroban.
   */
  publicToHex(publicSignals: string[]): string {
    return this.wasm.publicToHex(JSON.stringify(publicSignals));
  }

  /**
   * BabyJubJub ephemeral point from a 32-byte scalar (hex). For custom {@link WithdrawObject} / tests.
   */
  ecdhEphemeralPublicKeyFromScalarHex(scalarHex: string): {
    x: string;
    y: string;
  } {
    return this.wasm.ecdhEphemeralPublicKeyFromScalarHex(scalarHex);
  }

  /** Circuit `ECDH`: scalar (32-byte hex) × recipient BabyJub point → shared key hex coords. */
  ecdhSharedKey(
    scalarHex: string,
    recipientPubXHex: string,
    recipientPubYHex: string,
  ): SharedSecret {
    return this.wasm.ecdhSharedKey(
      scalarHex,
      recipientPubXHex,
      recipientPubYHex,
    );
  }

  signPrivateAddressMessage(input: {
    spendScalarHex: string;
    nonceHex: string;
    message: string;
  }): { r8X: string; r8Y: string; s: string } {
    const signed = this.wasm.signPrivateAddressMessage(
      input.spendScalarHex,
      input.nonceHex,
      input.message,
    ) as { r8_x: string; r8_y: string; s: string };
    return { r8X: signed.r8_x, r8Y: signed.r8_y, s: signed.s };
  }

  verifyPrivateAddressMessage(input: {
    publicKeyXHex: string;
    publicKeyYHex: string;
    message: string;
    r8X: string;
    r8Y: string;
    s: string;
  }): boolean {
    return this.wasm.verifyPrivateAddressMessage(
      input.publicKeyXHex,
      input.publicKeyYHex,
      input.message,
      input.r8X,
      input.r8Y,
      input.s,
    ) as boolean;
  }

  /**
   * `Transaction(20,nIns,nOuts)` proof from high-level legs: maps to witness input (incl. `"dummy"` ECDH via WASM), then Groth16 → Soroban hex.
   * Slots are padded to the selected ZK config layout (bundled 2×2 or 6×6).
   */
  async proveTransaction(
    publicParams: WithdrawalProofPublicParams,
    publicLegs: TransactionPublicLegParams,
    withdraws: WithdrawSlot[],
    deposits: DepositSlot[],
    audit: TransactionAuditParams,
  ): Promise<WithdrawResult> {
    return this.proveTransactionSlots(
      publicParams,
      publicLegs,
      withdraws,
      deposits,
      audit,
    );
  }

  async proveTransactionSlots(
    publicParams: WithdrawalProofPublicParams,
    publicLegs: TransactionPublicLegParams,
    withdraws: WithdrawSlot[],
    deposits: DepositSlot[],
    audit: TransactionAuditParams,
  ): Promise<WithdrawResult> {
    const wasmEcdh: WasmEcdhPointFns = {
      ecdhEphemeralPublicKeyFromScalarHex: (h) =>
        this.wasm.ecdhEphemeralPublicKeyFromScalarHex(h),
      nkCommitDecimal: (scalar) => this.wasm.nkCommitDecimal(scalar),
    };
    const { nIns, nOuts, publicNInputs, publicNOutputs } = this.layout;
    const witnessInput = await measureStage("witness", () =>
      buildTransactionWitnessInput(
        publicParams,
        publicLegs,
        withdraws,
        deposits,
        audit,
        wasmEcdh,
        { nIns, nOuts, publicNInputs, publicNOutputs },
      ),
    );
    const proved = await this.proveWitness(witnessInput);
    const encrypted = await measureStage("encrypt", () =>
      encryptTransactionCiphertextBlob({
        witness: witnessInput,
        layout: this.layout,
        ecdhShared: (priv, pubX, pubY) =>
          this.wasm.ecdhSharedKey(priv, pubX, pubY),
      }),
    );
    return {
      proof_hex: proved.proof_hex,
      public_hex: proved.public_hex,
      ciphertext_hex: encrypted.ciphertextHex,
      output_note_ephemeral_scalars: witnessInput.depositedEphemeralKeyScalars,
    };
  }

  /** Decimal `nkCommit` that the owner of this decimal spend scalar registers. */
  nullifierKeyCommitmentFromSpendScalarDecimal(
    spendScalarDecimal: string,
  ): string {
    return this.wasm.nkCommitDecimal(spendScalarDecimal);
  }

  /** Signature for the registry's `register_private_address`. All values are 32-byte hex. */
  signPrivateAddressRegistration(input: {
    spendScalarHex: string;
    nonceHex: string;
    ownerPayloadHex: string;
    registryPayloadHex: string;
  }): { r8X: string; r8Y: string; s: string } {
    return this.wasm.signPrivateAddressRegistration(
      input.spendScalarHex,
      input.nonceHex,
      input.ownerPayloadHex,
      input.registryPayloadHex,
    );
  }

  /** Groth16 over the loaded circuit: circom input in, Soroban hex out. */
  private async proveWitness(
    witness: object,
  ): Promise<{ proof_hex: string; public_hex: string }> {
    const artifacts = this.circuitArtifacts;
    if (!artifacts) {
      throw new Error("PrivacyPoolSDK circuit artifacts are not loaded");
    }
    const groth16Pool =
      this.groth16Pool ?? createGroth16Pool(this.options.wasmBinary);
    this.groth16Pool = groth16Pool;
    const pendingBases = this.basesExport;
    if (!this.msmBases && pendingBases) {
      this.msmBases = await measureStage("exportBases", () => pendingBases);
    }
    return measureStage("groth16", async () => {
      const result = await proveGroth16Parallel({
        wasm: this.wasm,
        pool: groth16Pool,
        host: this.proverHost,
        graph: artifacts.graph,
        provingKey: artifacts.provingKey,
        r1cs: artifacts.r1cs,
        inputsJson: JSON.stringify(witness),
        cachedBases: this.msmBases,
      });
      this.msmBases = result.bases;
      return {
        proof_hex: result.proof_hex,
        public_hex: result.public_hex,
      };
    });
  }

  /**
   * Proves an operation of a shared account. The SDK must be initialized with {@link SHARED_ACCOUNT_ZK_NONCE}.
   * `signals` are the public signals in order, `SHARED_SIGNAL` names their places.
   */
  async proveSharedOperation(
    operation: SharedOperation,
  ): Promise<
    Pick<WithdrawResult, "proof_hex" | "public_hex" | "ciphertext_hex"> & {
      signals: bigint[];
    }
  > {
    if (this.zkConfigNonce !== SHARED_ACCOUNT_ZK_NONCE) {
      throw new Error("PrivacyPoolSDK is initialized for another circuit");
    }
    const proved = await this.proveWitness(operation.witness);
    const signals = decodeCiphertextBlob(
      Buffer.from(proved.public_hex.replace(/^0x/, ""), "hex"),
    ).map((value) => BigInt(`0x${value}`));
    checkSignals(operation, signals);
    return {
      ...proved,
      ciphertext_hex: operationCiphertextHex(operation, this.layout),
      signals,
    };
  }

  /**
   * Proves one participant's half of a private swap. The SDK must be initialized with
   * {@link SWAP_LEG_ZK_CIRCUITS}. The result is the package that both parties send to the relay.
   */
  async proveSwapLeg(input: SwapLegInput): Promise<SwapLegProof> {
    const { circuit, notes } = await buildSwapLegWitness(input, {
      ecdhEphemeralPublicKeyFromScalarHex: (h) =>
        this.wasm.ecdhEphemeralPublicKeyFromScalarHex(h),
      nkCommitDecimal: (scalar) => this.wasm.nkCommitDecimal(scalar),
    });
    const proved = await this.proveWitness(circuit);
    const encrypted = await encryptTransactionCiphertextBlob({
      witness: notes,
      layout: this.layout,
      ecdhShared: (priv, pubX, pubY) =>
        this.wasm.ecdhSharedKey(priv, pubX, pubY),
    });
    return {
      leg: {
        proof: Buffer.from(proved.proof_hex, "hex"),
        signals: swapLegSignals(proved.public_hex, circuit.fillId),
        ciphertext: Buffer.from(encrypted.ciphertextHex, "hex"),
      },
      fillId: BigInt(circuit.fillId),
    };
  }

  /**
   * Leaf-bound nullifier: Poseidon255(3)(DOM_NULLIFIER_V4 * 2^31 + leafIndex, nk, Poseidon255(2)(ownerPub)).
   * The spend scalar gives both nk and ownerPub, so the sender-chosen nullifier plays no part.
   * @param privKeyScalar Spend or raw derived escrow scalar, decimal string
   * @param leafIndex Merkle leaf index, decimal string
   * @returns Hex string (0x...) of the hash bytes
   */
  calculateNullifierHash(privKeyScalar: string, leafIndex: string): string {
    return this.wasm.calculateNullifierHash(privKeyScalar, leafIndex);
  }

  /**
   * Ed25519 signature from signing {@link buildStealthAddressSignMessage}: **128 hex chars** (optional `0x`)
   * or **base64** (64 raw bytes after decode). Domain-separated SHA-256 → scalar → ECDH → `stpl1` Bech32.
   */
  async generateStealthAddressFromStellarSignature(
    signature: string,
    domain: SpendScalarDomain,
  ): Promise<string> {
    return stealthAddressFromStellarSignature(
      (h) => this.wasm.ecdhEphemeralPublicKeyFromScalarHex(h),
      encodeStealthAddress,
      signature,
      domain,
    );
  }

  encodeDecodedEphemeralKey(decoded: DecodedEphemeralKey): EncodedEphemeralKey {
    return encodeDecodedEphemeralKeyBech(decoded);
  }

  decodeDecodedEphemeralKey(encoded: EncodedEphemeralKey): DecodedEphemeralKey {
    return decodeDecodedEphemeralKeyBech(encoded);
  }

  encodeDepositorSharedSecretPreimage(
    decoded: DecodedDepositorSharedSecretPreimage,
  ): EncodedDepositorSharedSecretPreimage {
    return encodeDepositorPreimageBech(decoded);
  }

  decodeDepositorSharedSecretPreimage(
    encoded: EncodedDepositorSharedSecretPreimage,
  ): DecodedDepositorSharedSecretPreimage {
    return decodeDepositorPreimageBech(encoded);
  }

  sharedSecretFromDepositorPreimage(
    preimage: DecodedDepositorSharedSecretPreimage,
  ): SharedSecret {
    return sharedSecretFromDepositorPreimageFn(
      (a, b, c) => this.wasm.ecdhSharedKey(a, b, c),
      preimage,
    );
  }

  sharedSecretFromRecipientPreimage(
    preimage: DecodedRecipientSharedSecretPreimage,
  ): SharedSecret {
    return sharedSecretFromRecipientPreimageFn(
      (a, b, c) => this.wasm.ecdhSharedKey(a, b, c),
      preimage,
    );
  }
}
