/** Type declaration for package subpath pkg/client_sdk_wasm.js */
declare module 'privacy-pool-client-sdk/pkg/client_sdk_wasm.js' {
  /** `amount_decimal`: arbitrary-precision decimal field element (never JS `number`). */
  export function generateCoin(
    amount_decimal: string,
    asset_hi_decimal: string,
    asset_lo_decimal: string,
    application_id_decimal: string,
  ): unknown;
  export function generateCoinWithOwnerPubHex(
    owner_x_hex: string,
    owner_y_hex: string,
    nk_commit_decimal: string,
    amount_decimal: string,
    asset_hi_decimal: string,
    asset_lo_decimal: string,
    application_id_decimal: string,
  ): unknown;
  export function generateCoinFromDepositEphemeralScalarHex(
    scalar_hex: string,
    amount_decimal: string,
    asset_hi_decimal: string,
    asset_lo_decimal: string,
    application_id_decimal: string,
  ): unknown;
  export function generateCoinForDepositWithOwnerPubHex(
    scalar_hex: string,
    owner_x_hex: string,
    owner_y_hex: string,
    nk_commit_decimal: string,
    amount_decimal: string,
    asset_hi_decimal: string,
    asset_lo_decimal: string,
    application_id_decimal: string,
  ): unknown;
  export function buildWithdrawMerkleWitness(coin_json: string, state_json: string): string;
  export function importLeanImt(snapshot_json: string): number;
  export function importLeanImtFromState(state_json: string): number;
  export function exportLeanImt(handle: number): string;
  export function insertTwoLeanImt(
    handle: number,
    leaf_a_decimal: string,
    leaf_b_decimal: string,
  ): string;
  export function generateLeanImtProof(handle: number, leaf_index: number): string;
  export function buildWithdrawMerkleWitnessFromHandle(
    coin_json: string,
    handle: number,
  ): string;
  export function dropLeanImt(handle: number): void;
  export function proofToHex(proof_json: string): string;
  export function proveGroth16(
    graph: Uint8Array,
    proving_key: Uint8Array,
    r1cs: Uint8Array,
    inputs_json: string,
  ): { proof_hex: string; public_hex: string };
  export function signPrivateAddressRegistration(
    spend_scalar_hex: string,
    nonce_hex: string,
    owner_payload_hex: string,
    registry_payload_hex: string,
  ): { r8X: string; r8Y: string; s: string };
  export function calculateNullifierHash(
    priv_key_scalar_decimal: string,
    leaf_index_decimal: string,
  ): string;
  export function nkCommitDecimal(priv_key_scalar_decimal: string): string;
  export function commitmentChainHex(
    value: string,
    secret: string,
    nullifier: string,
    owner_x: string,
    owner_y: string,
    owner_mode: string,
    nk_commit: string,
    asset_hi: string,
    asset_lo: string,
    application_id: string,
  ): string;
  export function commitmentChainHexWithAccumulator(
    value: string,
    secret: string,
    nullifier: string,
    owner_x: string,
    owner_y: string,
    owner_mode: string,
    nk_commit: string,
    asset_hi: string,
    asset_lo: string,
    application_id: string,
    accumulator: string,
  ): string;
  export function poseidon1Decimal(value: string): string;
  export function poseidon2Decimal(left: string, right: string): string;
  export function derivedEscrowKey(
    nonce_decimal: string,
    recipient_hi_decimal: string,
    recipient_lo_decimal: string,
  ): unknown;
  export function ecdhEphemeralPublicKey(seed: string): { x: string; y: string };
  export function ecdhEphemeralPublicKeyFromScalarHex(scalar_hex: string): { x: string; y: string };
  export function ecdhSharedKey(
    priv_hex: string,
    pub_x_hex: string,
    pub_y_hex: string,
  ): { x: string; y: string };
  export function signPrivateAddressMessage(
    spend_scalar_hex: string,
    nonce_hex: string,
    message: string,
  ): { r8_x: string; r8_y: string; s: string };
  export function verifyPrivateAddressMessage(
    public_x_hex: string,
    public_y_hex: string,
    message: string,
    r8_x_hex: string,
    r8_y_hex: string,
    s_hex: string,
  ): boolean;
  export type SyncInitInput = BufferSource | WebAssembly.Module;
  export function initSync(imports: { module: SyncInitInput }): unknown;
  export default function __wbg_init(module_or_path?: unknown): Promise<unknown>;
}
