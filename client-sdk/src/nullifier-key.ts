import { loadWasm } from "./wasm";

/**
 * `nkCommit` of the owner of a spend scalar (decimal in, decimal out). Public: the owner registers it
 * next to the public key, and every sender puts it into the notes sent to that owner.
 */
export async function nkCommitFromSpendScalar(
  privKeyScalar: string,
): Promise<string> {
  const wasm = await loadWasm();
  return wasm.nkCommitDecimal(privKeyScalar) as string;
}

/**
 * A note that commits to a wrong `nkCommit` can never be spent, and the circuit does not check the
 * recipient's one. So a missing value is an error here and never a default.
 */
export function requireNkCommit(
  nkCommit: string | undefined,
  label: string,
): string {
  if (
    typeof nkCommit !== "string" ||
    !/^[0-9]+$/.test(nkCommit) ||
    BigInt(nkCommit) === 0n
  ) {
    throw new Error(
      `${label}: the recipient's nkCommit is required as a non-zero decimal string (the registry stores it)`,
    );
  }
  return nkCommit;
}
