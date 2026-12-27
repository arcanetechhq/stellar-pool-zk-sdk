import { loadWasm } from "./wasm";

export type PrivateAddressMessageSignature = {
  r8X: string;
  r8Y: string;
  s: string;
};

/** EdDSA-Poseidon signature of a UTF-8 message with a spend scalar. Loads WASM only. */
export async function signPrivateAddressMessage(input: {
  spendScalarHex: string;
  nonceHex: string;
  message: string;
}): Promise<PrivateAddressMessageSignature> {
  const wasm = await loadWasm();
  const signed = wasm.signPrivateAddressMessage(
    input.spendScalarHex,
    input.nonceHex,
    input.message,
  ) as { r8_x: string; r8_y: string; s: string };
  return { r8X: signed.r8_x, r8Y: signed.r8_y, s: signed.s };
}

/** Returns true when the signature matches the private-address public key and message. */
export async function verifyPrivateAddressMessage(input: {
  publicKeyXHex: string;
  publicKeyYHex: string;
  message: string;
  r8X: string;
  r8Y: string;
  s: string;
}): Promise<boolean> {
  const wasm = await loadWasm();
  return wasm.verifyPrivateAddressMessage(
    input.publicKeyXHex,
    input.publicKeyYHex,
    input.message,
    input.r8X,
    input.r8Y,
    input.s,
  );
}
