// Writes test/fixtures/note-v5-known-answer.json from the real circuits.
// The witness input comes from the SDK. The expected values are what the circuit computed.
//
//   node scripts/generate-note-v5-fixture.mjs <compiled 2x2 circuit _js dir>
import { createRequire } from "node:module";
import { readFileSync, readdirSync, writeFileSync, copyFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sampleDerivedEscrowKey } from "../dist/index.node.mjs";
import * as wasm from "../pkg/client_sdk_wasm.js";
import { ESCROW_RECIPIENT, buildScenarios } from "./note-v5-scenarios.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const [circuitDir] = process.argv.slice(2);
if (!circuitDir) {
  console.error("usage: generate-note-v5-fixture.mjs <compiled 2x2 circuit _js dir>");
  process.exit(2);
}
const N_INS = 2;
const N_OUTS = 2;

async function calculator(dir) {
  // circom emits CommonJS and this package is ESM, so load a .cjs copy.
  const copy = join(mkdtempSync(join(tmpdir(), "note-v5-")), "calculator.cjs");
  copyFileSync(join(dir, "witness_calculator.js"), copy);
  const build = createRequire(import.meta.url)(copy);
  const file = readdirSync(dir).find((name) => name.endsWith(".wasm"));
  return build(readFileSync(join(dir, file)));
}

wasm.initSync({ module: readFileSync(join(root, "pkg/client_sdk_wasm_bg.wasm")) });
const escrow = await sampleDerivedEscrowKey(
  ...ESCROW_RECIPIENT.map(BigInt),
  1n,
);
const circuitWitness = await calculator(resolve(circuitDir));

const scenarios = [];
for (const { name, witness } of buildScenarios(wasm, escrow)) {
  const solved = await circuitWitness.calculateWitness(witness, true);
  let offset = 1;
  const take = (count) =>
    solved.slice(offset, (offset += count)).map((value) => value.toString(10));
  const circuit = {
    nullifierHashes: take(N_INS),
    commitmentHashes: take(N_OUTS),
    createdEphemeralKeys: take(N_OUTS * 2),
    auditEphemeralPublicKey: take(2),
    auditTags: take(N_INS + N_OUTS),
    outputNoteTags: take(N_OUTS),
  };
  scenarios.push({ name, witness, circuit });
  console.error(`${name}: witness satisfies the circuit`);
}
writeFileSync(
  join(root, "test/fixtures/note-v5-known-answer.json"),
  `${JSON.stringify({ escrowNonce: escrow.nonce.toString(), scenarios })}\n`,
);
