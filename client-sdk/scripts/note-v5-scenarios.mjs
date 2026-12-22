// Spends and outputs that together use every branch of the V5 note format.
// Shared by the fixture generator (needs compiled circuits) and test/note-v5.mjs (does not).
import {
  buildTransactionWitnessInput,
  coordHexToDecimal,
  withdrawObjectFromEscrowMerkleWitness,
  withdrawObjectFromMerkleWitness,
} from "../dist/index.node.mjs";

export const SPENDER_SCALAR = "11";
export const RECIPIENT_SCALAR = "7";
export const AUDITOR_SCALAR = "17";
const ASSET = ["3", "5"];
const APPLICATION_ID = "101";
export const ESCROW_RECIPIENT = ["7", "13"];

export const scalarHex = (decimal) =>
  BigInt(decimal).toString(16).padStart(64, "0");


/** @param wasm the initialised client_sdk_wasm module */
export function buildScenarios(wasm, escrow) {
  const owner = (scalar) => ({
    ...wasm.ecdhEphemeralPublicKeyFromScalarHex(scalarHex(scalar)),
    nkCommit: wasm.nkCommitDecimal(scalar),
  });
  const point = ({ x, y }) => [coordHexToDecimal(x), coordHexToDecimal(y)];
  const spender = owner(SPENDER_SCALAR);
  const recipient = owner(RECIPIENT_SCALAR);
  const auditor = owner(AUDITOR_SCALAR);
  const escrowOwner = {
    x: escrow.key.pointXHex,
    y: escrow.key.pointYHex,
    nkCommit: escrow.key.nkCommit,
  };

  const note = (value, secret, nullifier, to, ownerMode = "0") => ({
    value,
    secret,
    nullifier,
    asset_hi: ASSET[0],
    asset_lo: ASSET[1],
    nk_commit: to.nkCommit,
    application_id: APPLICATION_ID,
    commitment: BigInt(
      wasm.commitmentChainHex(
        value,
        secret,
        nullifier,
        ...point(to),
        ownerMode,
        to.nkCommit,
        ...ASSET,
        APPLICATION_ID,
      ),
    ).toString(10),
  });
  const notes = [
    note("900", "401", "301", recipient),
    note("700", "402", "302", spender),
    note("500", "403", "303", spender),
    note("250", "404", "304", escrowOwner, "1"),
  ];
  const state = JSON.stringify({
    commitments: notes.map((entry) => entry.commitment),
  });
  const merkle = (index) =>
    JSON.parse(
      wasm.buildWithdrawMerkleWitness(JSON.stringify(notes[index]), state),
    );
  const stateRoot = merkle(0).stateRoot;
  const spend = (index) => ({
    ...withdrawObjectFromMerkleWitness(
      merkle(index),
      spender,
      APPLICATION_ID,
      SPENDER_SCALAR,
    ),
    paddingRandom: "19",
  });
  const deposit = (value, seed, to, extra = {}) => ({
    value,
    nullifier: String(500 + seed),
    ephemeralKeyScalar: String(23 + seed),
    asset: ASSET,
    applicationId: APPLICATION_ID,
    recipientPublicKeys: point(to),
    nkCommit: to.nkCommit,
    ...extra,
  });
  const audit = {
    applicationId: APPLICATION_ID,
    noteAuditPublicKey: point(auditor),
    auditEphemeralScalar: "29",
  };
  const leg = (amount) => (amount === "0" ? ["0", "0"] : ASSET);
  const scenario = (name, { deposited = "0", withdrawn = "0", ...parameters }) => ({
    name,
    witness: buildTransactionWitnessInput(
      {
        stateRoot,
        withdrawAddressHi: "0",
        withdrawAddressLo: "0",
        privKeyScalar: SPENDER_SCALAR,
        ...parameters.publicParams,
      },
      {
        publicWithdrawnAssets: [leg(withdrawn)],
        publicDepositedAssets: [leg(deposited)],
        publicDeposits: [deposited],
        publicWithdrawals: [withdrawn],
      },
      parameters.withdraws,
      parameters.deposits,
      audit,
      wasm,
    ),
  });

  return [
    scenario("deposit", {
      deposited: "1000",
      withdraws: [],
      deposits: [deposit("1000", 1, recipient)],
    }),
    scenario("transfer with change and a public withdrawal", {
      withdrawn: "50",
      publicParams: { withdrawAddressHi: "77", withdrawAddressLo: "78" },
      withdraws: [spend(1), spend(2)],
      deposits: [deposit("900", 1, recipient), deposit("250", 2, spender)],
    }),
    scenario("escrow funding", {
      withdraws: [spend(2)],
      deposits: [
        deposit("500", 1, escrowOwner, {
          escrowNonce: escrow.nonce.toString(),
          recipientStellar: ESCROW_RECIPIENT,
        }),
      ],
    }),
    scenario("escrow sweep", {
      publicParams: {
        escrowRecipientHi: ESCROW_RECIPIENT[0],
        escrowRecipientLo: ESCROW_RECIPIENT[1],
        sweepOutputOwnerPubX: point(recipient)[0],
        sweepOutputOwnerPubY: point(recipient)[1],
      },
      withdraws: [
        {
          ...withdrawObjectFromEscrowMerkleWitness(
            merkle(3),
            escrowOwner,
            APPLICATION_ID,
            escrow.key.scalarHex,
            {
              nonce: escrow.nonce.toString(),
              recipientHi: ESCROW_RECIPIENT[0],
              recipientLo: ESCROW_RECIPIENT[1],
            },
          ),
          paddingRandom: "19",
        },
      ],
      deposits: [deposit("250", 1, recipient)],
    }),
  ];
}
