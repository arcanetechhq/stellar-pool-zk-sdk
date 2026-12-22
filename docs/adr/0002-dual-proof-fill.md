---
status: proposed
---

# A dual-proof swap opens one salted Fill

Each participant proves only their own leg, on their own device. Both proofs expose the same public **Fill ID**, and the pool settles both legs or neither. This replaces the single combined proof of ADR 0001 on `feat/swap`, in which the seller hands note openings to the sender.

This record covers the Fill encoding in `client-sdk/src/swap-fill.ts`. The swap-leg circuit in the contracts repository (`circuits/swap_leg.circom`) reproduces the known-answer vector in `client-sdk/test/swap-fill.mjs`. Statements about the November 5 PoC come from its testnet transaction and deployed contract, because its source was not available.

## Encoding

`P2` and `P3` are Poseidon over BN254 with two and three inputs. `chain(d, [a,b], [c,d'], ...)` is `P3(P3(d, a, b), c, d')...`, the same construction as the note commitment. A 32-byte value is two big-endian 128-bit limbs.

| Value | Definition |
| --- | --- |
| context | `chain("PSC1", sha256(networkPassphrase), pool)` |
| owner commitment | `chain("PSO1", [context, sessionId], [ownerX, ownerY], [role, ownerSalt])`, role 1 = maker, 2 = taker |
| terms | `chain("PST1", [sessionId, salt], [makerOwner, takerOwner], makerAsset, takerAsset, [makerAmount, takerAmount])` |
| session keys | `chain("PSK1", [P2(makerSessionKey), P2(takerSessionKey)])` |
| Fill ID | `chain("PSF1", [context, terms], [expirationLedger + 2^32 * disclosure, sessionKeys])` |

- Terms are salted because amounts and assets are guessable. The outer links are not secret.
- The pool supplies the context itself when it recomputes the Fill ID. The domain check then does not depend on a caller.
- The pool can enforce expiry and check consent and cancellation signatures without learning the terms. Either party's session key can cancel an unsettled Fill. In the PoC only the maker's key could.
- The owner commitment is bound to one network, pool, session and role, so it cannot be moved to another swap or to the other side.
- Version 1 has no fee. A 2x2 leg uses both outputs for the received note and the change. A fee needs a new version of the terms domain.
- Values at or above the field modulus are rejected. Otherwise two different encodings could share one Fill ID.

## Signed messages

`client-sdk/src/swap-settlement.ts` and the pool build the same bytes. The known-answer vector is in `client-sdk/test/swap-settlement.mjs`. Every message starts with its own ASCII domain, then `sha256(networkPassphrase)`, the 32-byte pool ID and the Fill ID.

| Message | Signed by | Bytes after the Fill ID |
| --- | --- | --- |
| `ArcanePrivateSwapConsent/v1` | the participant's session key | role byte, own package hash |
| `ArcanePrivateSwapCancel/v1` | the session key of the party that cancels | none |
| `ArcanePrivateSwapPassage/v1` | KYT, once per leg, through its `sha256` as the passage ID | relayer address XDR, role byte, package hash of that leg |

A package hash is `sha256(sha256(proof), sha256(signals), sha256(ciphertext))`. A settlement needs two KYT approvals, one per leg. The role byte keeps an approval for one leg from serving the other. The KYT registry needs no change: it already authorizes any 32-byte passage ID.

`cancel_swap` also takes the role number of the signer (`swapRoleNumber`: 1 for the maker, 2 for the taker), because the pool has to know which session key to check. The signed bytes do not include it: the signature must verify under that role's key.

## What the PoC already does

Source: testnet transaction `90267682ff5180ed36673485dfedfcb99157ff88aad1de23164992b9b0a5669d` and contract `CALT5HRUSTEUI2TGLIE6WSMDQFSFV7BFOI74CN5ZYHJ3RPKLSHNRCATX`.

| Item | PoC | This Fill |
| --- | --- | --- |
| Terms hash | `order.intent`, 32 bytes, passed in by the caller | the pool recomputes the Fill ID from `terms` and its own network and address |
| Consent | one Ed25519 signature per leg, under `maker_key` and `taker_key` | the same keys, bound inside the Fill ID |
| Cancellation | `cancel_swap(maker_key, expires, signature)`, which does not take the intent | either party's key, keyed on the Fill ID |
| Verification key | its own `configure_swap` slot, documented as never accepted by `transact` | unchanged |

Each leg submits 21 public signals. The stored verification key has 28 IC points, so it expects 27, and the contract must supply the other 6. The 21 match the `transact` layout for a 1x2 shape with no public slots: 14 outputs, the state root and six zero fields.

Measured cost, against the testnet limits read on 2026-12-22:

| Resource | PoC transaction | Per transaction | Per ledger |
| --- | --- | --- | --- |
| Instructions (declared) | 200,808,943 | 400,000,000 | 580,000,000 |
| Envelope bytes | 14,072 | 132,096 | 864,000 |
| Write bytes (declared) | 3,588 | 132,096 | 297,000 |

At this cost one ledger holds at most two swaps.

The port to the pending contracts line (`contract/pool/src/private_swap`) measures 148,243,902 instructions and 3,920 write bytes for the reference trade. That is a local simulation of the built wasm with a test key and four leaves in the tree before the swap, not a network transaction. At that cost three swaps fit into one ledger's instruction limit. The pool wasm grows from 90,309 to 99,199 bytes, against a limit of 131,072.

## What the circuit and pool must enforce

The SDK checks help an honest wallet. They are not a security boundary. The following is required of the port to the current pool:

1. Each leg proof opens the Fill for one role, proves the owner key and salt behind that role's commitment, spends exactly the sold amount plus change, and creates the received note for the same owner.
2. The pool requires one maker proof and one taker proof with the same Fill ID, and rejects any nullifier repeated across the two.
3. The pool records the Fill ID as used on settlement or cancellation, whichever comes first. A reproof has the same ID, so it cannot settle twice.
4. Swap verification keys stay apart from the `transact` configs, as in the PoC, so a single leg cannot be submitted as an ordinary transaction.
5. Each leg has its own KYT approval, which covers that leg's proof, signals and ciphertext, its role, the Fill ID and the relayer. Settlement needs both. KYT screens the audit-slot owners of the leg it approves.

## Known privacy limit

On the pending contracts line, `public_output` reveals the nullifier key `nk`. The contract's own documentation says this links every spend under that private address. A participant who later uses `public_output` therefore reveals which past swap leg was theirs, whatever the owner salts were.
