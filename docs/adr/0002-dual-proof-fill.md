---
status: proposed
---

# A dual-proof swap opens one salted Fill

Each participant proves only their own leg, on their own device. Both proofs expose the same public **Fill ID**, and the pool settles both legs or neither. This replaces the single combined proof of ADR 0001 on `feat/swap`, in which the seller hands note openings to the sender.

This record covers the Fill encoding in `client-sdk/src/swap-fill.ts`. The swap-leg circuit in the contracts repository (`circuits/swap_leg.circom`) reproduces the known-answer vector in `client-sdk/test/swap-fill.mjs`.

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
- The pool can enforce expiry and check consent and cancellation signatures without learning the terms. Either party's session key can cancel an unsettled Fill.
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

## Cost

The pool implementation (`contract/pool/src/private_swap`) measures 148,243,902 instructions and 3,920 write bytes for the reference trade. That is a local simulation of the built wasm with a test key and four leaves in the tree before the swap, not a network transaction. The testnet limits read on 2026-12-22 are 400,000,000 instructions per transaction and 580,000,000 per ledger, so three swaps fit into one ledger. The pool wasm grows from 90,309 to 99,199 bytes, against a limit of 131,072.

## What the circuit and pool must enforce

The SDK checks help an honest wallet. They are not a security boundary. The following is required of the port to the current pool:

1. Each leg proof opens the Fill for one role, proves the owner key and salt behind that role's commitment, spends exactly the sold amount plus change, and creates the received note for the same owner.
2. The pool requires one maker proof and one taker proof with the same Fill ID, and rejects any nullifier repeated across the two.
3. The pool records the Fill ID as used on settlement or cancellation, whichever comes first. A reproof has the same ID, so it cannot settle twice.
4. Swap verification keys stay apart from the `transact` configs, so a single leg cannot be submitted as an ordinary transaction.
5. Each leg has its own KYT approval, which covers that leg's proof, signals and ciphertext, its role, the Fill ID and the relayer. Settlement needs both. KYT screens the audit-slot owners of the leg it approves.

## Known privacy limit

On the pending contracts line, `public_output` reveals the nullifier key `nk`. The contract's own documentation says this links every spend under that private address. A participant who later uses `public_output` therefore reveals which past swap leg was theirs, whatever the owner salts were.
