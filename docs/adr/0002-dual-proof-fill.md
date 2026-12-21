---
status: proposed
---

# A dual-proof swap opens one salted Fill

Each participant proves only their own leg, on their own device. Both proofs expose the same public **Fill ID**, and the pool settles both legs or neither. This replaces the single combined proof of ADR 0001 on `feat/swap`, in which the seller hands note openings to the sender.

This record covers the Fill encoding in `client-sdk/src/swap-fill.ts`. It is a proposal until the swap-leg circuit and the pool reproduce the known-answer vector in `client-sdk/test/swap-fill.mjs`. It was written without the contracts repository or the source of the November 5 two-proof PoC. Statements about the PoC below come from its testnet transaction and deployed contract.

## Encoding

`P2` and `P3` are Poseidon over BN254 with two and three inputs. `chain(d, [a,b], [c,d'], ...)` is `P3(P3(d, a, b), c, d')...`, the same construction as the note commitment. A 32-byte value is two big-endian 128-bit limbs.

| Value | Definition |
| --- | --- |
| owner commitment | `chain("PSO1", [ownerX, ownerY], [role, ownerSalt])`, role 1 = maker, 2 = taker |
| terms | `chain("PST1", [sessionId, salt], [makerOwner, takerOwner], makerAsset, takerAsset, [makerAmount, takerAmount], [0, 0])` |
| session keys | `chain("PSK1", [P2(makerSessionKey), P2(takerSessionKey)])` |
| Fill ID | `chain("PSF1", sha256(networkPassphrase), pool, [expirationLedger, disclosure], [sessionKeys, terms])` |

- Terms are salted because amounts and assets are guessable. The outer link is not secret.
- The pool should supply the network and its own address when it recomputes the Fill ID. The domain check then does not depend on a caller.
- The pool can enforce expiry and check consent and cancellation signatures without learning the terms. The maker's session key is the only cancellation authority in version 1, as in the PoC.
- The role is inside the owner commitment, so a commitment cannot be moved to the other side.
- The pair `[0, 0]` is each party's fee. Version 1 has none: a 2x2 leg uses both outputs for the received note and the change.
- Values at or above the field modulus are rejected. Otherwise two different encodings could share one Fill ID.

## What the PoC already does

Source: testnet transaction `90267682ff5180ed36673485dfedfcb99157ff88aad1de23164992b9b0a5669d` and contract `CALT5HRUSTEUI2TGLIE6WSMDQFSFV7BFOI74CN5ZYHJ3RPKLSHNRCATX`.

| Item | PoC | This Fill |
| --- | --- | --- |
| Terms hash | `order.intent`, 32 bytes, passed in by the caller | the pool recomputes the Fill ID from `terms` and its own network and address |
| Consent | one Ed25519 signature per leg, under `maker_key` and `taker_key` | the same keys, bound inside the Fill ID |
| Cancellation | `cancel_swap(maker_key, expires, signature)`, which does not take the intent | the maker's key, keyed on the Fill ID |
| Verification key | its own `configure_swap` slot, documented as never accepted by `transact` | unchanged |

Each leg submits 21 public signals. The stored verification key has 28 IC points, so it expects 27, and the contract must supply the other 6. Which values those are, and in what order, needs `swap.rs`.

Measured cost, against the testnet limits read on 2026-12-22:

| Resource | PoC transaction | Per transaction | Per ledger |
| --- | --- | --- | --- |
| Instructions (declared) | 200,808,943 | 400,000,000 | 580,000,000 |
| Envelope bytes | 14,072 | 132,096 | 864,000 |
| Write bytes (declared) | 3,588 | 132,096 | 297,000 |

At this cost one ledger holds at most two swaps. The PoC predates the pending audit fixes, so the port has to be measured again.

## What the circuit and pool must enforce

The SDK checks help an honest wallet. They are not a security boundary. The following is required of the port to the current pool:

1. Each leg proof opens the Fill for one role, proves the owner key and salt behind that role's commitment, spends exactly the sold amount plus change, and creates the received note for the same owner.
2. The pool requires one maker proof and one taker proof with the same Fill ID, and rejects any nullifier repeated across the two.
3. The pool records the Fill ID as used on settlement or cancellation, whichever comes first. A reproof has the same ID, so it cannot settle twice.
4. Swap verification keys stay apart from the `transact` configs, as in the PoC, so a single leg cannot be submitted as an ordinary transaction.
5. The KYT authorization covers both proofs, both ciphertexts, the Fill ID and the expiry, and names both audit-slot owners as screened.

## Known privacy limit

On the pending contracts line, `public_output` reveals the nullifier key `nk`. The contract's own documentation says this links every spend under that private address. A participant who later uses `public_output` therefore reveals which past swap leg was theirs, whatever the owner salts were.
