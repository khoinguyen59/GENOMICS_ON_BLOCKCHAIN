# Escrow Pause State Machine — Frozen Specification (`SPEC-ESCROW-PAUSE-07`)

> **Status:** FROZEN (Wave 10, 2026-11-28). This document is the single normative reference for
> [`contracts/registry/GenomicsEscrowEngine.sol`](../../contracts/registry/GenomicsEscrowEngine.sol),
> its regression tests, the seeded invariant fuzzer
> [`test/EscrowPauseInvariantFuzz.test.js`](../../test/EscrowPauseInvariantFuzz.test.js), the complexity
> guard [`scripts/audit/check_architecture_budget.py`](../../scripts/audit/check_architecture_budget.py),
> and every independent auditor. Every escrow/pause finding MUST cite the invariant ID (`E1`..`E8`) it
> violates. A finding that contradicts an invariant (or an accepted trade-off) below is a **spec dispute
> for the project owner**, not a code defect.

## 1. Scope & Product Rule

A dataset `dataId` has a lifecycle status `Active`, `Paused`, or `Revoked`, controlled by the live NFT
owner (`GenomicsRegistry.updateDataStatus`). Buyers may hold timelocked escrow deposits
(`grantAccessWithEscrow`) that are released to the recorded seller or refunded to the buyer.

**Official product rule (ratified by the project owner, Wave 9 -> Wave 10):**

1. While `activeEscrowCount(dataId) > 0`, an `Active -> Paused` transition reverts with
   `PauseCooldownActive()` during `REPAUSE_COOLDOWN = 15 minutes` after the last unpause that happened
   while escrows were pending.
2. `Active -> Revoked` and `Paused -> Revoked` (GDPR Art. 17 erasure) ALWAYS execute with a `0 s`
   cooldown.
3. Datasets with zero pending escrows have no pause cooldown.
4. The engine stores pause state in one flat `O(1)` `PauseState` struct per dataset (no loops, no ring
   buffers, no per-actor chains, no nested mappings).

## 2. Definitions

All timestamps are `block.timestamp` seconds. For a pending escrow `(dataId, buyer)`:

| Symbol | Definition |
| :--- | :--- |
| `lockDl` | `getEscrowLockDeadline(dataId, buyer)` — effective lock deadline; `0` once settled. Undelivered escrows return `depositTime + disputeWindow`. |
| `completedDl` | Pause-credited deadline before any live-pause or revoke extension (`_completedEscrowDeadlineWithRem`). While `Active` and not `Revoked`, `lockDl == completedDl`. |
| `grantedAt` | Capsule delivery timestamp (`accessGrants.grantedAt`); `depositTime` before delivery. |
| `rawBase` | `depositTime + disputeWindow + (manualEscrowRelease ? 7d : 0)`, capped at `accessGrants.expiresAt` once delivered. `disputeWindow` includes the `24h`-floored (capped at `accessDuration`) post-delivery inspection extension. |
| `sellerPausedΔ` | Seconds the recorded seller (escrow `seller`) spent pausing the dataset since the post-delivery pause baseline. |
| `maxOtherCredit` | `rawBase - grantedAt` — the maximum pause credit granted for pauses by non-seller owners (secondary owner `O2`). |
| `lastUnpausedAt` | Timestamp of the most recent `Paused -> Active` transition. |
| `p`, `u`, `r` | Pause start, unpause, and actual revoke timestamps. `x⁻` / `x⁺` denote state immediately before / after the transaction at `x`. |

## 3. Invariants

| ID | Name | Normative statement |
| :- | :--- | :--- |
| `E1` | **No-Zero-Grace** | For every delivered pending escrow: if a pause starts at `p < lockDl(p⁻)` and the dataset is unpaused at `u` (not revoked), then `lockDl(u⁺) >= u + 900 s`. |
| `E2` | **Bounded Non-Seller Lock** | While `Active` and not `Revoked`: `lockDl <= rawBase + sellerPausedΔ + maxOtherCredit + 900 s`, where the `+900 s` grace term is anchored at the last unpause, i.e. `lockDl <= max(rawBase + sellerPausedΔ + maxOtherCredit, lastUnpausedAt) + 900 s` (see Amendment `A-1`). |
| `E3` | **No Resurrection** | If at time `t` a pending escrow has `status == Active` and `t >= lockDl`, then no sequence of owner actions can yield `lockDl > t'` at any later `t' > t`. |
| `E4` | **Revoke Floor** | If a delivered pending escrow is revoked at `r < completedDl` (from `Active` or `Paused`), then `lockDl >= r + 24 h`. |
| `E5` | **GDPR Liveness** | A transition to `Revoked` is never blocked by the pause cooldown (`PauseCooldownActive` never fires on `-> Revoked`). |
| `E6` | **Settlement Exclusivity & Conservation** | Each escrow is `released XOR refunded` (never both); the `$GENO` balance held by `GenomicsRegistry` equals the sum of all pending escrow amounts. |
| `E7` | **Cooldown Scope** | `Active -> Paused` reverts with `PauseCooldownActive` **iff** `activeEscrowCount > 0 ∧ lastEscrowUnpausedAt > 0 ∧ now < lastEscrowUnpausedAt + 900 s`. |
| `E8` | **Counter Integrity** | `activeEscrowCount(dataId)` equals the number of pending (unreleased, unrefunded) escrows according to an independent model. |

## 4. Accepted Trade-offs (Not Defects)

| ID | Trade-off | Bound | Rationale |
| :- | :--- | :--- | :--- |
| `T1` | A secondary owner `O2` (NFT re-sold) can extend the original seller `O1`'s lock by pausing. | At most `maxOtherCredit + 15 m` beyond the seller-credited base once the dataset is `Active` again (`maxOtherCredit <= 30 d`, the post-delivery inspection window). | The buyer must be compensated for inspection time lost while the dataset was paused. The bound is finite and enforced by `E2`. |
| `T2` | While a dataset remains `Paused`, the lock deadline grows with wall-clock time. | Bounded by the buyer's stuck-pause refund path (`_requireStuckPausedEligible`) and the `Revoke` floor (`E4`). | Releasing funds while the buyer cannot read the dataset would break fair exchange. |
| `T3` | A dataset with pending escrows cannot be re-paused for `15 m` after an unpause. | `REPAUSE_COOLDOWN = 900 s`; never applies to `Revoked` (`E5`) or escrow-free datasets (`E7`). | Guarantees the uninterrupted post-unpause grace of `E1` without per-actor history. |

## 5. Verification Mapping

| Invariant | Enforced by |
| :--- | :--- |
| `E1`..`E8` | Seeded property fuzzer [`test/EscrowPauseInvariantFuzz.test.js`](../../test/EscrowPauseInvariantFuzz.test.js) (`mulberry32`, `FUZZ_SEEDS` default `48`, `40` steps, independent JS oracle checked after every step). |
| Complexity budget | [`scripts/audit/check_architecture_budget.py`](../../scripts/audit/check_architecture_budget.py): zero `for`/`while` loops in deadline functions, `PauseState <= 11` fields, no nested mapping in `PauseState`. |
| Point regressions | `test/Wave9RemediationVerification.test.js` Part 1 (cooldown, GDPR `0 s`, single-pause grace). |

## 6. Spec Amendment Log

Changing any invariant or trade-off requires an explicit, dated approval by the project owner **before**
any code change. Auditor findings that conflict with this table are routed to Spec Review.

| ID | Date | Change | Approval |
| :- | :--- | :--- | :--- |
| `A-0` | 2026-11-28 | Initial freeze of `E1`..`E8` and `T1`..`T3` (Wave 10 plan, Q-escrow default). | Project owner (Wave 10 plan approval). |
| `A-1` | 2026-11-30 | Clarified `E2`: the literal bound `rawBase + sellerPausedΔ + maxOtherCredit + 900 s` contradicts `E1` whenever a single non-seller pause outlasts `maxOtherCredit` (e.g. `O2` pauses `50 h` on a `24 h` window: `E1` requires `lockDl >= u + 900 s`, which exceeds the literal bound). The fuzzer therefore enforces the anchored form `max(rawBase + sellerPausedΔ + maxOtherCredit, lastUnpausedAt) + 900 s`. No code change. | **Ratified by project owner** (`Nguyễn Trọng Khôi`, 2026-11-30; aligned with `GenomicsEscrowEngine.sol` & `EscrowPauseInvariantFuzz.test.js`). |
