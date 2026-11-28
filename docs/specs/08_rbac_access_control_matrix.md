# Role-Based Access Control (RBAC) Matrix & Core Contract Bytecode Baseline (`SPEC-RBAC-08`)

> **Scope:** Authoritative access-control specification (Rubric 3.3 Option A — `SC-05`) and core contract bytecode/initcode baseline (`SC-08`, `SC-06`) for [`contracts/GenomicsRegistry.sol`](../../contracts/GenomicsRegistry.sol), [`contracts/GenomicNFT.sol`](../../contracts/GenomicNFT.sol), [`contracts/GenomicToken.sol`](../../contracts/GenomicToken.sol), [`contracts/GenomicZkVerifier.sol`](../../contracts/GenomicZkVerifier.sol), [`contracts/GenomicTimelock.sol`](../../contracts/GenomicTimelock.sol), [`contracts/registry/GenomicsMetadataStore.sol`](../../contracts/registry/GenomicsMetadataStore.sol), [`contracts/registry/GenomicsEscrowEngine.sol`](../../contracts/registry/GenomicsEscrowEngine.sol), and [`deploy/ipfs_access_gateway.py`](../../deploy/ipfs_access_gateway.py).

## 1. Architectural Rationale: Ownership-Scoped Modifiers vs Enumerated `AccessControl` (`SC-05`, `SC-08`, `SC-06`)

1. **Dynamic Per-Dataset Ownership vs Global Static Roles (`SC-05`):**
   - Protocol governance uses OpenZeppelin `AccessControlEnumerable` / `TimelockController` roles (`PROPOSER_ROLE`, `EXECUTOR_ROLE`, `CANCELLER_ROLE`, `DEFAULT_ADMIN_ROLE`) inside [`contracts/GenomicTimelock.sol`](../../contracts/GenomicTimelock.sol) coupled with two-step ownership handoff (`Ownable2Step`) across all four sovereign contracts (`GenomicsRegistry`, `GenomicNFT`, `GenomicToken`, `GenomicZkVerifier`) and disabled `renounceOwnership()` (`OwnershipRenunciationDisabled()`).
   - Dataset-level permissions (`DataOwner`, `AuthorizedWorker`, `GrantedBuyer`) are dynamically scoped to `(dataId, tokenId, workerEpoch)` and follow live ERC-721 ownership (`GenomicNFT.ownerOf(tokenId)`). Duplicating per-token ownership into static `bytes32` OpenZeppelin `AccessControl` role mappings would create a second source of truth that could desynchronize on ERC-721 transfers and consume critical `GenomicsRegistry` initcode headroom.
2. **EIP-170 / EIP-3860 Bytecode & Internal Complexity Budget Baseline (`SC-08`):**
   - Verified on `solc 0.8.24` (`cancun`, `viaIR: true`, `runs: 200`) via [`scripts/audit/check_eip170.py`](../../scripts/audit/check_eip170.py) and [`scripts/audit/check_architecture_budget.py`](../../scripts/audit/check_architecture_budget.py):
     - `GenomicsRegistry`: Runtime `23,104 / 24,576 B` (margin `1,472 B`); Init `48,417 / 49,152 B` (margin `735 B`); `DeployInit(+96B args)` = `48,513 / 49,152 B` (EVM margin `639 B`; internal headroom above `MIN_REGISTRY_DEPLOY_HEADROOM = 500` is **`139 B`**).
     - `GenomicsEscrowEngine`: Runtime `12,168 / 24,576 B`, Init `12,442 / 49,152 B` (`loops = 0`, `PauseState = 11 / 11` fields, immutable `REGISTRY = msg.sender`).
     - `GenomicsMetadataStore`: Runtime `11,519 / 24,576 B`, Init `11,850 / 49,152 B` (immutable `REGISTRY = msg.sender`).
     - `GenomicZkVerifier`: Runtime `19,639 / 24,576 B`, Init `20,851 / 49,152 B`.
     - `GenomicNFT`: Runtime `18,662 / 24,576 B`, Init `19,860 / 49,152 B`.
     - `GenomicToken`: Runtime `5,626 / 24,576 B`, Init `6,758 / 49,152 B`.
     - `GenomicTimelock`: Runtime `5,279 / 24,576 B`, Init `6,533 / 49,152 B`.
   - Auxiliary child contracts (`GenomicsMetadataStore`, `GenomicsEscrowEngine`) remain constructor-deployed with immutable `REGISTRY = msg.sender` unless a compiled change breaches the `500 B` internal initcode headroom guard.
3. **On-Chain CID / Capsule Validator Boundary (`SC-06`):**
   - `GenomicNFT` retains deterministic pure validation for CIDv0/CIDv1 multihashes, XSS-safe `tokenURI` schemes, and RFC 8259 JSON key capsules (`validateCid`, `validateCapsule`) while staying `5,914 B` below EIP-170 (`18,662 / 24,576 B`). Trait commitments remain anchored in `GenomicZkVerifier` (`variantCommitment`) rather than duplicating clinical trait fields inside ERC-721 storage.

---

## 2. Canonical RBAC Matrix (Role x Resource x Action x Enforcement)

| Role | Target Contract / Service | Authorized Actions | Guard / Modifier | Rejection Error / Status on Unauthorized Caller |
| :--- | :--- | :--- | :--- | :--- |
| **Timelock Proposer / Executor** | `GenomicTimelock` | `schedule`, `cancel` (`PROPOSER_ROLE` / `CANCELLER_ROLE`); `execute` after `minDelay` (`EXECUTOR_ROLE`) | OpenZeppelin `AccessControl` (`onlyRole`) | `AccessControlUnauthorizedAccount(caller, role)` / `TimelockUnexpectedOperationState` |
| **Protocol Governance (`owner()` / `GenomicTimelock`)** | `GenomicsRegistry`, `GenomicNFT`, `GenomicToken`, `GenomicZkVerifier` | `transferOwnership` / `acceptOwnership` (`Ownable2Step`), `setCommitRevealRequired`, `setLegacyRegistrationDisabled`, `setCapsuleDispatcher`, `disableCapsuleDispatcher`, `setZkVerifier`, `resolveEscrowDispute`, `setRegistryContract` (one-shot), `mint`, `setFaucetConfig`, `setupVerificationKeyV2`, `setApprovedLabAttestor`, `setRequireLabAttestation`, `setBountyCreationPaused`, `rescueTokens` (non-escrow tokens only) | `onlyOwner` (`Ownable2Step`); `renounceOwnership` permanently disabled | `OwnableUnauthorizedAccount(caller)`; `OwnershipRenunciationDisabled()`; `CannotRescuePaymentToken()`; `RegistryAlreadySet()` |
| **Deploying `GenomicsRegistry` Contract** | `GenomicNFT`, `GenomicsMetadataStore`, `GenomicsEscrowEngine` | `mintGenomicNFT`; all catalog/worker/hash mutators on `GenomicsMetadataStore`; all escrow/grant/capsule mutators on `GenomicsEscrowEngine` | `onlyRegistry` (`msg.sender == registryContract` or `msg.sender == REGISTRY`) | `OnlyRegistry()` on `GenomicNFT`; `NotDataOwner()` on `GenomicsMetadataStore` & `GenomicsEscrowEngine` |
| **Linked `GenomicNFT` Contract** | `GenomicsRegistry` | `resetAuthorizedWorkersForToken(tokenId)` callback during `_update` ERC-721 transfer | `msg.sender == address(GENOMIC_NFT)` | `NotDataOwner()` |
| **Live Dataset Owner (`GenomicNFT.ownerOf(tokenId)`)** | `GenomicsRegistry` | `updateDataStatus` (`Active`/`Paused`/`Revoked`), `updateDataPrice`, `grantDirectAccess`, `setDatasetBlindTags`, `setAuthorizedCapsuleWorker`, `setDispatcherOptOut`, `storeOwnerHandoffCapsule`, `getOwnerHandoffCapsule`, `getCapsuleForBuyer`, `storeTransformedCapsule`, `emitTransformedCapsule` | `onlyDataOwner(dataId)` / `onlyMutableDataOwner(dataId)` | `NotDataOwner()` (including prior owner after NFT transfer); `ConsentPermanentlyRevoked()` once `Revoked` |
| **Authorized Capsule Worker / Global Dispatcher** | `GenomicsRegistry` | `storeTransformedCapsule`, `emitTransformedCapsule`, `buyerCapsules` (mode 2 read while grant active) | `onlyDataOwnerOrDispatcher(dataId)`: epoch-scoped `isAuthorizedWorker(dataId, caller)` or `(caller == capsuleDispatcher && !dispatcherDisabled[dataId])`; auto-reset on NFT transfer | `NotDataOwner()` when unauthorized, after NFT transfer epoch bump, or when `dispatcherDisabled[dataId] == true` |
| **Researcher / Buyer** | `GenomicsRegistry` | `registerResearcherPublicKey`, `grantAccess`, `grantAccessWithEscrow`, `confirmCapsuleAndReleaseEscrow`, `disputeCapsule`, `claimEscrowRefund`, `claimDisputeTimeoutRefund`, `getTransformedCapsule`, `buyerCapsules` (mode 1), `recordStudyReuse` | Active license + dataset `Active` (`hasActiveAccess`, `getBuyerCapsuleByMode`, `_requireValidDataId`); `msg.sender != nftOwner` on purchase | `OwnerCannotBuyOwnData()`, `ResearcherPublicKeyNotSet()`, `AccessNotGranted()`, `AccessExpired()`, `DataNotActive()` |
| **ZK Bounty Sponsor** | `GenomicZkVerifier` | `createZkBounty`, `createAttestedZkBounty`, `closeExpiredBounty` (after `expiresAt`) | Sponsor ownership check (`msg.sender == bounty.sponsor \|\| msg.sender == owner()`) | `OnlyBountySponsor()`, `BountyNotExpired()`, `BountyCreationPaused()` |
| **Approved Sequencing Lab Attestor** | `GenomicZkVerifier` | Off-chain ECDSA signature over `(donor, targetTraitId, variantCommitment, rawDataHash, chainId, verifier, deadline)` verified on-chain | `approvedLabAttestors[recoveredSigner] == true` + single-use digest replay map | `LabAttestationRequired()`, `InvalidLabAttestation()`, `AttestationExpired()` |
| **SIWE-Authenticated Caller (Off-Chain Gateway)** | `deploy/ipfs_access_gateway.py` | `GET /ipfs/<cid>` / `GET /v1/ipfs/<cid>` for encrypted `rawCiphertextCid` & `summaryCiphertextCid`; `POST /api/v0/upload` for eligible wallets | SIWE signature + single-use nonce + on-chain `hasActiveAccess(dataId, wallet)` or live `nftOwner` (except `Revoked` blocked for all) | `HTTP 401` (missing/invalid/replayed SIWE); `HTTP 403` (stranger EOA, paused buyer, or revoked dataset) |

---

## 3. Empirical Verification Mapping

- Automated RBAC rejection & positive control suite: [`test/RbacAccessControlMatrix.test.js`](../../test/RbacAccessControlMatrix.test.js)
- Bytecode & complexity guards: [`scripts/audit/check_eip170.py`](../../scripts/audit/check_eip170.py) and [`scripts/audit/check_architecture_budget.py`](../../scripts/audit/check_architecture_budget.py)
- ABI synchronization check: [`scripts/deploy/sync_abis.py`](../../scripts/deploy/sync_abis.py) (`--check`)
