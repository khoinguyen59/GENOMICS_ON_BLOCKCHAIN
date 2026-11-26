# Graph Report - BLOCKCHAIN (Synchronized 2026-11-26, Round 3/6 Tri-System Consensus Remediation)

## Graph Freshness
- **Base commit before Round 3/6:** `4c5d2c1` (Round 3/6 remediation commit follows immediately in `HEAD`).
- **Generation method:** Deterministic live source-tree AST/corpus synchronization on git-tracked files (the `graphify` CLI binary is not installed in `.venv`; `graph.json` was not regenerated via graphify CLI).

## Corpus Check
- **Tracked repository files:** 331 total (including `contracts/GenomicNFT.sol`, `contracts/GenomicZkVerifier.sol`, `contracts/registry/GenomicsMetadataStore.sol`, `deploy/Dockerfile.{gateway,dispatcher,caddy}`, `deploy/docker-compose.vps.yml`, `deploy/ipfs_access_gateway.py`, `scripts/demo/capsule_dispatcher.py`, `scripts/audit/audit_ui_ux_axe.py`, `frontend/vite.config.js`, `frontend/src/utils/phenopacketSafeParser.js`, `frontend/src/components/modals/DevSignerConfirmModal.jsx`, `.gitattributes`, canonical `docs/`, and `graphify-out/GRAPH_REPORT.md`)
- **Solidity source files:** 16 (7 production contracts + 4 interfaces + 2 storage bases + 3 test mocks; Round 3 `R2-C1` hardened printable-ASCII checks in `GenomicsMetadataStore.sol` plus strict RFC-3629 UTF-8 + length caps in `GenomicZkVerifier.sol` and `GenomicNFT.sol`; `circuits/` remains `0-diff`)
- **Automated Mocha test suites:** 34 files (`536 passing, 0 failing`; `RubricAndSecurityAudit.test.js` 13 passing; `RemediationRegression.test.js` 51 passing covering `R18-01..06r`, `FIX-70c..f`, `R18-07a..d` Gates 19–22, `R18-08a..d`, `R18-09a..d` Round 1, `R2-01..R2-06` Round 2, and `R3-01..R3-04` Round 3 probes)
- **Standalone/Hardhat Audit Scripts (`scripts/audit/*.mjs`):** 23 files
- **Frontend JS/JSX modules:** 46 files (`frontend/src/`, `234` Vite production bundle modules, `9/9` ARIA modal dialogs across `5` JSX components, `725/725` EN/VI i18n keys / `613` static `t()` keys / `0` missing, `70` SVG icons)
- **Client Cryptography & ZK modules:** 8 files (`crypto/`)
- **IPFS & Phenopackets v2 modules:** 5 files (`ipfs/`)
- **Python runtime/audit/gateway scripts:** 18 files
- **VPS Private IPFS deployment stack:** 12 files (`deploy/`, incl. `Dockerfile.caddy` & multi-arch OCI `@sha256:` pinned digests)
- **Canonical Documentation & Evidence files:** 37 tracked files under `docs/` (`16` tracked `.md` files repository-wide: `13` under `docs/` + `README.md` + `deploy/DEPLOYMENT_RUNBOOK.md` + `graphify-out/GRAPH_REPORT.md`, plus freshly regenerated machine-readable reports `docs/reports/slither_latest.json` and `docs/reports/ui_ux_axe_report.json` with `52/52` online WCAG 2.2 AA scenarios)

## Cross-Layer Security Seams (Verified in Round 3/6)
1. **`deploy.js -> contractAddresses.json -> vite.config.js -> Web3Context.jsx -> kubo_client.js / pinata_uploader.js` (`R2-L1`, `R2-L2`, `R1-L3`, `R1-L4`, `C-03`, `C-07`, `U-03`):**
   - `frontend/vite.config.js` and `frontend/src/context/Web3Context.jsx` enforce strict `/^[1-9]\d*$/` validation and fail closed on explicit invalid `VITE_CHAIN_ID` (`isNonLocal = true`, `HAS_VALID_CHAIN_CONFIG = false`, `CONFIGURED_CHAIN_ID = 0`, `LOCAL_RPC_PROVIDER = null`).
   - `Web3Context.jsx`, `OpenSeaBottomBar.jsx`, and `App.jsx` share `resolveEvmTelemetryState(...)` so `!HAS_VALID_CHAIN_CONFIG` displays truthful `"EVM Unconfigured"` (never green Live or `"Wrong Chain (Switch 0)"` CTA) and RPC-less valid chains display `"EVM Awaiting Wallet"` until connected (`R2-L2`).
   - `Web3Context.probeIpfsHealth()` verifies non-HTML JSON `{status: "ok"}` on Private Gateway `/healthz`, strips trailing `/api/v0` before matching `isLocalRawKuboRpc` / probing `/version`, probes local Kubo Gateway with `?format=raw` (`/ipfs-gw/...?format=raw` first -> verified live `200 application/vnd.ipld.raw` against Kubo `0.32.1`), and shares `selectActiveIpfsEndpoint` parity across both `OpenSeaBottomBar.jsx` and `AdminPortal.jsx` (`R2-L1`).
2. **`deploy/Caddyfile.example <-> deploy/ipfs_access_gateway.py` (`R2-I1`, `R1-L1`, `R1-L9`, `C-01`, `U-05`):**
   - `deploy/ipfs_access_gateway.py` enforces pre-`ecrecover` read-only rate/saturation/nonce checks (`0` `ecrecover`/`0` RPC on bursts), arms `_post_allow_half_close_grace` strictly post-`ecrecover`, removes the dead flag reset on over-quota `429` (`R2-I1`, retaining bounded active drain for eligible callers per `R18-06q`), and pins multi-arch OCI `@sha256:` image digests across `deploy/Dockerfile.{gateway,dispatcher,caddy}` and `deploy/docker-compose.vps.yml`.
3. **`vcfParser.js -> DragDropMintingStudio.jsx -> datasetService.js -> phenopacketSafeParser.js / UI Localization` (`R2-L4`, `R2-L5`, `R1-C2`, `R1-L7`):**
   - `deploy.js` records `phenotypeLabel` in `seedMetadata.json` for all 13 seeded cohorts, and `resolveCatalogDisplayFields(...)` requires BOTH non-empty `seedHpoPrefix` AND matching phenotype label before substituting preset traits — preserving edited live Phenopacket labels even under identical `SO:` IDs (`R2-L5`).
   - All 4 remaining raw `.disease` UI/alt sites (`PatientSovereignVault.jsx`, `OpenSeaSpotlightShowcase.jsx`, `GenomicVisualCover.jsx`) now localize via `getLocalizedTitle` / `useLanguage` (`R2-L4`).
4. **`GenomicsRegistry.sol / GenomicNFT.sol / GenomicZkVerifier.sol / GenomicsMetadataStore.sol <-> capsule_dispatcher.py` (`R2-C1`, `R2-L3`, `R1-C1/C3/C4`, `R1-L2/L8`):**
   - **On-Chain Defense-in-Depth (`R2-C1` Layer B):** `GenomicsMetadataStore.setResearcherPublicKey` enforces printable ASCII (`0x20..0x7E` + `\t`/`\n`/`\r`, rejecting `0xff` and control bytes); `GenomicZkVerifier` enforces `1..512 B` + strict RFC-3629 UTF-8 on `traitDescription`; `GenomicNFT` enforces strict RFC-3629 UTF-8 on `validateTokenUri` and `_scanJsonString` inside `validateCapsule` (`R3-01`).
   - **Off-Chain Dispatcher Resilience (`R2-C1` Layer A & `R2-L3`):** `scripts/demo/capsule_dispatcher.py` scans `ResearcherKeyRegistered` via raw `w3.eth.get_logs` (adaptive chunk bisection, reading ONLY `topics[1]` + `blockNumber` + `logIndex`, NEVER UTF-8 decoding `data`), reads `researcherPublicKeys` via `fetch_researcher_pubkey_safe` (raw `w3.eth.call` + `eth_abi.decode(["bytes"], ...)` raising typed `InvalidUtf8PubkeyError` with `sha256(raw_bytes)` -> Stage-0 21k-gas cancel+quarantine, Stage-1 deduplicated quarantine, `R3-02`), matches Nethermind/Erigon `"FeeTooLow"` / `"gas price too low"` variants via `_is_underpriced_or_fee_too_low_error`, and seeds EIP-1559 RBF fee floors from legacy Type-0 `inFlightGasPrice` (`R3-03`).
5. **`package.json / frontend/package.json / README.md -> scripts/deploy & scripts/demo -> Docs Reconciliation` (`R2-L6`, `C-05`, `C-06`, `R1-L5`, `R1-L6`):**
   - Primary entrypoints fail closed on live EVM + Private Kubo; all **16 tracked `.md` files** (`13` under `docs/` + `README.md` + `deploy/DEPLOYMENT_RUNBOOK.md` + `graphify-out/GRAPH_REPORT.md`) reconciled to live Round 3 metrics, exact `#L` source anchors, and `0` dead links (`INV-18`).

## Architecture Module Topology (Verified Live)

### 1. On-Chain EVM Protocol (`contracts/`, Solidity `0.8.24` Cancun + `viaIR`)
- **Core Registry & Storage:** `GenomicsRegistry.sol` (`21,601 B` runtime / `42,948 B` init), `registry/GenomicsRegistryStorage.sol`, `registry/GenomicsMetadataStore.sol` (`11,058 B` / `11,382 B`), `registry/GenomicsEscrowEngine.sol` (`8,735 B` / `8,965 B`)
- **Tokenomics & Governance:** `GenomicToken.sol` (`5,371 B` / `6,468 B`), `GenomicNFT.sol` (`17,775 B` / `18,973 B`, EIP-2981 + canonical multihash distinctness `R1-L2` + RFC-3629 UTF-8 `R2-C1`), `GenomicTimelock.sol` (`5,279 B` / `6,533 B`, `admin = 0x0`)
- **Zero-Knowledge Verifier:** `GenomicZkVerifier.sol` (`18,309 B` / `19,511 B`, `MAX_TRAIT_DESCRIPTION_BYTES = 512` + RFC-3629 UTF-8 `R2-C1`), `zk/GenomicZkBountyStorage.sol`

### 2. Zero-Knowledge Circuit & Artifacts (`circuits/` — `0-diff`)
- `circuits/genomic_variant_proof.circom` -> `circuits/build/genomic_variant.r1cs` (`66,720 B`, 366 constraints, 3 public inputs, 91-round BN254 MiMC-7)
- `frontend/public/zk/genomic_variant.zkey` (`209,343 B`) & `verification_key.json` (`3,548 B`, `IC=4`)

### 3. VPS Infrastructure & Cross-OS Hygiene (`.gitattributes`, `deploy/`, `.github/workflows/`)
- `.gitattributes` enforces `eol=lf`; tracked `*.sh` (`0755`) & `assets/readme/genochain_banner.svg` verified `0` CRLF.
- `deploy/docker-compose.vps.yml` & `deploy/Dockerfile.{gateway,dispatcher,caddy}` pin multi-arch OCI `@sha256:` digests (`python:3.12.10-slim-bookworm`, `caddy:2.8.4-alpine`, `ipfs/kubo:v0.32.1`), `GATEWAY_AUTH_GET_IP_RATE_PER_MIN`, `pids_limit`, `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `secrets:`, non-root Caddy (`10001:10001`), and portable healthchecks.
- `.github/workflows/{ci,security_ci}.yml` pin all actions to 40-hex SHAs and enforce demo-entrypoint + zero-CRLF + build-drift probes.

## Verification Status Snapshot (Round 3/6 — Pending Blind 3-System Cold Audit)
- **22/22 Empirical Verification Gates:** PASS *(Proves baseline + adversarial probe non-regression ONLY; does NOT substitute for cold 6-surface `S1–S6` line-by-line auditing.)*
- **Hardhat Mocha Suite:** `536 passing / 0 failing` (`34` test files, incl. `R18-07a..d`, `R18-08a..d`, `R18-09a..d`, `R2-01..R2-06`, and `R3-01..R3-04`)
- **Stress & Diverse Datasets:** `independent_stress_suite.mjs` `24/24 PASS` (live EVM Test 2.7), `test_diverse_datasets_e2e.mjs` `14/14 PASS`, `test_chunked_fuzz.mjs` `4/4 PASS`
- **Solhint / Slither / EIP-170 / npm audit / i18n:** `0/0` lint, `0 High / 0 Medium` Slither on prod `contracts/` (`92` raw detectors / `77` parsed), `7/7` EIP-170/3860, `0/0` prod vulnerabilities (root & `frontend/`), `725/725` EN/VI keys (`613` static `t()`, `0` missing), `70` SVG icons
- **Evidence, Hygiene, UI/UX, Cross-OS LF & Docker Lint:** `3/3` hygiene, `30/30` evidence checksums, `15/15` UI/UX adversarial (`9/9` ARIA modal dialogs across `5` JSX components), `18/18` `py_compile`, `2/2` `bash -n` (`0755`), fail-closed `demo:web3`, `0` CRLF on `*.sh` & `genochain_banner.svg`, `4/4` multi-arch `@sha256:` Docker pins verified
- **Vite Build & CSP (Gate 09):** `234 modules`, `6/6` modes PASS (`0` loopback CSP/URL leaks across `VITE_CHAIN_ID=11155111`, unset `VITE_CHAIN_ID` + non-local `contractAddresses.json`, AND explicit invalid `VITE_CHAIN_ID=0`/`abc`/`031337`; `default-src 'self';`, `dist/_headers` anti-clickjacking verified)
- **WCAG 2.2 AA (`axe-core`):** `37/37` offline & `52/52` online PASS (`0` blocking violations, `0px` overflow; `#dev-signer-confirm-modal`, `#navbar-dev-signer-badge` `9.07:1`, `#ipfs-degraded-banner`)
- **Live Stack (Gates 12–18):** Private Kubo `0.32.1` PNET (`Peers: 0`), live `?format=raw` Vite proxy `200 application/vnd.ipld.raw`, CIDv0/CIDv1 parity, fail-closed `deploy:localhost` + `verify:deploy` (`failures=0, warnings=0`), `live_chain_audit.py` + live `web3_demo.py` + live `live_execution_e2e.mjs`, live SIWE Gateway `:8090` + Dispatcher `:8091`, Sovereign Timelock `4/4` contracts (`owner() == GenomicTimelock`, `capsuleDispatcher=0x0`, `faucetEnabled=false`), Playwright E2E `4/4` flows (`0` console/page errors), **`OPEN_PORTS == []`**
