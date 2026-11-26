# Graph Report - BLOCKCHAIN (Synchronized 2026-11-26, Round 2/6 Tri-System Consensus Remediation)

## Graph Freshness
- **Base commit before Round 2/6:** `40250e5` (Round 2/6 remediation commit follows immediately in `HEAD`).
- **Generation method:** Deterministic live source-tree AST/corpus synchronization on git-tracked files (the `graphify` CLI binary is not installed in `.venv`; `graph.json` was not regenerated via graphify CLI).

## Corpus Check
- **Tracked repository files:** 331 total (including `contracts/GenomicNFT.sol`, `deploy/Dockerfile.{gateway,dispatcher,caddy}`, `deploy/docker-compose.vps.yml`, `deploy/ipfs_access_gateway.py`, `scripts/demo/capsule_dispatcher.py`, `scripts/audit/audit_ui_ux_axe.py`, `frontend/vite.config.js`, `frontend/src/utils/phenopacketSafeParser.js`, `frontend/src/components/modals/DevSignerConfirmModal.jsx`, `.gitattributes`, canonical `docs/`, and `graphify-out/GRAPH_REPORT.md`)
- **Solidity source files:** 16 (7 production contracts + 4 interfaces + 2 storage bases + 3 test mocks; `GenomicsRegistry.sol`, `GenomicsMetadataStore.sol`, and `GenomicNFT.sol` hardened in Round 1 `U-02` & Round 2 `R1-L2` for canonical multihash digest pairwise distinctness across CIDv0/CIDv1 codecs; `circuits/` remains `0-diff`)
- **Automated Mocha test suites:** 34 files (`532 passing, 0 failing`; `RubricAndSecurityAudit.test.js` 13 passing; `RemediationRegression.test.js` 47 passing covering `R18-01..06r`, `FIX-70c..f`, `R18-07a..d` Gates 19–22, `R18-08a..d`, `R18-09a..d` Round 1, and `R2-01..R2-06` Round 2 probes)
- **Standalone/Hardhat Audit Scripts (`scripts/audit/*.mjs`):** 23 files
- **Frontend JS/JSX modules:** 46 files (`frontend/src/`, `234` Vite production bundle modules, `9/9` ARIA modal dialogs across `5` JSX components, `721/721` EN/VI i18n keys / `609` static `t()` keys / `0` missing, `70` SVG icons)
- **Client Cryptography & ZK modules:** 8 files (`crypto/`)
- **IPFS & Phenopackets v2 modules:** 5 files (`ipfs/`)
- **Python runtime/audit/gateway scripts:** 18 files
- **VPS Private IPFS deployment stack:** 12 files (`deploy/`, incl. `Dockerfile.caddy` & multi-arch OCI `@sha256:` pinned digests)
- **Canonical Documentation & Evidence files:** 37 tracked files under `docs/` (including freshly regenerated machine-readable reports `docs/reports/slither_latest.json` and `docs/reports/ui_ux_axe_report.json` with `52/52` online WCAG 2.2 AA scenarios)

## Cross-Layer Security Seams (Verified in Round 2/6)
1. **`deploy.js -> contractAddresses.json -> vite.config.js -> Web3Context.jsx -> kubo_client.js / pinata_uploader.js` (`R1-L3`, `R1-L4`, `C-03`, `C-07`, `U-03`):**
   - `frontend/vite.config.js` and `frontend/src/context/Web3Context.jsx` enforce strict `/^[1-9]\d*$/` validation and distinguish explicit non-empty invalid `VITE_CHAIN_ID` (e.g. `"0"`, `"abc"`) from unset/empty so invalid explicit values fail closed (`isNonLocal = true`, `HAS_VALID_CHAIN_CONFIG = false`, `CONFIGURED_CHAIN_ID = 0`, `LOCAL_RPC_PROVIDER = null`, stripping 100% loopback CSP/URLs without falling back to baked `31337`).
   - `Web3Context.probeIpfsHealth()` probes `/ipfs-rpc/version` without `/api/v0` duplication, tries same-origin `/ipfs-rpc/version` ahead of direct `:5001/api/v0/version` on local browser origins, filters SPA `text/html` fallbacks, and aborts in-flight probes via `AbortController` on unmount cleanup. `OpenSeaBottomBar.jsx` displays `kuboGateway` ahead of `kuboRpc` whenever Private Gateway mode is active.
   - `ipfs/kubo_client.js` and `ipfs/pinata_uploader.js` enforce Private Gateway fail-closed precedence across all chains including `31337` (zero hardcoded public gateway fallback).
2. **`deploy/Caddyfile.example <-> deploy/ipfs_access_gateway.py` (`R1-L1`, `R1-L9`, `C-01`, `U-05`):**
   - `deploy/ipfs_access_gateway.py` enforces pre-`ecrecover` read-only `bad_auth_ip`, `denied_get_ip`, `auth_get_ip`, format/skew, `auth_get_wallet_limiter`, `nonces.is_used`, and `nonces.check_capacity` (`AND expires_at >= ?`) checks (`0` `ecrecover`/`0` RPC on bursts), and arms `_post_allow_half_close_grace` strictly AFTER rate-limiters, format/skew/replay/capacity checks, AND `ecrecover` succeed — clearing it on every `429`/concurrency-cap/ineligible/abort branch so dummy-header stalled POSTs and concurrency-cap `429` responses remain strictly `0ms` non-blocking (`R2-04`) while preserving bounded active drain for already-eligible quota-cap callers (`R18-06q`).
   - `deploy/Dockerfile.{gateway,dispatcher,caddy}` and `deploy/docker-compose.vps.yml` pin empirically verified multi-arch OCI image index `@sha256:` digests (`python:3.12.10-slim-bookworm`, `caddy:2.8.4-alpine`, `ipfs/kubo:v0.32.1`, verified via `docker buildx imagetools inspect` containing both `linux/amd64` and `linux/arm64`).
3. **`vcfParser.js -> DragDropMintingStudio.jsx -> datasetService.js -> pdf_generator.js / phenopacket_builder.js / kubo_client.js` (`R1-C2`, `R1-L7`, `C-04a/b`, `P2-01..04`):**
   - `frontend/src/utils/phenopacketSafeParser.js` exports `resolveCatalogDisplayFields(...)` used by `useGenomicCatalog.js`: when live IPFS `diseases[0].term.label` matches the seeded Vietnamese label (`liveDiseaseMatchesSeed === true`), `titleEn`/`traitEn` render English `fallbackPreset.titleEn`/`traitEn` while `titleVi`/`traitVi` render Vietnamese; when live IPFS is edited OR partial (`{ id: "pheno-partial", files: [...] }`), live IPFS is strictly authoritative with zero static backfill from `fallbackPreset`/`fallbackSeed` and live category fields override `categoryVi`/`categoryEn` (`R2-06`).
   - `DragDropMintingStudio.jsx` `<input type="file" accept>` includes `.bcf,.gvcf,.g.vcf,.gvcf.gz,.fq.gz` matching `vcfParser.js`; all 4 metadata verification badge surfaces (`DatasetCatalogGrid.jsx`, `DatasetCatalogTable.jsx`, `OpenSeaSpotlightShowcase.jsx`, `AssetDetailModal.jsx`) explicitly map `ipfs_unreachable` to `t("evmMetadataUnreachableBadge")`.
4. **`GenomicsRegistry.sol / GenomicNFT.sol -> datasetService.js -> crypto/storage/key_vault.js` & `capsule_dispatcher.py` (`R1-C1`, `R1-C3`, `R1-C4`, `R1-L2`, `R1-L8`):**
   - `contracts/GenomicNFT.sol` extracts canonical 32-byte multihash digests across Base58btc CIDv0 (`34 B`) and Base32 CIDv1 (`dag-pb`/`raw`/`dag-cbor` with `SHA2-256`, `BLAKE2b-256`, `SHA2-512`) inside `_validateCidAndExtractDigest(...)` and enforces pairwise canonical digest distinctness across `(rawCid, summaryCid, metadataCid)` (`R2-05`).
   - `scripts/demo/capsule_dispatcher.py` normalizes `cryptography.exceptions.UnsupportedAlgorithm` (`secp160r1`/`SM2`) into `ValueError` -> `_RbfUnrecoverableError("quarantine", ...)` triggering 21k-gas same-nonce cancel + quarantine + auto-unquarantine on rotation (`R2-01`); persists bumped rejected RBF/cancel fee floors under `--max-fee-gwei` for BOTH `"replacement transaction underpriced"`/`"fee too low"` AND unmined `"already known"` (`R2-02`); passes cached `chainId` and wraps `build_transaction` + Stage-0 `reconcile_inflight_tx` in `try/except` (`R2-02`); persists `initialStartBlock`, sanitizes malformed `pendingOrders`/rotation checkpoint entries, enforces strict RFC 4648 base64url validation, and fails closed on missing/unsupported vault v2 `vaultKdf` (`R2-03`).
5. **`package.json / frontend/package.json / README.md -> scripts/deploy & scripts/demo -> useGenomicCatalog.js / Web3Context.jsx` (`C-05`, `C-06`, `R1-L5`, `R1-L6`):**
   - `package.json` `demo:web3` and `deploy:localhost` fail closed on live EVM + Private Kubo (offline modes isolated to `:offline` scripts); `scripts/audit/audit_ui_ux_axe.py` covers `#dev-signer-confirm-modal`, `#navbar-dev-signer-badge` (`9.07:1` Light/Dark), and `#ipfs-degraded-banner` across `37/37` offline and `52/52` online WCAG 2.2 AA scenarios.
   - All 12 documentation/spec/report files + `GRAPH_REPORT.md` reconciled to live Round 2 metrics (`INV-18`).

## Architecture Module Topology (Verified Live)

### 1. On-Chain EVM Protocol (`contracts/`, Solidity `0.8.24` Cancun + `viaIR`)
- **Core Registry & Storage:** `GenomicsRegistry.sol` (`21,601 B` runtime / `42,772 B` init), `registry/GenomicsRegistryStorage.sol`, `registry/GenomicsMetadataStore.sol` (`10,887 B` / `11,206 B`), `registry/GenomicsEscrowEngine.sol` (`8,735 B` / `8,965 B`)
- **Tokenomics & Governance:** `GenomicToken.sol` (`5,371 B` / `6,468 B`), `GenomicNFT.sol` (`16,331 B` / `17,529 B`, EIP-2981 + canonical multihash distinctness `R1-L2`), `GenomicTimelock.sol` (`5,279 B` / `6,533 B`, `admin = 0x0`)
- **Zero-Knowledge Verifier:** `GenomicZkVerifier.sol` (`17,412 B` / `18,614 B`), `zk/GenomicZkBountyStorage.sol`

### 2. Zero-Knowledge Circuit & Artifacts (`circuits/` — `0-diff`)
- `circuits/genomic_variant_proof.circom` -> `circuits/build/genomic_variant.r1cs` (`66,720 B`, 366 constraints, 3 public inputs, 91-round BN254 MiMC-7)
- `frontend/public/zk/genomic_variant.zkey` (`209,343 B`) & `verification_key.json` (`3,548 B`, `IC=4`)

### 3. VPS Infrastructure & Cross-OS Hygiene (`.gitattributes`, `deploy/`, `.github/workflows/`)
- `.gitattributes` enforces `eol=lf`; tracked `*.sh` (`0755`) & `assets/readme/genochain_banner.svg` verified `0` CRLF.
- `deploy/docker-compose.vps.yml` & `deploy/Dockerfile.{gateway,dispatcher,caddy}` pin multi-arch OCI `@sha256:` digests (`python:3.12.10-slim-bookworm`, `caddy:2.8.4-alpine`, `ipfs/kubo:v0.32.1`), `GATEWAY_AUTH_GET_IP_RATE_PER_MIN`, `pids_limit`, `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `secrets:`, non-root Caddy (`10001:10001`), and portable healthchecks.
- `.github/workflows/{ci,security_ci}.yml` pin all actions to 40-hex SHAs and enforce demo-entrypoint + zero-CRLF + build-drift probes.

## Verification Status Snapshot (Round 2/6 — Pending Blind 3-System Cold Audit)
- **22/22 Empirical Verification Gates:** PASS *(Proves baseline + adversarial probe non-regression ONLY; does NOT substitute for cold 6-surface `S1–S6` line-by-line auditing.)*
- **Hardhat Mocha Suite:** `532 passing / 0 failing` (`34` test files, incl. `R18-07a..d`, `R18-08a..d`, `R18-09a..d`, and `R2-01..R2-06`)
- **Stress & Diverse Datasets:** `independent_stress_suite.mjs` `24/24 PASS` (live EVM Test 2.7), `test_diverse_datasets_e2e.mjs` `14/14 PASS`, `test_chunked_fuzz.mjs` `4/4 PASS`
- **Solhint / Slither / EIP-170 / npm audit / i18n:** `0/0` lint, `0 High / 0 Medium` Slither on prod `contracts/` (`92` raw detectors / `77` parsed), `7/7` EIP-170/3860, `0/0` prod vulnerabilities (root & `frontend/`), `721/721` EN/VI keys (`609` static `t()`, `0` missing), `70` SVG icons
- **Evidence, Hygiene, UI/UX, Cross-OS LF & Docker Lint:** `3/3` hygiene, `30/30` evidence checksums, `15/15` UI/UX adversarial (`9/9` ARIA modal dialogs across `5` JSX components), `18/18` `py_compile`, `2/2` `bash -n` (`0755`), fail-closed `demo:web3`, `0` CRLF on `*.sh` & `genochain_banner.svg`, Docker Compose `config --quiet` PASS (2 profiles)
- **Vite Build & CSP (Gate 09):** `234 modules`, `0` loopback CSP/URL leaks across `VITE_CHAIN_ID=11155111`, unset `VITE_CHAIN_ID` + non-local `contractAddresses.json`, AND explicit invalid `VITE_CHAIN_ID=0`/`abc`; `default-src 'self';`, `dist/_headers` anti-clickjacking verified
- **WCAG 2.2 AA (`axe-core`):** `37/37` offline & `52/52` online PASS (`0` blocking violations, `0px` overflow; `#dev-signer-confirm-modal`, `#navbar-dev-signer-badge` `9.07:1`, `#ipfs-degraded-banner`)
- **Live Stack (Gates 12–18):** Private Kubo `0.32.1` PNET (`Peers: 0`), CIDv0/CIDv1 parity, fail-closed `deploy:localhost` + `verify:deploy` (`failures=0, warnings=0`, `40` recursive pins), `live_chain_audit.py` + live `web3_demo.py` + live `live_execution_e2e.mjs`, live SIWE Gateway `:8090` + Dispatcher `:8091`, Sovereign Timelock `4/4` contracts (`capsuleDispatcher=0x0`, `faucetEnabled=false`), Playwright E2E `4/4` flows (`0` console/page errors), **`OPEN_PORTS == []`**
