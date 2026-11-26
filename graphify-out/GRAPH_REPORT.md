# Graph Report - BLOCKCHAIN (Synchronized 2026-11-26, Round 1/6 Tri-System Consensus Remediation)

## Graph Freshness
- **Base commit before Round 1/6:** `7f833ab` (Round 1/6 remediation commit follows immediately in `HEAD`).
- **Generation method:** Deterministic live source-tree AST/corpus synchronization on git-tracked files (the `graphify` CLI binary is not installed in this local environment; `graph.json` was not regenerated via graphify CLI).

## Corpus Check
- **Tracked repository files:** 331 total (including `frontend/src/components/modals/DevSignerConfirmModal.jsx`, `.gitattributes`, `deploy/Dockerfile.caddy`, `frontend/src/components/common/ErrorBoundary.jsx`, `frontend/src/utils/phenopacketSafeParser.js`, canonical `docs/`, and `graphify-out/GRAPH_REPORT.md`; stray untracked root `FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md` removed while preserving tracked `docs/FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md`)
- **Solidity source files:** 16 (7 production contracts + 4 interfaces + 2 storage bases + 3 test mocks; `GenomicNFT.sol`, `GenomicsRegistry.sol`, and `GenomicsMetadataStore.sol` hardened in Round 1/6 for `U-02` pairwise distinct 3-artifact CIDs & SHA-256 hashes; `circuits/` 0-diff)
- **Automated Mocha test suites:** 34 files (`526 passing, 0 failing`; `RubricAndSecurityAudit.test.js` 13 passing; `RemediationRegression.test.js` 41 passing covering `R18-01..06r`, `FIX-70c..f`, `R18-07a..d` Gates 19–22, `R18-08a..d`, and `R18-09a..d` Round 1/6 probes)
- **Standalone/Hardhat Audit Scripts (`scripts/audit/*.mjs`):** 23 files
- **Frontend JS/JSX modules:** 46 files (`frontend/src/`, incl. `components/modals/DevSignerConfirmModal.jsx`, `components/common/ErrorBoundary.jsx`, `utils/phenopacketSafeParser.js`)
- **Client Cryptography & ZK modules:** 8 files (`crypto/`)
- **IPFS & Phenopackets v2 modules:** 5 files (`ipfs/`)
- **Python runtime/audit/gateway scripts:** 18 files
- **VPS Private IPFS deployment stack:** 12 files (`deploy/`, incl. `Dockerfile.caddy`)
- **Canonical Documentation & Evidence files:** 37 tracked files under `docs/` (including freshly regenerated machine-readable reports `docs/reports/slither_latest.json` and `docs/reports/ui_ux_axe_report.json`)

## Cross-Layer Security Seams (Verified in Round 1/6)
1. **`deploy <-> vite <-> Web3 <-> kubo` (`C-03`, `C-07`, `U-03`, `P3-01`):**
   - `ipfs/kubo_client.js` fails closed (`isNonLocalConfiguredChain() -> true`) when chainId cannot be resolved; `ipfs/pinata_uploader.js` removes the `isNonLocalConfiguredChain()` gate and deletes hardcoded `dweb.link`/`ipfs.io`/`w3s.link` public fallbacks so ALL chains including `31337` fail closed by default (`privateGatewayFailClosed = true`).
   - `frontend/src/context/Web3Context.jsx` exports `HAS_VALID_CHAIN_CONFIG` (fail-closed `CONFIGURED_CHAIN_ID=0`, `LOCAL_RPC_PROVIDER=null` when unset/invalid), gates `connectWallet()` without `window.ethereum` on `31337` behind bilingual focus-trapped `DevSignerConfirmModal` + `#navbar-dev-signer-badge`, performs atomic `accountsChanged` disconnect + `clearBlindTagSessionStorage()` (`P3-01`), clears `clearKuboLocalRefsCache()` in `updateIpfsSettings()`, and runs a non-overlapping 15s live IPFS/Gateway health probe (`ipfsHealthStatus`: `"online"|"offline"|"unconfigured"`).
   - `frontend/src/components/modals/IpfsSettingsModal.jsx` routes all 4 dismiss paths through one `handleClose` resetting draft inputs; `frontend/src/features/admin/AdminPortal.jsx` fixes trailing separator text; `frontend/src/components/common/OpenSeaBottomBar.jsx` & `App.jsx` (`#ipfs-degraded-banner`) report truthful live IPFS reachability.
   - `frontend/vite.config.js` strips all loopback CSP/URLs (`default-src 'self'`, `dist/_headers` anti-clickjacking) on both explicit `VITE_CHAIN_ID=11155111` AND `VITE_CHAIN_ID`-unset non-local `contractAddresses.json` drift probe.
2. **`Caddy <-> gateway` (`C-01`, `U-05`):**
   - `deploy/ipfs_access_gateway.py` adds strictly read-only `NonceStore.check_capacity(address, now_ts, namespace=...)` filtering `AND expires_at >= ?` (0 writes, 0 WAL fsyncs, full TTL-expiry recovery) and decoupled `auth_get_ip_limiter` (`DEFAULT_AUTH_GET_IP_RATE_PER_MIN=300`, CLI `--auth-get-ip-rate-per-min`, env `GATEWAY_AUTH_GET_IP_RATE_PER_MIN` wired in `deploy/docker-compose.vps.yml` & `deploy/.env.production.example`).
   - `do_GET` enforces read-only `bad_auth_ip`, `denied_get_ip`, `auth_get_ip`, fast format/skew checks, read-only `auth_get_wallet_limiter.is_exceeded`, `nonces.is_used`, and `nonces.check_capacity` strictly BEFORE `ecrecover` (protecting victims from spoofed-address lockouts and stopping over-quota / multi-wallet Sybil / `wallet_saturated` floods at `0` `ecrecover` & `0` RPCs), keeping `inflight_nonces` post-`ecrecover` and consuming `auth_get_ip_limiter.allow` post-`ecrecover`/pre-RPC. `do_POST` mirrors read-only `is_used` + `check_capacity` pre-`ecrecover` and post-`ecrecover`/pre-RPC, with RFC 9112 §9.6 clean half-close drain (`<= 15ms` for `<= 64 KiB`) preventing Windows loopback RSTs.
   - `deploy/Dockerfile.{gateway,dispatcher,caddy}` pin exact multi-arch tags (`python:3.12.10-slim-bookworm`, `caddy:2.8.4-alpine`), `deploy/docker-compose.vps.yml` uses portable `wget -qO /dev/null http://127.0.0.1:2019/config/`, `deploy/.env.production.example` strips unused raw-env secrets (`DISPATCHER_PRIVATE_KEY`, `WORKER_PRIVATE_KEY`, `GENOCHAIN_SEED_VAULT_SECRET`, `AWS_SECRET_ACCESS_KEY`), and `deploy/kubo-private-init.sh` wraps in a subshell `( set -eu; ... ) || exit 1` with `0755` executable mode and LF line endings.
3. **`vcfParser <-> datasetService <-> phenopacket` (`C-04a`, `C-04b`, `U-01`, `U-06`, `P2-01`, `P2-03`, `P2-04`):**
   - `ipfs/phenopacket_builder.js` persists `variantConsequence` and `sequencingPlatform` in `files[0].fileAttributes`; `scripts/deploy/deploy.js` populates both for all 13 cohorts.
   - `frontend/src/utils/phenopacketSafeParser.js`, `useGenomicCatalog.js`, `DatasetContext.jsx`, `useGenomicFilters.js`, `datasetService.js`, and all 7 UI views invert precedence so live `ipfsMeta` always overrides `seedMatch`/`preset`, surface `ipfs_unreachable` + `metadataSource` truthfully, and eliminate ALL fabricated biological defaults (`missense_variant`, `GRCh38`, `Illumina NovaSeq`, `0/1 (Het)`, `VCF v4.2`, `1000 Genomes Project Bio-Bank`).
   - `frontend/src/services/vcf/vcfParser.js` detects `.c4gh`, `.bam`, `.bcf`, `.vcf.gz`, `.fastq.gz`/`.fq.gz`, `.gvcf`/`.g.vcf` BEFORE generic VCF fallback with unified `<select id="select-file-format">` labels (`UNSPECIFIED` on unrecognized/null inputs) and strict `/^ANON_[0-9a-f]{32}$/` col-10 guard (`P2-03`). `presetCatalog.js` aligns 13/13 `format` and `bloodGroup` values with `deploy.js` & `seedMetadata.json`.
   - `crypto/core/{symmetric,streaming}.js` (`P2-04`) hash raw key bytes directly (scrubbed in `finally`) and support `{ includeKeyHex: false }`; `datasetService.js` and `DragDropMintingStudio.jsx` pass `{ includeKeyHex: false }` and scrub transient plaintext/key buffers in `finally`; `useDatasetDecryption.js` (`P2-01`) scrubs uncommitted `Uint8Array` buffers in `finally`.
4. **`Registry <-> key_vault <-> dispatcher` (`C-02`, `U-02`, `U-04`, `U-05`, `P2-10`):**
   - `contracts/GenomicNFT.sol`, `contracts/GenomicsRegistry.sol`, and `contracts/registry/GenomicsMetadataStore.sol` enforce pairwise distinct `(rawCid, summaryCid, metadataCid)` and pairwise distinct non-zero `(rawDataHash, summaryHash, metadataHash)` (`U-02`).
   - `crypto/storage/key_vault.js` (`P2-10`) validates/normalizes account strings in `savePersistentKeyPair`/`loadPersistentKeyPair` and restricts `memKeyStore` fallback strictly to environments where `openKeyDatabase()` returns `null`.
   - `scripts/demo/capsule_dispatcher.py` isolates `_RbfUnrecoverableError` from transient network exceptions (`ConnectionError`/`TimeoutError` stay in `"waiting"`), emits 21,000-gas 0-value same-nonce cancels across ALL 8+ unrecoverable RBF branches (including invalid/oversized RSA keys quarantining NEW broken `H2`, `EnforcedPause`/transient reverts in `estimate_gas`, fresh gas cap violations, and fixing stale `max()` retention on `4096->2048` downgrades), guards `max_gas_limit < 21_000` -> `waiting_gas_cap`, partitions Stage 0 `inFlightTxHash` tasks sorted ascending by `inFlightNonce` before Stage 1 new broadcasts (`U-04`), and flushes + `os.fsync()`s checkpoint writes before `os.replace()` (`U-05`).
5. **`package.json / README <-> scripts <-> UI catalog` (`C-05`, `C-06`, `U-05`, `U-06`, `U-07`):**
   - `package.json` makes `demo:web3` (`python scripts/demo/web3_demo.py`) and `deploy:localhost` fail closed by default on live EVM + Private Kubo, moving offline testing strictly to explicit `demo:web3:offline` and `deploy:localhost:offline` scripts with prominent warning banners; `deploy.js` loads all 13 real disk genomic files via fail-closed `loadRequiredGenomicFile()` (zero inline synthetic VCF fallbacks).
   - `scripts/demo/live_execution_e2e.mjs` runs 100% live against Hardhat EVM + Private Kubo using real disk VCFs (`KHV_chr12_1000genomes.vcf`, `ACTN3_muscle_performance_rs1815739.vcf`), real ISO 32000 PDF & GA4GH Phenopacket v2 JSON, live Kubo pin + fetch + SHA-256 verification, atomic `registerGenomicDataBundle`, and MEV-protected `grantAccess`/`grantAccessWithEscrow`.
   - `.github/workflows/{ci,security_ci}.yml` pin all GitHub Actions to 40-hex commit SHAs and guard `package.json` `demo:web3` against embedded `--offline*`; `scripts/datasets/*.py` enforce verified TLS (`ssl.create_default_context()`) + non-zero exit codes; `scripts/demo/zk_prover_cli.mjs` supports live `--rpc-url` `verifier.vkEpoch()` queries; `scripts/audit/independent_stress_suite.mjs` Test 2.7 verifies live EVM 1 vs 2 ERC-20 `Transfer` logs.

## Architecture Module Topology (Verified Live)

### 1. On-Chain EVM Protocol (`contracts/`, Solidity `0.8.24` Cancun + `viaIR`)
- **Core Registry & Storage:** `GenomicsRegistry.sol` (`21,601 B` runtime / `42,772 B` init), `registry/GenomicsRegistryStorage.sol`, `registry/GenomicsMetadataStore.sol` (`10,887 B` / `11,206 B`), `registry/GenomicsEscrowEngine.sol` (`8,735 B` / `8,965 B`)
- **Tokenomics & Governance:** `GenomicToken.sol` (`5,371 B` / `6,468 B`), `GenomicNFT.sol` (`15,767 B` / `16,965 B`, EIP-2981), `GenomicTimelock.sol` (`5,279 B` / `6,533 B`, `admin = 0x0`)
- **Zero-Knowledge Verifier:** `GenomicZkVerifier.sol` (`17,412 B` / `18,614 B`), `zk/GenomicZkBountyStorage.sol`

### 2. Zero-Knowledge Circuit & Artifacts (`circuits/` — 0-Diff)
- `circuits/genomic_variant_proof.circom` -> `circuits/build/genomic_variant.r1cs` (`66,720 B`, 366 constraints, 3 public inputs, 91-round BN254 MiMC-7)
- `frontend/public/zk/genomic_variant.zkey` (`209,343 B`) & `verification_key.json` (`3,548 B`, `IC=4`)

### 3. VPS Infrastructure & Cross-OS Hygiene (`.gitattributes`, `deploy/`, `.github/workflows/`)
- `.gitattributes` enforces `eol=lf`; tracked `*.sh` (`0755`) & `assets/readme/genochain_banner.svg` verified `0` CRLF.
- `deploy/docker-compose.vps.yml` wires `GATEWAY_AUTH_GET_IP_RATE_PER_MIN`, `pids_limit`, `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `secrets:`, non-root `deploy/Dockerfile.caddy` (`10001:10001`), and portable Caddy healthcheck.
- `.github/workflows/{ci,security_ci}.yml` pin all actions to 40-hex SHAs and enforce demo-entrypoint + zero-CRLF + build-drift probes.

## Verification Status Snapshot (Round 1/6 — Pending Blind 3-System Cold Audit)
- **22/22 Empirical Verification Gates:** PASS *(Proves baseline + adversarial probe non-regression ONLY; does NOT substitute for cold 6-surface `S1–S6` line-by-line auditing.)*
- **Hardhat Mocha Suite:** `526 passing / 0 failing` (`34` test files, incl. `R18-07a..d`, `R18-08a..d`, and `R18-09a..d`)
- **Stress & Diverse Datasets:** `independent_stress_suite.mjs` `24/24 PASS` (live EVM Test 2.7), `test_diverse_datasets_e2e.mjs` `14/14 PASS`, `test_chunked_fuzz.mjs` `4/4 PASS`
- **Solhint / Slither / EIP-170 / npm audit / i18n:** `0/0` lint, `0 High / 0 Medium` Slither on prod `contracts/` (`92` raw detectors), `7/7` EIP-170/3860, `0/0` prod vulnerabilities (root & `frontend/`), `721/721` EN/VI keys (`0` missing static `t()`), `70` SVG icons
- **Evidence, Hygiene, UI/UX, Cross-OS LF & Docker Lint:** `3/3` hygiene, `30/30` evidence checksums, `15/15` UI/UX adversarial, `18/18` `py_compile`, `2/2` `bash -n` (`0755`), fail-closed `demo:web3`, `0` CRLF on `*.sh` & `genochain_banner.svg`, Docker Compose `config --quiet` PASS (2 profiles)
- **Vite Build & CSP (Gate 09):** `234 modules`, `0` loopback CSP/URL leaks on BOTH `VITE_CHAIN_ID=11155111` AND `VITE_CHAIN_ID`-unset non-local drift probe; `default-src 'self';`, `dist/_headers` anti-clickjacking verified
- **WCAG 2.2 AA (`axe-core`):** `33/33` offline & `42/42` online PASS (`0` blocking violations, `0px` overflow)
- **Live Stack (Gates 12–18):** Private Kubo `0.32.1` PNET (`Peers: 0`), CIDv0/CIDv1 parity, fail-closed `deploy:localhost` + `verify:deploy` (`failures=0, warnings=0`, `40` recursive pins), `live_chain_audit.py` + live `web3_demo.py` + live `live_execution_e2e.mjs` + live `zk_prover_cli.mjs --rpc-url`, live SIWE Gateway `:8090` + Dispatcher `:8091`, Sovereign Timelock `4/4` contracts (`capsuleDispatcher=0x0`, `faucetEnabled=false`), Playwright E2E `4/4` flows (`0` console/page errors), **`OPEN_PORTS == []`**
