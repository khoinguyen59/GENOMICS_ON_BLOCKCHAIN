# Graph Report - BLOCKCHAIN (Synchronized 2026-11-25, Round 2 Remediation)

## Graph Freshness
- **Base commit before Round 2:** `000b6f1` (Round 1 hardening on top of `a5111c9`; Round 2 remediation commit follows immediately in `HEAD`).
- **Generation method:** Deterministic live source-tree AST/corpus synchronization on git-tracked files (the `graphify` CLI binary is not installed in this local environment; `graph.json` was not regenerated via graphify CLI).

## Corpus Check
- **Tracked repository files:** 330 total (including `.gitattributes`, `deploy/Dockerfile.caddy`, `frontend/src/components/common/ErrorBoundary.jsx`, `frontend/src/utils/phenopacketSafeParser.js`, canonical `docs/`, and `graphify-out/GRAPH_REPORT.md`)
- **Solidity source files:** 16 (7 production contracts + 4 interfaces + 2 storage bases + 3 test mocks; **`contracts/` and `circuits/` 100% 0-diff since `a5111c9`**)
- **Automated Mocha test suites:** 34 files (`522 passing, 0 failing`; `RubricAndSecurityAudit.test.js` 13 passing; `RemediationRegression.test.js` 37 passing covering `R18-01..06r`, `FIX-70c..f`, `R18-07a..d` Gates 19–22, and `R18-08a..d` Round 2 probes)
- **Standalone/Hardhat Audit Scripts (`scripts/audit/*.mjs`):** 23 files
- **Frontend JS/JSX modules:** 45 files (`frontend/src/`, incl. `components/common/ErrorBoundary.jsx` & `utils/phenopacketSafeParser.js`)
- **Client Cryptography & ZK modules:** 8 files (`crypto/`)
- **IPFS & Phenopackets v2 modules:** 5 files (`ipfs/`)
- **Python runtime/audit/gateway scripts:** 18 files
- **VPS Private IPFS deployment stack:** 12 files (`deploy/`, incl. `Dockerfile.caddy`)
- **Canonical Documentation & Evidence files:** 37 tracked files under `docs/` (including tracked machine-readable reports `docs/reports/slither_latest.json` and `docs/reports/ui_ux_axe_report.json`)

## Cross-Layer Security Seams (Verified in Round 2)
1. **`deploy <-> vite <-> Web3 <-> kubo` (`H-01`, `H-03`, `M-05`, `L-SC-05`, `NEW-06`, `R2-L4`):**
   - `scripts/deploy/deploy.js` reads live `chainId` upfront and fails fast on non-31337 open faucets unless `DISABLE_FAUCET=1`, `FAUCET_VOUCHER_SIGNER`, or `ALLOW_OPEN_FAUCET=1`; defaults `KUBO_RPC=http://127.0.0.1:5001` only on `31337`.
   - `scripts/deploy/verify_deployment.js` verifies `zkVerifier.paymentToken()`, `metadataStore()` & `escrowEngine()` bytecode, `vkEpoch > 0`, and V2 3-input `ic2`/`ic3`.
   - `frontend/vite.config.js` normalizes positive integer `VITE_CHAIN_ID` identically to `Web3Context.jsx`, falls back to `frontend/src/contracts/contractAddresses.json` `chainId` when unset/invalid, and **fails closed (`isNonLocal = true`) when BOTH are unset/missing** — stripping loopback CSP/URLs (`default-src 'self'`, `frame-src 'none'`, `dist/_headers` anti-clickjacking) while `kubo_client.js` & `Web3Context.jsx` enforce Private Gateway precedence on uploads and reads, pre-`await` `setGenoBalance(0)` reset on account switch, and `healthCheckInFlight` overlap guard on `checkRpcHealth`.
2. **`Caddy <-> gateway` (`H-07`, `H-08`, `H-09`, `M-06..08`, `NEW-S2-01..02`, `NEW-S6-01..02`, `R2-H1..H4`, `R2-L2`, `R2-L5`):**
   - `deploy/Caddyfile.example` (non-root `deploy/Dockerfile.caddy` UID `10001`, ports `8080`/`8443`, `read_header 10s`, `read_body 300s`, `write 300s`) forwards `X-Real-IP {remote_host}`, locks `/metrics` (`403` except `METRICS_SCRAPER_CIDR`, documenting single-CIDR & Docker-bridge behavior), and exposes minimal `/healthz`.
   - `deploy/ipfs_access_gateway.py` resolves client IPs strictly via `--trusted-proxy-cidrs`, enforces atomic `inflight_nonces` reservation (recording replay bursts into `bad_auth_ip_limiter`) & post-spool quota debit (with `fallback_address` preserving real-wallet charging and active rollback guards on `already_pinned` adapters) on EVERY client/contention rejection (`R2-H1`), enforces per-wallet (`4`) / per-IP (`8`) / global (`max(4, max_workers // 2)`) active-upload concurrency caps + `15s` upload idle timeout + 0-byte `408` and stall-then-EOF `400` quota debit & nonce burn (`R2-H2`), enforces per-IP `bad_auth_ip_limiter` (`30/min`), `upload_ip_limiter` (`60/min`), and `denied_get_ip_limiter` (`30/min`) STRICTLY BEFORE `ecrecover` (`R2-H3` / `R2-H4`), keeps `auth_get_wallet_limiter.is_exceeded()` read-only pre-authz with post-authorization `allow()` recording (`R2-H4`), returns `502` on eligibility RPC faults without poisoning `ineligible_ip_limiter`, returns `503` when hung warm `/healthz` exceeds TTL, and catches per-dataset `get_genomic_data` RPC errors inside `GdprErasureReconciler.reconcile_once()` without blocking orphan GC or advancing `last_block` (`R2-L2`).
3. **`vcfParser <-> datasetService <-> phenopacket` (`H-02`, `H-04`, `H-06`, `M-03`, `L-FE-04`, `NEW-S5-01`, `R2-M2..M4`):**
   - `frontend/src/services/vcf/vcfParser.js` guards every JSON Phenopacket field with `typeof x === "string"`, safely coerces non-string inputs & CRLF FASTQ, narrows FASTA `CONTIG_` allowlist to `CONTIG_\d{1,10}`, and strips raw `REF>ALT` nucleotide alleles, `POS`, and arbitrary freeform `CHROM`/`ID` in generic VCF fallback (`R2-M4`).
   - `ipfs/phenopacket_builder.js` defaults `buildPhenopacket()` & `pseudonymizeSubjectId()` to `{ strict: true }` and restricts `STRICT_SAFE_SUBJECT_RE` to non-numeric hex `ANON_`/`DONOR_` hashes plus canonical `SAMPLE_1000G_*` and numeric `SEED_COHORT_\d{2,4}` codes (`R2-M4`).
   - `frontend/src/services/datasetService.js` computes deterministic `plaintextFingerprint` & `metadataFingerprint` BEFORE Step 1 encryption, keys `sessionStorage` commit-reveal state by `(account, plaintextFingerprint)` with ZERO plaintext DNA and ZERO AES keys, verifies on-chain `registrationCommitments` + local IndexedDB owner capsule + matching `metadataFingerprint` (invalidating stale metadata when edited), and short-circuits Steps 1–2 & duplicate commits on UI retry (`R2-M2`).
   - `frontend/src/components/modals/AssetDetailModal.jsx`, `App.jsx`, and all catalog views (`DatasetCatalogGrid`, `DatasetCatalogTable`, `OpenSeaSpotlightShowcase`) fail closed on `"malformed"` metadata (green `EVM SHA-256 MATCH` strictly ONLY for `"verified"`, explicit amber warning & disabled/blocked purchase for `"malformed"`, 100% EN/VI parity at `705/705` keys) (`R2-M3`).
4. **`Registry <-> key_vault <-> dispatcher` (`H-05`, `Bonus #2/#3`, `M-01..02`, `M-04`, `M-09..10`, `L-FE-01..02`, `L-PY-01..03`, `NEW-S3-01..02`, `R2-M1`, `R2-L3`):**
   - `crypto/storage/key_vault.js` & `crypto/core/{symmetric,asymmetric,streaming}.js` enforce composite `id:<dataId>:<rawCid>` buyer capsule keys, strict prefix account isolation, non-extractable decrypt keys decoupled from encrypt key-invocation budget, `.fill(0)` RAM scrubbing in `finally`, single-pass UTF-8 decoding, and `pubJwk.n` rotation detection.
   - `scripts/demo/capsule_dispatcher.py` caps RSA `[2048, 4096]` bits & odd `e <= 65537`, enforces `--max-gas-limit` (`3.0M`) and `--max-fee-gwei`, re-estimates gas on every RBF rebuild (preventing OOG on `2048 -> 4096` key rotation), cancels stuck nonces cheaply via `21,000`-gas `0`-value self-transfer on terminal preflight reverts (with `inFlightCancelAction` persistence and `cleared_reprocess` fallback on cancel `nonce too low` races when an earlier TX may have mined), returns immutable `reconciled_pubkey_hash` so mined reverts of old key `H1` never clobber rotated key `H2` (`R2-M1`), and computes `_BoundedHealthServer` 503 `Content-Length` dynamically (`R2-L3`).

## Architecture Module Topology (Verified Live)

### 1. On-Chain EVM Protocol (`contracts/`, Solidity `0.8.24` Cancun + `viaIR` — 0-Diff since `a5111c9`)
- **Core Registry & Storage:** `GenomicsRegistry.sol` (`21,543 B`), `registry/GenomicsRegistryStorage.sol`, `registry/GenomicsMetadataStore.sol` (`10,800 B`), `registry/GenomicsEscrowEngine.sol` (`8,735 B`)
- **Tokenomics & Governance:** `GenomicToken.sol` (`5,371 B`), `GenomicNFT.sol` (`15,667 B`, EIP-2981), `GenomicTimelock.sol` (`5,279 B`, `admin = 0x0`)
- **Zero-Knowledge Verifier:** `GenomicZkVerifier.sol` (`17,412 B`), `zk/GenomicZkBountyStorage.sol`

### 2. Zero-Knowledge Circuit & Artifacts (`circuits/` — 0-Diff since `a5111c9`)
- `circuits/genomic_variant_proof.circom` -> `circuits/build/genomic_variant.r1cs` (`66,720 B`, 366 constraints, 3 public inputs, 91-round BN254 MiMC-7)
- `frontend/public/zk/genomic_variant.zkey` (`209,343 B`) & `verification_key.json` (`3,548 B`, `IC=4`)

### 3. VPS Infrastructure & Cross-OS Hygiene (`.gitattributes`, `deploy/`, `.github/workflows/`)
- `.gitattributes` enforces `eol=lf` on `*.sh`, `*.svg`, `*.py`, `*.js`, `*.jsx`, `*.sol`, `*.yml`, `*.json`, `*.md`, `Dockerfile*`, `Caddyfile*`, `_headers`; `assets/readme/genochain_banner.svg` & tracked `*.sh` verified `0` CRLF.
- `deploy/docker-compose.vps.yml` enforces `pids_limit` (4/4 services), `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `secrets:` (`/run/secrets/*`, `chmod 0400`, `chown 10001:10001`), and non-root `deploy/Dockerfile.caddy` (`user: "10001:10001"`, `read_only: true`, `healthcheck`).
- `.github/workflows/{ci,security_ci}.yml` include Python 3.12 setup in `frontend-build-and-audit`, `.gitattributes`/zero-CRLF checks (Gate 08), and `VITE_CHAIN_ID`-unset build-drift checks (Gate 09b).

## Verification Status Snapshot (Round 2 — Pending Blind 3-System Cold Audit)
- **22/22 Empirical Verification Gates:** PASS *(Proves baseline + adversarial probe non-regression ONLY; does NOT substitute for cold 6-surface `S1–S6` line-by-line auditing.)*
- **Hardhat Mocha Suite:** `522 passing / 0 failing` (`34` test files, incl. `R18-07a..d` Gates 19–22 & `R18-08a..d` Round 2 probes)
- **Stress & Diverse Datasets:** `independent_stress_suite.mjs` `24/24 PASS`, `test_diverse_datasets_e2e.mjs` `14/14 PASS`, `test_chunked_fuzz.mjs` `4/4 PASS`
- **Solhint / Slither / EIP-170 / npm audit / i18n:** `0/0` lint, `0 High / 0 Medium` Slither on prod `contracts/`, `7/7` EIP-170/3860, `0/0` prod vulnerabilities (root & `frontend/`), `705/705` EN/VI keys (`0` missing static `t()`), `70` SVG icons
- **Evidence, Hygiene, UI/UX, Cross-OS LF & Docker Lint:** `3/3` hygiene, `30/30` evidence checksums, `15/15` UI/UX adversarial, `18/18` `py_compile`, `2/2` `bash -n`, `0` CRLF on `*.sh` & `genochain_banner.svg`, Docker Compose `config --quiet` PASS (base & `--profile custodial-dispatcher`)
- **Vite Build & CSP (Gate 09a..d):** `233 modules`, `0` loopback CSP/URL leaks across `VITE_CHAIN_ID=11155111`, unset (`contractAddresses.json` fallback), invalid `VITE_CHAIN_ID=0`, and unset+missing fail-closed modes; `default-src 'self';`, `dist/_headers` anti-clickjacking verified
- **WCAG 2.2 AA (`axe-core`):** `33/33` offline & `42/42` online PASS (`0` blocking violations, `0px` overflow)
- **Live Stack (Gates 12–18):** Kubo `0.32.1` PNET (`Peers: 0`), CIDv0/CIDv1 parity, `REQUIRE_IPFS=1` deploy + `verify:deploy` (`failures=0, warnings=0`, `40` recursive pins), `live_chain_audit.py` + `web3_demo.py`, live SIWE Gateway `:8090` + Dispatcher `:8091`, Sovereign Timelock `4/4` contracts (`capsuleDispatcher=0x0`, `faucetEnabled=false`), Playwright E2E `4/4` flows (`0` console/page errors), **`OPEN_PORTS == []`**
