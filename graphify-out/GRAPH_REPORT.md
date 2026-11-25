# Graph Report - BLOCKCHAIN (Synchronized 2026-11-25, Round 1 Hardening)

## Graph Freshness
- **Base commit before Round 1:** `a5111c9` (includes PR #1 smart-contract audit suite & docs; Round 1 remediation commit follows immediately in `HEAD`).
- **Generation method:** Deterministic live source-tree AST/corpus synchronization on git-tracked files (the `graphify` CLI binary is not installed in this local environment; `graph.json` was not regenerated via graphify CLI).

## Corpus Check
- **Tracked repository files:** 330 total (including `.gitattributes`, `deploy/Dockerfile.caddy`, `frontend/src/components/common/ErrorBoundary.jsx`, `frontend/src/utils/phenopacketSafeParser.js`, canonical `docs/`, and `graphify-out/GRAPH_REPORT.md`)
- **Solidity source files:** 16 (7 production contracts + 4 interfaces + 2 storage bases + 3 test mocks; **`contracts/` and `circuits/` 100% 0-diff in Round 1**)
- **Automated Mocha test suites:** 34 files (`518 passing, 0 failing`; `RubricAndSecurityAudit.test.js` 13 passing; `RemediationRegression.test.js` 33 passing covering `R18-01..06r`, `FIX-70c..f`, and `R18-07a..d` Gates 19–22)
- **Standalone/Hardhat Audit Scripts (`scripts/audit/*.mjs`):** 23 files
- **Frontend JS/JSX modules:** 45 files (`frontend/src/`, incl. new `components/common/ErrorBoundary.jsx` & `utils/phenopacketSafeParser.js`)
- **Client Cryptography & ZK modules:** 8 files (`crypto/`)
- **IPFS & Phenopackets v2 modules:** 5 files (`ipfs/`)
- **Python runtime/audit/gateway scripts:** 18 files
- **VPS Private IPFS deployment stack:** 12 files (`deploy/`, incl. new `Dockerfile.caddy`)
- **Canonical Documentation & Evidence files:** 37 tracked files under `docs/` (plus gitignored live outputs `docs/reports/slither_latest.json` and `docs/reports/ui_ux_axe_report.json`)

## Cross-Layer Security Seams (Verified in Round 1)
1. **`deploy ↔ vite ↔ Web3 ↔ kubo` (`H-01`, `H-03`, `M-05`, `L-SC-05`, `NEW-06`):**
   - `scripts/deploy/deploy.js` reads live `chainId` upfront and fails fast on non-31337 open faucets unless `DISABLE_FAUCET=1`, `FAUCET_VOUCHER_SIGNER`, or `ALLOW_OPEN_FAUCET=1`; defaults `KUBO_RPC=http://127.0.0.1:5001` only on `31337`.
   - `scripts/deploy/verify_deployment.js` verifies `zkVerifier.paymentToken()`, `metadataStore()` & `escrowEngine()` bytecode, `vkEpoch > 0`, and V2 3-input `ic2`/`ic3`.
   - `frontend/vite.config.js` & `ipfs/kubo_client.js` fall back to `frontend/src/contracts/contractAddresses.json` `chainId` whenever `VITE_CHAIN_ID` is unset/empty, stripping loopback CSP/URLs (`default-src 'self'`, `frame-src 'none'`, `dist/_headers` anti-clickjacking) and enforcing Private Gateway precedence over local Kubo RPC on BOTH uploads and reads (`Web3Context.jsx` auto-clears local raw Kubo RPC when saving a Private Gateway).
2. **`Caddy ↔ gateway` (`H-07`, `H-08`, `H-09`, `M-06..08`, `NEW-S2-01..02`, `NEW-S6-01..02`):**
   - `deploy/Caddyfile.example` (non-root `deploy/Dockerfile.caddy` UID `10001`, ports `8080`/`8443`, `read_header 10s`, `read_body 300s`, `write 300s`) forwards `X-Real-IP {remote_host}` on all proxy blocks, locks `/metrics` (`403` except `METRICS_SCRAPER_CIDR`), and exposes minimal `/healthz`.
   - `deploy/ipfs_access_gateway.py` resolves client IPs strictly via `--trusted-proxy-cidrs` (`GATEWAY_TRUSTED_PROXY_CIDRS`), isolates per-wallet `GET` rate limits (`120/min`, post-SIWE) from unauth per-IP `GET` limits (`300/min`) and per-wallet `NonceStore` ceilings (`1000`/`500`), debits `bytes_spooled` on SHA-256 mismatch (plus nonce burn) & mid-stream aborts, uses non-blocking `acquire(blocking=False)` + anti-trickle early-abort drain + monotonic header/upload/download deadlines + per-IP concurrent download cap (`16`), serves single-flight cached 3-key `/healthz`, caches immutable `originalCreatorOf`, negative-caches clean ineligible EOAs, and fails closed (`502`) on catalog refresh timeouts.
3. **`vcfParser ↔ datasetService ↔ phenopacket` (`H-02`, `H-04`, `H-06`, `M-03`, `L-FE-04`, `NEW-S5-01`):**
   - `frontend/src/services/vcf/vcfParser.js` strips raw filenames/headers/col-10 PII into neutral placeholders (preserving only canonical `ANON_[0-9a-f]{32}`); `ipfs/phenopacket_builder.js` exports `pseudonymizeSubjectId(..., { strict })` removing `DONOR_`/`SUBJ_` from allowlist; `frontend/src/services/datasetService.js` pseudonymizes once at publish entry before PDF/upload/Phenopacket and persists commit-reveal `secretSalt` in `sessionStorage` with `90s` block wait.
   - `frontend/src/utils/phenopacketSafeParser.js` + `useGenomicCatalog.js` + `useGenomicFilters.js` + `components/common/ErrorBoundary.jsx` enforce primitive-only JSON guards and per-item degraded isolation; `utils/asyncResilience.js` implements O(N) quote-aware HTML stripping preserving VCF alleles (`<DEL>`, `<INS>`, `<NON_REF>`).
4. **`Registry ↔ key_vault ↔ dispatcher` (`H-05`, `Bonus #2/#3`, `M-01..02`, `M-04`, `M-09..10`, `L-FE-01..02`, `L-PY-01..03`, `NEW-S3-01..02`):**
   - `crypto/storage/key_vault.js` uses composite `id:<dataId>:<rawCid>` buyer capsule keys, removes cross-account fallback scans, keeps `loadPersistentKeyPair` read-only (`activeVaultAccount` untouched), rejects legacy `GENO-WALLET-BACKUP-v1` unless `{ allowLegacyV1: true }`, and compares `pubJwk.n` in `restoreWalletKeyBackup` (`keyRotated: true` even with 0 capsules).
   - `crypto/core/{symmetric,asymmetric,streaming}.js` & `datasetService.js` use `{ extractable: false, usages: ["decrypt"] }` decoupled from encrypt key-invocation budget, `.fill(0)` RAM scrubbing in `finally` without mutating caller inputs, and single-pass UTF-8 decoding.
   - `scripts/demo/capsule_dispatcher.py` caps RSA `[2048, 4096]` bits & odd `e <= 65537`, enforces `--max-gas-limit` (`DEFAULT_MAX_GAS_LIMIT = 3_000_000`, empirically calibrated for 2048-bit `1.54M` & 4096-bit `~2.69M` dual-key capsules) and `--max-fee-gwei`, persists `inFlightTxHash`/`inFlightNonce` before receipt wait with same-nonce RBF reconciliation, supports Docker `/run/secrets/*` `*_FILE` secret loading, and uses non-blocking `_BoundedHealthServer`.

## Architecture Module Topology (Verified Live)

### 1. On-Chain EVM Protocol (`contracts/`, Solidity `0.8.24` Cancun + `viaIR` — 0-Diff)
- **Core Registry & Storage:** `GenomicsRegistry.sol` (`21,543 B`), `registry/GenomicsRegistryStorage.sol`, `registry/GenomicsMetadataStore.sol` (`10,800 B`), `registry/GenomicsEscrowEngine.sol` (`8,735 B`)
- **Tokenomics & Governance:** `GenomicToken.sol` (`5,371 B`), `GenomicNFT.sol` (`15,667 B`, EIP-2981), `GenomicTimelock.sol` (`5,279 B`, `admin = 0x0`)
- **Zero-Knowledge Verifier:** `GenomicZkVerifier.sol` (`17,412 B`), `zk/GenomicZkBountyStorage.sol`

### 2. Zero-Knowledge Circuit & Artifacts (`circuits/` — 0-Diff)
- `circuits/genomic_variant_proof.circom` -> `circuits/build/genomic_variant.r1cs` (`66,720 B`, 366 constraints, 3 public inputs, 91-round BN254 MiMC-7)
- `frontend/public/zk/genomic_variant.zkey` (`209,343 B`) & `verification_key.json` (`3,548 B`, `IC=4`)

### 3. VPS Infrastructure & Cross-OS Hygiene (`.gitattributes`, `deploy/`, `.github/workflows/`)
- `.gitattributes` enforces `eol=lf` on `*.sh`, `*.svg`, `*.py`, `*.js`, `*.jsx`, `*.sol`, `*.yml`, `*.json`, `*.md`, `Dockerfile*`, `Caddyfile*`, `_headers`; `assets/readme/genochain_banner.svg` (`6,599 B`, `sha256=60278340f25b9892...`) & tracked `*.sh` verified `0` CRLF.
- `deploy/docker-compose.vps.yml` enforces `pids_limit` (4/4 services), `cap_drop: [ALL]`, `no-new-privileges:true`, Docker `secrets:` (`/run/secrets/*`) for custodial dispatcher, and non-root `deploy/Dockerfile.caddy` (`user: "10001:10001"`, `read_only: true`, `healthcheck`).
- `.github/workflows/{ci,security_ci}.yml` enforce `.gitattributes`/zero-CRLF checks (Gate 08) and `VITE_CHAIN_ID`-unset build-drift checks (Gate 09b).

## Verification Status Snapshot (Round 1 — Pending Blind 3-System Cold Audit)
- **22/22 Empirical Verification Gates:** PASS *(Proves baseline + adversarial probe non-regression ONLY; does NOT substitute for cold 6-surface `S1–S6` line-by-line auditing.)*
- **Hardhat Mocha Suite:** `518 passing / 0 failing` (`34` test files, incl. `R18-07a..d` Gates 19–22)
- **Stress & Diverse Datasets:** `independent_stress_suite.mjs` `24/24 PASS`, `test_diverse_datasets_e2e.mjs` `14/14 PASS`, `test_chunked_fuzz.mjs` `4/4 PASS`
- **Solhint / Slither / EIP-170 / npm audit:** `0/0` lint, `0 High / 0 Medium` Slither on prod `contracts/`, `7/7` EIP-170/3860, `0/0` prod vulnerabilities (root & `frontend/`)
- **Evidence, Hygiene, UI/UX, Cross-OS LF & Docker Lint:** `3/3` hygiene, `30/30` evidence checksums, `15/15` UI/UX adversarial, `18/18` `py_compile`, `2/2` `bash -n`, `0` CRLF on `*.sh` & `genochain_banner.svg`, Docker Compose `config --quiet` PASS (base & `--profile custodial-dispatcher`)
- **Vite Build & CSP (Gates 09a & 09b):** `233 modules`, `0` loopback CSP/URL leaks both with `VITE_CHAIN_ID=11155111` and with `VITE_CHAIN_ID` unset (`contractAddresses.json` fallback), `default-src 'self';`, `dist/_headers` anti-clickjacking verified
- **WCAG 2.2 AA (`axe-core`):** `33/33` offline & `42/42` online PASS (`0` blocking violations, `0px` overflow)
- **Live Stack (Gates 12–18):** Kubo `0.32.1` PNET (`Peers: 0`), CIDv0/CIDv1 parity, `REQUIRE_IPFS=1` deploy + `verify:deploy` (`failures=0, warnings=0`), `live_chain_audit.py` + `web3_demo.py`, live SIWE Gateway `:8090` + Dispatcher `:8091`, Sovereign Timelock `4/4` contracts (`capsuleDispatcher=0x0`, `faucetEnabled=false`), Playwright E2E `4/4` flows (`0` console/page errors), **`OPEN_PORTS == []`**
