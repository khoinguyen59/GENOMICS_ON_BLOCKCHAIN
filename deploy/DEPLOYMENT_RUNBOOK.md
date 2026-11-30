# GenoChain Protocol - Real-World Deployment Runbook

This runbook covers production-grade deployment of GenoChain Protocol across:
1. **EVM Testnet / L2**: Base Sepolia (`chainId=84532`, recommended for low gas + fast blocks) or Ethereum Sepolia (`chainId=11155111`).
2. **Oracle Cloud Always-Free VPS Topology**:
   - **VPS #1 (4 OCPU / 24 GB RAM / ARM64 or x86_64)**: Strictly isolated Private Kubo `v0.32.1` (`LIBP2P_FORCE_PNET=1`, `genochain_private` with `internal: true`, `kubo-private-init.sh`) + immutable non-root `deploy/Dockerfile.gateway` (`ipfs_access_gateway.py` 162-line facade over the 15-file `deploy/genochain_gateway/` package [`__init__.py` + 14 modules incl. `download_guard.py`] & `ProvenanceStore` DAO with SQLite WAL persistence, public Active `metadataCid` reads, EIP-4361 SIWE-gated private downloads, `/api/v0/upload` & `/api/v0/upload/mint-state`, `NonceStore` `TTL = 420s` / `MAX_AUTH_SKEW_SEC = 180s`, ref-counted GDPR Art. 17 erasure) + Caddy HTTPS TLS reverse proxy (`80/443`, static `172.29.240.10/32` trusted proxy CIDR) + optional `--profile custodial-dispatcher` (`deploy/Dockerfile.dispatcher`) + Prometheus/Grafana scraping loopback `/metrics` (`127.0.0.1:8090` & `127.0.0.1:8091`).
   - **VPS #2 (2 OCPU / 12 GB RAM, optional observability, encrypted backup & isolated signing node)**: Uptime Kuma monitoring `/healthz` + `k6` synthetic load testing + encrypted cold-standby snapshot backups (Kubo blockstore + SQLite WAL snapshots pulled over SSH/WireGuard without breaking VPS #1's strict `internal: true` / `Routing.Type=none` isolation), or isolated `--profile custodial-dispatcher` signing worker separating storage and signing blast radii. *(Note: live P2P Kubo replication is intentionally disabled in the default `docker-compose.vps.yml` + `kubo-private-init.sh` air-gapped profile where `Peers: 0` is enforced; see Section 3.5 if provisioning a separate dedicated HA peering overlay.)*
3. **Frontend Static Hosting**: Cloudflare Pages (or Vercel / Nginx) serving the Vite SPA built with target `VITE_CHAIN_ID`, `VITE_RPC_URL`, and `VITE_KUBO_GATEWAY`, paired with `frontend/public/_headers` clickjacking/MIME HTTP headers.
4. **Optional 7-Day AWS Experiment**: AWS KMS envelope encryption for custodial dispatcher vault keys + S3 encrypted ciphertext replication + Nitro Enclave evaluation, with strict cost guardrails and full teardown steps.

---

## 1. Prerequisites & Credential Checklist

Before running live deployment commands, collect:
- **RPC Endpoint**: Alchemy / Infura / QuickNode / public Base Sepolia (`https://sepolia.base.org`) or Sepolia RPC URL.
  - **Operational Caveat (`GW-04` Historical Key-Rotation Check on Pruned Nodes):** Always set `DEPLOYED_BLOCK` / `--start-block` to the contract deployment block so `ResearcherKeyRegistered` event logs cover all buyer key registrations without historical state queries. If no `ResearcherKeyRegistered` log exists in `[start_block, eff_blk]` (e.g., an operator advances `--start-block` past a buyer's initial key registration), `registry_adapter.py` queries historical `researcherPublicKeys(buyer)` at `eff_blk - 1` so a same-block post-delivery key rotation cannot mask the originally delivered key. On **pruned (non-archive)** RPC nodes that have evicted state at `eff_blk - 1`, that `eth_call` fails and the gateway **fails closed** (`return False`, denying dispatcher redelivery access rather than risking stale-key bypass). Production deployments running `--profile custodial-dispatcher` should therefore preserve `DEPLOYED_BLOCK` at contract genesis or point to an archive-capable RPC endpoint.
- **Deployer EOA**: Fresh key funded with testnet ETH (0.05-0.1 ETH on Base Sepolia or Sepolia). Never reuse Hardhat default test keys.
- **Multisig / Safe Addresses**: At least 1 Safe address for `TIMELOCK_PROPOSERS` and `TIMELOCK_EXECUTORS`.
- **Optional Custodial Worker EOA**: Only needed if running `--profile custodial-dispatcher` for institutionally custodied datasets; funded with ~0.02 ETH for `storeTransformedCapsule` gas and configured via `DISPATCHER_PRIVATE_KEY` + `CAPSULE_DISPATCHER_ADDRESS`.
- **Optional Certified Sequencing Lab Signer**: Set via `INITIAL_LAB_ATTESTOR` if pre-approving a lab signer at deploy time (under `SKIP_SEEDING=1`, the deployer is NEVER auto-approved as a lab attestor or capsule dispatcher).
- **DNS Record**: An `A` record pointing `ipfs.<your-domain>` to Oracle VPS #1 public IPv4 (TCP ports `80` and `443` open in Oracle Security List + `ufw`; keep `5001`, `8080`, `8090`, `8091` CLOSED on the public firewall).

---

## 2. Smart Contract Deployment & Ownable2Step Timelock Handoff

### 2.1 Configure Environment
```bash
cp deploy/.env.production.example deploy/.env.production
# Edit deploy/.env.production and set:
#   BASE_SEPOLIA_RPC_URL, BASE_SEPOLIA_DEPLOYER_PRIVATE_KEY (or SEPOLIA_DEPLOYER_PRIVATE_KEY / BASE_MAINNET_DEPLOYER_PRIVATE_KEY),
#   SKIP_SEEDING=1, DISABLE_FAUCET=1, SKIP_ZK_CEREMONY=1, ENABLE_COMMIT_REVEAL=1, ENABLE_TIMELOCK=1,
#   TIMELOCK_DELAY_SEC=300 (staging testnet min) or 172800 (mainnet 48h min enforced),
#   TIMELOCK_PROPOSERS=0xYourSafe, TIMELOCK_EXECUTORS=0xYourSafe (REQUIRED on non-local chains; zero hot-EOA fallback)
# Optional least-privilege roles (leave blank for pure sovereign mode):
#   CAPSULE_DISPATCHER_ADDRESS=0xYourDedicatedWorker
#   INITIAL_LAB_ATTESTOR=0xYourCertifiedLabSigner
```

### 2.2 Deploy Contracts (Zero Demo Seeds, Least-Privilege, Faucet Disabled, Timelock Enabled)
```bash
set -a && source deploy/.env.production && set +a
npx hardhat compile
python scripts/audit/check_eip170.py
npx hardhat run scripts/deploy/deploy.js --network baseSepolia
```

Verify output:
- `frontend/src/contracts/contractAddresses.json` now records:
  - `network: "baseSepolia"`, `chainId: 84532`
  - `deployedBlock`: captured **before** deploying `GenomicToken` (ensuring `queryFilterChunked` never scans from block `0` and never misses genesis events)
  - All 5 deployed addresses: `GenomicToken`, `GenomicNFT`, `GenomicsRegistry`, `GenomicZkVerifier`, `GenomicTimelock`
- Under `SKIP_SEEDING=1`, `deploy.js` explicitly invokes `GenomicsRegistry.disableCapsuleDispatcher()` and verifies on-chain that `GenomicsRegistry.capsuleDispatcher()` equals `0x0000...0000` unless `CAPSULE_DISPATCHER_ADDRESS` was explicitly set, and `GenomicZkVerifier.approvedLabAttestors(deployer)` stays `false` unless `INITIAL_LAB_ATTESTOR` was explicitly set (`requireLabAttestation` is always enforced `true`).
- `.local/timelock_handoff.json` contains exact `scheduleBatch` and `executeBatch` calldata for `acceptOwnership()` on all 4 `Ownable2Step` contracts.

### 2.3 Complete 2-Step Ownership Transfer to `GenomicTimelock`
1. Submit `scheduleBatch` (either via Gnosis Safe Transaction Builder using `.local/timelock_handoff.json` or via CLI when deployer is initial proposer):
   ```bash
   npx hardhat run scripts/deploy/timelock_accept_ownership.js --network baseSepolia
   ```
2. Wait `TIMELOCK_DELAY_SEC` seconds.
3. Re-run `timelock_accept_ownership.js` (or execute `executeBatch` from Safe) to finalize `acceptOwnership()`:
   ```bash
   npx hardhat run scripts/deploy/timelock_accept_ownership.js --network baseSepolia
   ```
4. Confirm output prints `[SUCCESS] All 4 protocol contracts are now owned by GenomicTimelock.`

---

## 3. Oracle VPS Deployment (True Private Kubo + Immutable Gateway + Caddy)

### 3.1 Firewall Hardening (Oracle Cloud Security List + Host UFW)
- **ALLOW inbound**: TCP `22` (SSH from operator IP only), TCP `80` (ACME HTTP-01), TCP `443` (HTTPS).
- **DENY inbound**: TCP `5001` (Kubo RPC), TCP `8080` (raw Kubo Gateway), TCP `8090` (gateway internal), TCP `8091` (dispatcher metrics).

### 3.2 Generate Private Kubo Swarm Key (`LIBP2P_FORCE_PNET=1`)
Private Kubo refuses to boot without a 256-bit pre-shared key (`swarm.key`). Generate a fresh key strictly on the VPS (never commit `deploy/secrets/` to Git) and assign ownership to Kubo's container UID (`1000:100`) so the `:ro` bind mount is readable after Kubo drops root privileges:
```bash
python deploy/generate_swarm_key.py
sudo chown 1000:100 deploy/secrets/swarm.key
sudo chmod 0400 deploy/secrets/swarm.key
```
`deploy/kubo-private-init.sh` is mounted read-only at `/container-init.d/001-private-network.sh` and strips all public bootstrap peers, disables DHT routing (`Routing.Type=none`), mDNS, Circuit Relay, and AutoNAT before Kubo starts. Combined with `genochain_private` (`internal: true`), Kubo is physically incapable of dialing the public IPFS network.

### 3.3 Launch Core Sovereign Stack (Private Kubo + Gateway + Caddy)
Under `SKIP_SEEDING=1`, donors mint directly from the browser via SIWE-authenticated `POST /api/v0/upload` (spooled safely onto disk under `/var/lib/genochain/spool` rather than RAM-backed `/tmp` `tmpfs`) plus SIWE-authenticated `POST /api/v0/upload/mint-state` (proxied in `deploy/Caddyfile.example` via `handle /api/v0/upload/mint-state` with `max_size 64KiB` and `X-Real-IP {remote_host}` so browser Commit-Reveal mint holds and `resume_check_and_hold` pin verifications work cleanly behind Caddy without `404`), and deliver RSA-OAEP capsules directly from their Sovereign Vault (`PatientSovereignVault`), so no custodial dispatcher container is required by default. `docker-compose.vps.yml` forwards `SIWE_DOMAIN=${SIWE_DOMAIN:-${GATEWAY_DOMAIN:-}}` into `ipfs-access-gateway` so EIP-4361 domain binding is enforced strictly against your production gateway hostname (override `SIWE_DOMAIN` in `deploy/.env.production` only if signing clients target a distinct frontend origin):
```bash
cp deploy/Caddyfile.example deploy/Caddyfile
docker compose -f deploy/docker-compose.vps.yml --env-file deploy/.env.production config --quiet
docker compose -f deploy/docker-compose.vps.yml --env-file deploy/.env.production up -d --build
docker compose -f deploy/docker-compose.vps.yml ps
```

### 3.4 Optional Custodial Capsule Dispatcher (`--profile custodial-dispatcher`)
Enable `capsule-dispatcher` ONLY when operating an institutional biobank vault whose AES dataset keys are stored as encrypted envelopes (PBKDF2 v2 or AWS KMS) in a dedicated directory `deploy/secrets/vault/dispatcher_seed_vault.json` (mounted as a directory rather than a single-file bind mount so atomic `mv` updates hot-reload cleanly across Linux inodes without exposing `swarm.key`):
1. Create `deploy/secrets/vault/dispatcher_seed_vault.json` with `genochain` non-root UID (`10001:10001`) ownership and `0400` permissions (`mkdir -p deploy/secrets/vault && sudo chown -R 10001:10001 deploy/secrets/vault && sudo chmod 0400 deploy/secrets/vault/dispatcher_seed_vault.json`); the daemon hot-reloads automatically whenever `mtime`/`size` changes (zero restart needed).
2. Provision Docker secret files (never expose signing or KMS keys in container `environment:`):
   ```bash
   install -m 0400 -o 10001 -g 10001 /dev/null deploy/secrets/dispatcher_private_key.txt
   install -m 0400 -o 10001 -g 10001 /dev/null deploy/secrets/worker_private_key.txt
   install -m 0400 -o 10001 -g 10001 /dev/null deploy/secrets/genochain_seed_vault_secret.txt
   install -m 0400 -o 10001 -g 10001 /dev/null deploy/secrets/aws_secret_access_key.txt
   # Populate dispatcher_private_key.txt (and genochain_seed_vault_secret.txt or aws_secret_access_key.txt as needed);
   # empty optional secret files are safely ignored by capsule_dispatcher.py.
   ```
   Ensure the worker EOA address is authorized on-chain (`setCapsuleDispatcher` via `GenomicTimelock` or per-dataset `setAuthorizedCapsuleWorker`).
3. Start the optional profile (Caddy runs non-root UID `10001` via `deploy/Dockerfile.caddy` on `8080/8443` mapped to host `80/443`, and `ipfs-access-gateway` trusts proxy CIDRs via `--trusted-proxy-cidrs`):
   ```bash
   docker compose -f deploy/docker-compose.vps.yml --env-file deploy/.env.production --profile custodial-dispatcher up -d --build
   ```

### 3.5 Recommended Two-VPS Production Split (VPS #1 Primary + VPS #2 Backup, Monitoring & Signing)
- On **VPS #1 (4 OCPU)**: mount the deployed target-network `contractAddresses.json` (or set `EXPECTED_CHAIN_ID`, `REGISTRY_ADDRESS`, and `DEPLOYED_BLOCK` in `deploy/.env.production` — both gateway and dispatcher fail closed at startup on any `chainId` mismatch or empty `eth_getCode`), then run `docker compose -f deploy/docker-compose.vps.yml --env-file deploy/.env.production up -d --build` plus local Prometheus/Grafana scraping `127.0.0.1:8090/metrics` (and `127.0.0.1:8091/metrics` if custodial profile is enabled).
- On **VPS #2 (2 OCPU)**:
  - **Default air-gapped profile (strict `Peers: 0`):** run Uptime Kuma monitoring `https://ipfs.<your-domain>/healthz`, `k6` staging load tests, periodic encrypted blockstore + SQLite WAL snapshot backups pulled over SSH/WireGuard, and optionally `--profile custodial-dispatcher` exclusively on VPS #2 so `DISPATCHER_PRIVATE_KEY` never co-resides with IPFS storage.
  - **Important note on live multi-node Kubo P2P replication:** `deploy/docker-compose.vps.yml` intentionally enforces `IPFS_PROFILE=server`, `genochain_private` with `internal: true` (no port `4001`), and `deploy/kubo-private-init.sh` sets `Routing.Type=none` + strips all bootstrap peers (`Peers: 0`). A live two-node P2P Kubo cluster over WireGuard is therefore incompatible with the default air-gapped Compose file and requires a separate dedicated HA override (binding port `4001` strictly to the WireGuard interface IP, adding an explicit static peer entry in `Peering.Peers` rather than public DHT, and adjusting `Swarm.AddrFilters` for the WireGuard CIDR while keeping `LIBP2P_FORCE_PNET=1` and `swarm.key` mandatory).

---

## 4. Frontend Build & Cloudflare Pages Deployment

Build a clean release production bundle targeted at Base Sepolia (or Sepolia), enforcing strict `VITE_CHAIN_ID` vs `contractAddresses.json` manifest verification via `build:release`:
```bash
cd frontend
VITE_RPC_URL="https://sepolia.base.org" \
VITE_CHAIN_ID="84532" \
VITE_CHAIN_NAME="Base Sepolia" \
VITE_KUBO_GATEWAY="https://ipfs.genochain.example.com" \
VITE_KUBO_RPC="" \
npm run build:release
```

Verify zero local-dev artifacts:
- Hardhat Quick Account Switcher is automatically hidden (`CONFIGURED_CHAIN_ID !== 31337`).
- Zero `"Hardhat"` or `"31337"` strings appear in Researcher, Donor, or Admin views (EN & VI), and zero `127.0.0.1:8545` / `127.0.0.1:5001` background probes occur.
- `frontend/public/_headers` is copied automatically into `frontend/dist/_headers` for Cloudflare Pages HTTP clickjacking/MIME protection (`X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`).
- **Equivalent Anti-Clickjacking Headers for Nginx / Vercel Static Hosting (`M-05`):**
  - **Nginx (`server` block):**
    ```nginx
    add_header X-Frame-Options "DENY" always;
    add_header Content-Security-Policy "frame-ancestors 'none'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    ```
  - **Vercel (`vercel.json` `headers`):**
    ```json
    {
      "headers": [
        {
          "source": "/(.*)",
          "headers": [
            { "key": "X-Frame-Options", "value": "DENY" },
            { "key": "Content-Security-Policy", "value": "frame-ancestors 'none'" },
            { "key": "X-Content-Type-Options", "value": "nosniff" },
            { "key": "Referrer-Policy", "value": "no-referrer" }
          ]
        }
      ]
    }
    ```
- Deploy `frontend/dist/` via Cloudflare Pages (`wrangler pages deploy frontend/dist --project-name genochain`).

---

## 5. Post-Deploy Verification Checklist

1. **Private Kubo Network Isolation**:
   ```bash
   docker exec genochain-kubo ipfs bootstrap list
   docker exec genochain-kubo ipfs swarm peers
   ```
   Expect empty output (zero public DHT bootstrap peers, zero public swarm peers).
2. **Gateway Liveness**:
   ```bash
   curl -fsS https://ipfs.genochain.example.com/healthz
   ```
   Expect HTTP `200` with `"status":"ok"`, `"rpcConnected":true`, `"kuboConnected":true`.
3. **Metrics Privacy**:
   ```bash
   curl -I https://ipfs.genochain.example.com/metrics
   curl -fsS http://127.0.0.1:8090/metrics
   ```
   Expect HTTP `403` from external internet (`https://...`); HTTP `200` with Prometheus `genochain_ipfs_gateway_*` counters from localhost inside VPS (`127.0.0.1:8090`).
4. **Access Control & Upload Enforcement**:
   - Public Active Phenopacket `GET /ipfs/<metadataCid>` -> HTTP `200` (enables Marketplace browsing without signing).
   - Unauthenticated `GET /ipfs/<rawCid>` or `GET /ipfs/<summaryCid>` -> HTTP `401`.
   - Path traversal `GET /ipfs/..%2Fetc%2Fpasswd` -> HTTP `400`.
   - Valid SIWE signature from non-buyer -> HTTP `403` (without polluting `NonceStore`).
   - Valid SIWE signature from active licensed buyer -> HTTP `200` streamed ciphertext; replaying the exact same headers -> HTTP `401` (`Nonce already used`), persisted in SQLite across gateway restarts.
   - SIWE-authenticated `POST /api/v0/upload` with matching `X-GenoChain-Content-Sha256` -> HTTP `200` JSON `{"cid":"bafk...","size":...}`.
   - SIWE-authenticated `POST /api/v0/upload/mint-state` (`<= 64 KiB` JSON body via Caddy `handle /api/v0/upload/mint-state`, e.g., `action: "state"` or `"resume_check_and_hold"`) -> HTTP `200` JSON for the uploader's own CIDs, `403` for another account's CIDs (zero Kubo oracle calls), `408` / `400` with burned nonce on stalled/malformed bodies, `429` on concurrency or session-cap overflow, and `502` (preserving the upload nonce) on transient Kubo outages.
5. **GDPR Art. 17 Physical Erasure (Ref-Counted & Reorg-Safe)**:
   - Donor calls `updateDataStatus(dataId, Revoked)`.
   - Within `GDPR_POLL_SEC` seconds, `ipfs_access_gateway.py` (`deploy/genochain_gateway/gdpr_reconciler.py`) unpins unshared dataset CIDs (`pin/rm`, preserving any CID still referenced by another Active/Paused dataset) and runs `repo/gc`; subsequent requests return HTTP `403` and `genochain_ipfs_gateway_gdpr_erasures_total` increments.
6. **Optional Custodial Dispatcher Health**:
   ```bash
   curl -fsS http://127.0.0.1:8091/healthz
   ```

---

## 6. Optional 7-Day AWS KMS / S3 / Nitro Enclave Experiment & Teardown

Use this optional profile ONLY if you want hardware-backed HSM envelope encryption via AWS KMS during a time-boxed cloud experiment.

### 6.1 Least-Privilege IAM Policy for Dispatcher Worker
Attach this minimal inline policy to the dispatcher IAM user/role (replace `<ACCOUNT_ID>`, `<REGION>`, `<KEY_ID>`, `<BUCKET>`):
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GenoChainKmsEnvelopeOnly",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": "arn:aws:kms:<REGION>:<ACCOUNT_ID>:key/<KEY_ID>",
      "Condition": {
        "StringEquals": {
          "kms:EncryptionContext:app": "genochain-dispatcher"
        }
      }
    },
    {
      "Sid": "GenoChainCiphertextBackupOptional",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::<BUCKET>/ciphertext/*"
    }
  ]
}
```

### 6.2 Enable KMS Provider
1. Set `AWS_REGION`, `AWS_KMS_KEY_ID`, `AWS_ACCESS_KEY_ID`, and `INSTALL_BOTO3_FLAG=true` (allowlisted boolean that installs pinned `boto3==1.35.99` from `deploy/requirements.dispatcher-kms.txt`) in `deploy/.env.production`, and store the secret access key strictly as a Docker secret file at `deploy/secrets/aws_secret_access_key.txt` (`chmod 0400` and `chown 10001:10001`, mounted read-only at `/run/secrets/aws_secret_access_key` — never placed in `.env.production`).
2. Wrap custodial dataset keys via `kms_encrypt_seed_key(..., data_id=..., key_role=...)` in `scripts/demo/capsule_dispatcher.py` into `aws-kms-envelope-v2` `kmsKeyEnvelope` entries (binding both KMS `EncryptionContext` and AES-256-GCM AAD to `dataId`) in `deploy/secrets/vault/dispatcher_seed_vault.json`.
3. Rebuild and start `--profile custodial-dispatcher`; `boto3` is baked at image build time and unwraps data keys strictly in memory using `kms:Decrypt` with the `EncryptionContext`.
4. **Release Supply-Chain Pinning Note:** All base images in `deploy/docker-compose.vps.yml` and `deploy/Dockerfile.{gateway,dispatcher,caddy}` are already pinned to immutable multi-arch OCI `@sha256:` image index digests (`linux/amd64` + `linux/arm64`). Before upgrading images on a live internet-facing VPS, production operators with an online Docker Engine must verify and refresh those pinned `@sha256:` digests (e.g., via `docker buildx imagetools inspect` / `docker pull --digest`) so upstream tag mutations cannot affect production containers.

### 6.3 Cost Cap & Mandatory 7-Day Teardown Checklist
- Set an AWS Budgets alert at **$5 USD/month** BEFORE provisioning any AWS resource.
- To return to **$0/month** after the 7-day experiment:
  1. Schedule AWS KMS Customer Managed Key deletion (`aws kms schedule-key-deletion --key-id <KEY_ID> --pending-window-in-days 7` — stops the $1/month prorated charge once pending deletion).
  2. Empty and delete the S3 bucket (`aws s3 rb s3://<BUCKET> --force`).
  3. Terminate any EC2 Nitro Enclave instance and delete attached EBS volumes + Elastic IPs.
  4. Delete the temporary IAM access key / role and clear `AWS_*` + `INSTALL_BOTO3_FLAG` from `deploy/.env.production`.
  5. Verify AWS Billing & Cost Explorer shows zero active billable resources.