import { expect } from "chai";
import fs from "fs";
import os from "os";
import path from "path";
import crypto from "crypto";
import { spawn, spawnSync } from "child_process";
import hre from "hardhat";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";
import { encryptGenomicDataChunked } from "../crypto/core/streaming.js";
import { computeIpfsCidV0 } from "../ipfs/pinata_uploader.js";

const PYTHON_BIN = resolvePythonBin();

describe("Cluster C9b — Custodial Dispatcher Hardening (DISP-01 & DISP-02)", function () {
  this.timeout(120_000);

  it("DISP-01: OnDemandSeedVault retains zero plaintext DEKs in RAM, scrubs bytearrays on exit, and deploy.js separates dispatcher_vault.key with demo-seed-only profile", function () {
    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(deploySrc).to.include('usageProfile: "demo-seed-only"');
    expect(deploySrc).to.include(".genochain_vault_keys");
    expect(deploySrc).to.include("enforceUserOnlyFileAcl");

    const pyScript = `
import json, os, tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import scripts.demo.capsule_dispatcher as cd

with tempfile.TemporaryDirectory() as td:
    vault_dir = os.path.join(td, "vault_meta")
    sep_keys_dir = os.path.join(td, "separated_keys")
    os.makedirs(vault_dir, exist_ok=True)
    os.makedirs(sep_keys_dir, exist_ok=True)

    vkey = os.urandom(32)
    raw_dek = bytes.fromhex("ab" * 32)
    sum_dek = bytes.fromhex("cd" * 32)

    key_file = os.path.join(sep_keys_dir, "dispatcher_vault.key")
    with open(key_file, "w", encoding="utf-8") as kf:
        kf.write(vkey.hex())
    cd.enforce_restrictive_file_acl(key_file, is_directory=False)

    n_raw = os.urandom(12)
    n_sum = os.urandom(12)
    env_raw = (n_raw + AESGCM(vkey).encrypt(n_raw, raw_dek, cd.build_vault_envelope_aad(1, "raw", 3))).hex()
    env_sum = (n_sum + AESGCM(vkey).encrypt(n_sum, sum_dek, cd.build_vault_envelope_aad(1, "summary", 3))).hex()

    vault_file = os.path.join(vault_dir, "dispatcher_seed_vault.json")
    with open(vault_file, "w", encoding="utf-8") as vf:
        json.dump({
            "vaultVersion": 3,
            "aadBinding": True,
            "usageProfile": "demo-seed-only",
            "seeds": [{
                "dataId": 1,
                "encryptedKeyEnvelopeHex": env_raw,
                "encryptedSummaryKeyEnvelopeHex": env_sum,
            }],
        }, vf)

    os.environ["DISPATCHER_VAULT_KEY_FILE"] = key_file
    try:
        store = cd.OnDemandSeedVault(vault_file, td)
        assert store.usage_profile == "demo-seed-only"
        assert len(store) == 1 and (1 in store)
        # Verify zero plaintext hex DEK strings exist anywhere inside OnDemandSeedVault state
        serialized_state = json.dumps({"meta": store._vault_data, "items": store._items_by_id})
        assert raw_dek.hex() not in serialized_state
        assert sum_dek.hex() not in serialized_state

        leaked_refs = []
        with store.checkout_ephemeral_keys(1) as (r_buf, s_buf):
            assert isinstance(r_buf, bytearray) and bytes(r_buf) == raw_dek
            assert isinstance(s_buf, bytearray) and bytes(s_buf) == sum_dek
            leaked_refs.extend([r_buf, s_buf])

        # Immediately upon exiting context manager, both buffers MUST be scrubbed to all-zero!
        assert bytes(leaked_refs[0]) == (b"\\x00" * 32), f"raw_buf not zeroed: {leaked_refs[0]}"
        assert bytes(leaked_refs[1]) == (b"\\x00" * 32), f"sum_buf not zeroed: {leaked_refs[1]}"

        # Even if an exception is raised inside checkout_ephemeral_keys, buffers MUST still be scrubbed!
        err_refs = []
        try:
            with store.checkout_ephemeral_keys(1) as (r2, s2):
                err_refs.extend([r2, s2])
                raise RuntimeError("simulated packaging failure")
        except RuntimeError:
            pass
        assert bytes(err_refs[0]) == (b"\\x00" * 32)
        assert bytes(err_refs[1]) == (b"\\x00" * 32)
    finally:
        os.environ.pop("DISPATCHER_VAULT_KEY_FILE", None)

print("DISP01_VAULT_OK")
`;
    const res = spawnSync(PYTHON_BIN, ["-c", pyScript], {
      cwd: path.resolve("."),
      encoding: "utf8",
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    });
    expect(res.status, `STDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`).to.equal(0);
    expect(res.stdout).to.include("DISP01_VAULT_OK");
  });

  it("DISP-02 (Stream Verifier): separates full-file SHA-256 verification from GNC2 (37B AAD, multi-chunk >65,588 B) & monolithic AES-GCM decryption", async function () {
    // Generate real >100 KiB multi-chunk GNC2 ciphertext from JS streaming.js (2 chunks with 37-byte AAD!)
    const bigPlain = crypto.randomBytes(100_000);
    const encStream = await encryptGenomicDataChunked(bigPlain);
    const gnc2Bytes = Buffer.from(encStream.payload);
    expect(gnc2Bytes.subarray(0, 4).toString("ascii")).to.equal("GNC2");
    expect(gnc2Bytes.length).to.be.greaterThan(65_588);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "geno-c9b-gnc2-"));
    const gnc2File = path.join(tmpDir, "raw.gnc2");
    fs.writeFileSync(gnc2File, gnc2Bytes);

    try {
      const pyScript = `
import io, hashlib, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import scripts.demo.capsule_dispatcher as cd

gnc2_path = sys.argv[1]
good_key = bytes.fromhex(sys.argv[2])
expected_sha = sys.argv[3].lower()
wrong_key = bytes.fromhex("ff" * 32)

with open(gnc2_path, "rb") as fh:
    data = fh.read()

# 1. Valid multi-chunk GNC2 (>65,588 B, 2 chunks, 37B AAD) passes both hash & decryption
info = cd.verify_single_artifact_stream(io.BytesIO(data), dek_bytes=good_key, expected_sha256_hex=expected_sha, role_label="raw")
assert info["format"] == "GNC2" and info["chunks"] == 2 and info["plaintextBytes"] == 100000

# 2. Tamper byte in CHUNK #1 (after chunk #0 at offset > 70,000) while forging expected_sha to match tampered file:
#    Proves verifier checks ALL chunks (not just chunk 0) and raises ArtifactDecryptionError!
tampered_chunk1 = bytearray(data)
tampered_chunk1[75000] ^= 0x01
forged_sha = hashlib.sha256(bytes(tampered_chunk1)).hexdigest()
try:
    cd.verify_single_artifact_stream(io.BytesIO(bytes(tampered_chunk1)), dek_bytes=good_key, expected_sha256_hex=forged_sha, role_label="raw")
    raise AssertionError("Expected ArtifactDecryptionError on tampered chunk #1")
except cd.ArtifactDecryptionError:
    pass

# 3. Valid ciphertext + wrong on-chain hash -> raises ArtifactHashMismatchError specifically!
try:
    cd.verify_single_artifact_stream(io.BytesIO(data), dek_bytes=good_key, expected_sha256_hex=("11" * 32), role_label="raw")
    raise AssertionError("Expected ArtifactHashMismatchError")
except cd.ArtifactHashMismatchError:
    pass

# 4. Valid ciphertext matching on-chain hash + wrong DEK -> raises ArtifactDecryptionError specifically!
try:
    cd.verify_single_artifact_stream(io.BytesIO(data), dek_bytes=wrong_key, expected_sha256_hex=expected_sha, role_label="raw")
    raise AssertionError("Expected ArtifactDecryptionError")
except cd.ArtifactDecryptionError:
    pass

# 5. Monolithic AES-256-GCM (12B IV || ct || 16B tag) passes valid key+hash and rejects wrong key
iv12 = os.urandom(12)
mono_ct = iv12 + AESGCM(good_key).encrypt(iv12, b"monolithic-pdf-summary", None)
mono_sha = hashlib.sha256(mono_ct).hexdigest()
m_info = cd.verify_single_artifact_stream(io.BytesIO(mono_ct), dek_bytes=good_key, expected_sha256_hex=mono_sha, role_label="summary")
assert m_info["format"] == "AES-256-GCM" and m_info["plaintextBytes"] == len(b"monolithic-pdf-summary")
try:
    cd.verify_single_artifact_stream(io.BytesIO(mono_ct), dek_bytes=wrong_key, expected_sha256_hex=mono_sha, role_label="summary")
    raise AssertionError("Expected ArtifactDecryptionError on monolithic summary")
except cd.ArtifactDecryptionError:
    pass

print("DISP02_STREAM_VERIFIER_OK")
`;
      const res = spawnSync(
        PYTHON_BIN,
        ["-c", pyScript, gnc2File, encStream.keyHex, encStream.rawDataHash],
        {
          cwd: path.resolve("."),
          encoding: "utf8",
          env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
        }
      );
      expect(res.status, `STDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`).to.equal(0);
      expect(res.stdout).to.include("DISP02_STREAM_VERIFIER_OK");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("DISP-02 (Live E2E Halt Cases & Operational Guards): halts before storeTransformedCapsule on wrong rawKey (Case 1) & wrong summaryKey (Case 2), scopes Gateway ACL to real dispatcher, and enforces argv/Hardhat/gas/lockfile guards", async function () {
    // Prepare real GNC2 raw artifact + monolithic AES-GCM summary PDF artifact + metadata JSON
    const rawPlain = crypto.randomBytes(75_000); // 2 GNC2 chunks (>65,588 B)
    const rawEnc = await encryptGenomicDataChunked(rawPlain);
    const rawBuf = Buffer.from(rawEnc.payload);
    const rawShaHex = "0x" + crypto.createHash("sha256").update(rawBuf).digest("hex");
    const rawCid = await computeIpfsCidV0(new Uint8Array(rawBuf));

    const sumKeyBuf = crypto.randomBytes(32);
    const sumIv = crypto.randomBytes(12);
    const sumGcm = crypto.createCipheriv("aes-256-gcm", sumKeyBuf, sumIv);
    const sumEncBody = Buffer.concat([sumGcm.update(Buffer.from("%PDF-1.4 summary cohort report", "utf8")), sumGcm.final()]);
    const sumBuf = Buffer.concat([sumIv, sumEncBody, sumGcm.getAuthTag()]);
    const sumShaHex = "0x" + crypto.createHash("sha256").update(sumBuf).digest("hex");
    const sumCid = await computeIpfsCidV0(new Uint8Array(sumBuf));

    const metaBuf = Buffer.from(JSON.stringify({ id: "cohort-c9b" }), "utf8");
    const metaShaHex = "0x" + crypto.createHash("sha256").update(metaBuf).digest("hex");
    const metaCid = await computeIpfsCidV0(new Uint8Array(metaBuf));

    const raw2Buf = Buffer.from("GNC2-second-dataset-distinct-ciphertext-no-order", "utf8");
    const raw2ShaHex = "0x" + crypto.createHash("sha256").update(raw2Buf).digest("hex");
    const raw2Cid = await computeIpfsCidV0(new Uint8Array(raw2Buf));

    // Generate RSA-2048 public key PEM for buyer
    const { publicKey: buyerPubPem } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicExponent: 0x10001,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    // Spin up an isolated Hardhat JSON-RPC HTTP server in-process? Even better: spin up a Python test harness
    // OR deploy contracts on Hardhat network and expose an in-process JSON-RPC bridge so subprocesses talk to real EVM!
    const conn = await hre.network.connect();
    const { ethers } = conn;
    const http = await import("http");
    const rpcServer = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", async () => {
        try {
          const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          const handleOne = async (item) => {
            try {
              const result = await conn.provider.request({
                method: item.method,
                params: item.params || [],
              });
              return { jsonrpc: "2.0", id: item.id, result };
            } catch (err) {
              return {
                jsonrpc: "2.0",
                id: item.id,
                error: { code: err.code || -32000, message: err.message || String(err), data: err.data },
              };
            }
          };
          const out = Array.isArray(payload)
            ? await Promise.all(payload.map(handleOne))
            : await handleOne(payload);
          const body = Buffer.from(JSON.stringify(out), "utf8");
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": body.length });
          res.end(body);
        } catch (e) {
          res.writeHead(500);
          res.end(String(e));
        }
      });
    });
    await new Promise((resolve) => rpcServer.listen(0, "127.0.0.1", resolve));
    const rpcPort = rpcServer.address().port;
    const rpcUrl = `http://127.0.0.1:${rpcPort}`;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "geno-c9b-live-"));
    try {
      const [deployer, donor, buyer, dispatcherSigner, stranger] = await ethers.getSigners();
      // Derive an explicit private key wallet for the dispatcher & fund it on Hardhat
      const dispWallet = ethers.Wallet.createRandom().connect(ethers.provider);
      const strangerWallet = ethers.Wallet.createRandom().connect(ethers.provider);
      await deployer.sendTransaction({ to: dispWallet.address, value: ethers.parseEther("5") });

      const Token = await ethers.getContractFactory("GenomicToken");
      const token = await Token.deploy(deployer.address);
      await token.waitForDeployment();

      const NFT = await ethers.getContractFactory("GenomicNFT");
      const nft = await NFT.deploy(deployer.address, 1000);
      await nft.waitForDeployment();

      const Registry = await ethers.getContractFactory("GenomicsRegistry");
      const registry = await Registry.deploy(token.target, nft.target, deployer.address);
      await registry.waitForDeployment();

      await nft.setRegistryContract(registry.target);
      await registry.setCapsuleDispatcher(dispWallet.address);

      // Register dataset #1 (with escrow order) and dataset #2 (NO order — to prove Gateway denies dispatcher when no order exists!)
      const price = ethers.parseEther("25");
      const blindTag1 = ethers.keccak256(ethers.toUtf8Bytes("c9b-tag-1"));
      const blindTag2 = ethers.keccak256(ethers.toUtf8Bytes("c9b-tag-2"));
      await registry
        .connect(donor)
        .registerGenomicDataBundle(
          [rawShaHex, sumShaHex, metaShaHex],
          [rawCid, sumCid, metaCid, `ipfs://${metaCid}`],
          price,
          30 * 86400,
          500,
          [blindTag1]
        );
      await registry
        .connect(donor)
        .registerGenomicDataBundle(
          [raw2ShaHex, sumShaHex, metaShaHex],
          [raw2Cid, sumCid, metaCid, `ipfs://${metaCid}`],
          price,
          30 * 86400,
          500,
          [blindTag2]
        );

      // Buyer registers RSA public key and deposits escrow for Dataset #1 ONLY
      await registry.connect(buyer).registerResearcherPublicKey(buyerPubPem);
      await token.transfer(buyer.address, ethers.parseEther("100"));
      await token.connect(buyer).approve(registry.target, price);
      await registry.connect(buyer).grantAccessWithEscrow(1, 3600, price);

      // Write artifacts + contractAddresses.json to tmpDir
      const rawPath = path.join(tmpDir, "raw.bin");
      const sumPath = path.join(tmpDir, "sum.bin");
      fs.writeFileSync(rawPath, rawBuf);
      fs.writeFileSync(sumPath, sumBuf);

      const addrFile = path.join(tmpDir, "contractAddresses.json");
      fs.writeFileSync(
        addrFile,
        JSON.stringify({
          ChainId: 31337,
          deployedBlock: 0,
          Deployer: deployer.address,
          GenomicsRegistry: registry.target,
          GenomicNFT: nft.target,
          GenomicToken: token.target,
        })
      );

      const pyLiveScript = `
import json, os, subprocess, sys, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3
import deploy.ipfs_access_gateway as gw
import scripts.demo.capsule_dispatcher as cd

td = sys.argv[1]
rpc_url = sys.argv[2]
addr_file = sys.argv[3]
reg_addr = sys.argv[4]
disp_pk = sys.argv[5]
stranger_pk = sys.argv[6]
raw_cid = sys.argv[7]
sum_cid = sys.argv[8]
good_raw_key = bytes.fromhex(sys.argv[9])
good_sum_key = bytes.fromhex(sys.argv[10])
buyer_addr = sys.argv[11]

raw_bytes = open(os.path.join(td, "raw.bin"), "rb").read()
sum_bytes = open(os.path.join(td, "sum.bin"), "rb").read()
blob_map = {raw_cid: raw_bytes, sum_cid: sum_bytes}

# Mock local Kubo RPC serving exact pinned blobs to the Private IPFS Access Gateway
class _KuboHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return
    def do_POST(self):
        if self.path.startswith("/api/v0/cat"):
            from urllib.parse import urlsplit, parse_qs
            cid = (parse_qs(urlsplit(self.path).query).get("arg") or [""])[0]
            if cid in blob_map:
                b = blob_map[cid]
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"Pins":{}}')

kubo_srv = ThreadingHTTPServer(("127.0.0.1", 0), _KuboHandler)
threading.Thread(target=kubo_srv.serve_forever, daemon=True).start()
kubo_url = f"http://127.0.0.1:{kubo_srv.server_address[1]}"

w3 = Web3(Web3.HTTPProvider(rpc_url))
reg_abi = json.load(open("frontend/src/contracts/GenomicsRegistryABI.json", "r", encoding="utf-8"))
reg = w3.eth.contract(address=Web3.to_checksum_address(reg_addr), abi=reg_abi)

gw_srv = gw.create_gateway_server(
    host="127.0.0.1",
    port=0,
    chain_id=31337,
    registry_address=Web3.to_checksum_address(reg_addr),
    registry_adapter=gw.Web3RegistryAdapter(w3, reg_addr, reg_abi),
    kubo_adapter=gw.KuboHttpAdapter(kubo_url),
    state_db_path=os.path.join(td, "gw_nonces.sqlite3"),
    max_workers=16,
)
threading.Thread(target=gw_srv.serve_forever, daemon=True).start()
gw_port = gw_srv.server_address[1]
gw_url = f"http://127.0.0.1:{gw_port}"

pk_file = os.path.join(td, "disp.key")
with open(pk_file, "w", encoding="utf-8") as f:
    f.write(disp_pk)

vkey_file = os.path.join(td, "keys", "dispatcher_vault.key")
os.makedirs(os.path.dirname(vkey_file), exist_ok=True)
vkey = os.urandom(32)
with open(vkey_file, "w", encoding="utf-8") as f:
    f.write(vkey.hex())

def write_vault(vault_path, r_key_bytes, s_key_bytes):
    nr, ns = os.urandom(12), os.urandom(12)
    er = (nr + AESGCM(vkey).encrypt(nr, r_key_bytes, cd.build_vault_envelope_aad(1, "raw", 3))).hex()
    es = (ns + AESGCM(vkey).encrypt(ns, s_key_bytes, cd.build_vault_envelope_aad(1, "summary", 3))).hex()
    with open(vault_path, "w", encoding="utf-8") as vf:
        json.dump({
            "vaultVersion": 3,
            "aadBinding": True,
            "usageProfile": "demo-seed-only",
            "seeds": [{"dataId": 1, "encryptedKeyEnvelopeHex": er, "encryptedSummaryKeyEnvelopeHex": es}],
        }, vf)

try:
    # A. Gateway Scoped Dispatcher ACL:
    #    1) Stranger wallet (even though dispatcherDisabled == false on Dataset #1!) MUST get 403 Forbidden
    try:
        with cd._open_dispatcher_artifact_stream(
            raw_cid, data_id=1, chain_id=31337, registry_address=reg_addr,
            ipfs_gateway_url=gw_url, private_key=stranger_pk
        ):
            raise AssertionError("Stranger wallet should be denied 403!")
    except urllib.error.HTTPError as he:
        assert he.code == 403, f"Expected 403 for stranger wallet, got {he.code}"

    #    2) Real dispatcher wallet on Dataset #2 (which has NO active unfulfilled order!) MUST get 403 Forbidden
    try:
        with cd._open_dispatcher_artifact_stream(
            sum_cid, data_id=2, chain_id=31337, registry_address=reg_addr,
            ipfs_gateway_url=gw_url, private_key=disp_pk
        ):
            raise AssertionError("Dispatcher without pending order on Dataset #2 should be denied 403!")
    except urllib.error.HTTPError as he:
        assert he.code == 403, f"Expected 403 on Dataset #2 without order, got {he.code}"

    # B. Operational Guard 1: --private-key on argv MUST exit 2 immediately
    r_argv = subprocess.run(
        [sys.executable, "scripts/demo/capsule_dispatcher.py", "--private-key", disp_pk, "--rpc-url", rpc_url],
        capture_output=True, text=True, timeout=15
    )
    assert r_argv.returncode == 2 and "DEPRECATED: --private-key" in r_argv.stdout

    # C. Operational Guard 2: Known Hardhat default key (#0) MUST be rejected when chainId != 31337
    hh0_pk_file = os.path.join(td, "hh0.key")
    open(hh0_pk_file, "w").write("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
    class _SepoliaMockHandler(BaseHTTPRequestHandler):
        def log_message(self, *args): return
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            m = req.get("method")
            res = "0xaa36a7" if m in ("eth_chainId", "net_version") else ("0x60016000" if m == "eth_getCode" else "0x1")
            out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    sep_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SepoliaMockHandler)
    threading.Thread(target=sep_srv.serve_forever, daemon=True).start()
    try:
        r_hh = subprocess.run(
            [
                sys.executable, "scripts/demo/capsule_dispatcher.py",
                "--rpc-url", f"http://127.0.0.1:{sep_srv.server_address[1]}",
                "--private-key-file", hh0_pk_file,
                "--addresses-file", addr_file,
                "--vault-file", os.path.join(td, "empty_vault.json"),
                "--registry-address", reg_addr,
                "--expected-chain-id", "11155111",
            ],
            capture_output=True, text=True, timeout=15,
            env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
        )
        assert r_hh.returncode == 1 and "hardhat" in (r_hh.stdout + r_hh.stderr).lower(), f"Expected Hardhat key rejection: {r_hh.stdout}\\n{r_hh.stderr}"
    finally:
        sep_srv.shutdown(); sep_srv.server_close()

    # D. Operational Guard 3: Single-instance lockfile blocks second process
    shared_lock = os.path.join(td, "disp.lock")
    held_lock = cd.acquire_single_instance_lock(shared_lock)
    try:
        r_lock = subprocess.run(
            [
                sys.executable, "scripts/demo/capsule_dispatcher.py",
                "--rpc-url", rpc_url, "--private-key-file", pk_file,
                "--addresses-file", addr_file,
                "--vault-file", os.path.join(td, "empty_vault.json"),
                "--lock-file", shared_lock,
            ],
            capture_output=True, text=True, timeout=15,
            env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
        )
        assert r_lock.returncode == 1 and "lock" in (r_lock.stdout + r_lock.stderr).lower(), f"Expected single-instance lock exit: {r_lock.stdout}\\n{r_lock.stderr}"
    finally:
        if sys.platform == "win32":
            import msvcrt
            held_lock.seek(0)
            msvcrt.locking(held_lock.fileno(), msvcrt.LK_UNLCK, 1)
        held_lock.close()

    disp_addr = Account.from_key(disp_pk).address
    buyer_cs = Web3.to_checksum_address(buyer_addr)

    def assert_not_delivered(stage_label):
        dep_f = cd.unpack_abi_outputs(reg_abi, "escrowDeposits", reg.functions.escrowDeposits(1, buyer_cs).call())
        assert dep_f["capsuleDelivered"] is False, f"{stage_label}: capsuleDelivered MUST remain False!"
        cap_val = reg.functions.buyerCapsules(1, buyer_cs).call({"from": disp_addr})
        assert cap_val == "", f"{stage_label}: buyerCapsules MUST remain empty! Got: {cap_val}"

    # E. MANDATORY HALT CASE 1 (Valid rawCiphertextCid matching rawDataHash, WRONG rawKey):
    #    Dispatcher MUST halt BEFORE sending storeTransformedCapsule!
    vault_bad_raw = os.path.join(td, "vault_bad_raw.json")
    cp_bad_raw = os.path.join(td, "cp_bad_raw.json")
    write_vault(vault_bad_raw, b"\\x11" * 32, good_sum_key)
    r_case1 = subprocess.run(
        [
            sys.executable, "scripts/demo/capsule_dispatcher.py",
            "--rpc-url", rpc_url, "--private-key-file", pk_file,
            "--addresses-file", addr_file, "--vault-file", vault_bad_raw,
            "--checkpoint", cp_bad_raw, "--ipfs-gateway", gw_url, "--verify-ipfs-artifacts",
        ],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
    )
    assert r_case1.returncode == 0, f"Case 1 unexpected crash: {r_case1.stdout}\\n{r_case1.stderr}"
    assert_not_delivered("Case 1 (wrong rawKey)")
    cp1_data = json.load(open(cp_bad_raw, "r", encoding="utf-8"))
    assert f"1:{buyer_addr.lower()}" in cp1_data["quarantined"]

    # F. MANDATORY HALT CASE 2 (Valid raw + rawKey, valid summaryCiphertextCid matching summaryHash, WRONG summary_key_hex):
    #    Dispatcher MUST halt BEFORE sending storeTransformedCapsule!
    vault_bad_sum = os.path.join(td, "vault_bad_sum.json")
    cp_bad_sum = os.path.join(td, "cp_bad_sum.json")
    write_vault(vault_bad_sum, good_raw_key, b"\\x22" * 32)
    r_case2 = subprocess.run(
        [
            sys.executable, "scripts/demo/capsule_dispatcher.py",
            "--rpc-url", rpc_url, "--private-key-file", pk_file,
            "--addresses-file", addr_file, "--vault-file", vault_bad_sum,
            "--checkpoint", cp_bad_sum, "--ipfs-gateway", gw_url, "--verify-ipfs-artifacts",
        ],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
    )
    assert r_case2.returncode == 0, f"Case 2 unexpected crash: {r_case2.stdout}\\n{r_case2.stderr}"
    assert_not_delivered("Case 2 (wrong summaryKey)")
    cp2_data = json.load(open(cp_bad_sum, "r", encoding="utf-8"))
    assert "summary" in cp2_data["quarantined"][f"1:{buyer_addr.lower()}"]["reason"].lower()

    # G. Operational Guard 4: Cumulative gas budget (--max-cumulative-gas-eth) halts delivery at 0 gas
    vault_good = os.path.join(td, "vault_good.json")
    cp_budget = os.path.join(td, "cp_budget.json")
    write_vault(vault_good, good_raw_key, good_sum_key)
    r_budget = subprocess.run(
        [
            sys.executable, "scripts/demo/capsule_dispatcher.py",
            "--rpc-url", rpc_url, "--private-key-file", pk_file,
            "--addresses-file", addr_file, "--vault-file", vault_good,
            "--checkpoint", cp_budget, "--ipfs-gateway", gw_url,
            "--max-cumulative-gas-eth", "0.00000001",
        ],
        capture_output=True, text=True, timeout=30,
        env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
    )
    assert r_budget.returncode == 0
    assert_not_delivered("Cumulative Gas Budget Guard")
    cp_b_data = json.load(open(cp_budget, "r", encoding="utf-8"))
    assert "cumulative_gas_budget_exceeded" in cp_b_data["pendingOrders"][f"1:{buyer_addr.lower()}"]["reason"]

    # G2. Docker VPS Split-Host EIP-4361 SIWE Regression (expected_siwe_domain="gateway.genochain.org",
    #     gateway_base_path="/gateway" while connecting via internal HTTP http://127.0.0.1:<port>)
    gw_vps = gw.create_gateway_server(
        host="127.0.0.1",
        port=0,
        chain_id=31337,
        registry_address=Web3.to_checksum_address(reg_addr),
        registry_adapter=gw.Web3RegistryAdapter(w3, reg_addr, reg_abi),
        kubo_adapter=gw.KuboHttpAdapter(kubo_url),
        state_db_path=os.path.join(td, "gw_vps_state.sqlite"),
        expected_siwe_domain="gateway.genochain.org",
        gateway_base_path="/gateway",
        max_workers=8,
    )
    threading.Thread(target=gw_vps.serve_forever, daemon=True).start()
    try:
        gw_vps_url = f"http://127.0.0.1:{gw_vps.server_address[1]}"
        old_bp = os.environ.get("GATEWAY_BASE_PATH")
        os.environ["GATEWAY_BASE_PATH"] = "/gateway"
        try:
            vps_verified = cd.verify_dataset_artifacts_before_delivery(
                registry=reg,
                registry_abi=reg_abi,
                data_id=1,
                data_fields={},
                data_item=reg.functions.getGenomicData(1).call(),
                raw_dek_buf=good_raw_key,
                summary_dek_buf=good_sum_key,
                chain_id=31337,
                registry_address=reg_addr,
                ipfs_gateway_url=gw_vps_url,
                siwe_domain="gateway.genochain.org",
                private_key=disp_pk,
            )
            assert vps_verified["raw"]["format"] == "GNC2" and vps_verified["raw"]["chunks"] >= 2
            assert vps_verified["summary"]["format"] == "AES-256-GCM"
        finally:
            if old_bp is None:
                os.environ.pop("GATEWAY_BASE_PATH", None)
            else:
                os.environ["GATEWAY_BASE_PATH"] = old_bp
    finally:
        gw_vps.shutdown(); gw_vps.server_close()

    # G3. F-04 Shared-DEK summaryCiphertextCid Verification (summary_dek_buf=None falls back to raw_dek_buf)
    shared_sum_WrongErr = False
    try:
        # sum_cid was encrypted with good_sum_key != good_raw_key, so passing summary_dek_buf=None MUST verify sum_cid with good_raw_key and catch InvalidTag!
        cd.verify_dataset_artifacts_before_delivery(
            registry=reg,
            registry_abi=reg_abi,
            data_id=1,
            data_fields={},
            data_item=reg.functions.getGenomicData(1).call(),
            raw_dek_buf=good_raw_key,
            summary_dek_buf=None,
            chain_id=31337,
            registry_address=reg_addr,
            ipfs_gateway_url=gw_url,
            private_key=disp_pk,
        )
    except cd.ArtifactVerificationError:
        shared_sum_WrongErr = True
    assert shared_sum_WrongErr is True, "F-04 FAIL: summary_dek_buf=None skipped summaryCiphertextCid verification!"

    # G4. F-02 Gateway 'safe' Finality Lag (HTTP 403 -> pendingOrders defer -> 200 recovery + bounded budget quarantine)
    lag_state = {"deny": True}
    gw_host_port = f"127.0.0.1:{gw_srv.server_address[1]}"
    class SafeLagHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a): pass
        def do_GET(self):
            if lag_state["deny"]:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"safe block lags latest"}')
                return
            fwd_hdrs = {k: v for k, v in self.headers.items() if k.lower() != "host"}
            fwd_hdrs["Host"] = gw_host_port
            req_f = urllib.request.Request(f"{gw_url}{self.path}", headers=fwd_hdrs)
            with urllib.request.urlopen(req_f, timeout=10) as up:
                body = up.read()
                self.send_response(up.status)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(body)

    lag_srv = ThreadingHTTPServer(("127.0.0.1", 0), SafeLagHandler)
    threading.Thread(target=lag_srv.serve_forever, daemon=True).start()
    try:
        lag_gw_url = f"http://127.0.0.1:{lag_srv.server_address[1]}"
        order_k = f"1:{buyer_addr.lower()}"

        # (i) Bounded budget exhaustion check (--gateway-finality-max-retries 1): Cycle 1 defers, Cycle 2 quarantines!
        cp_fin_exhaust = os.path.join(td, "cp_fin_exhaust.json")
        for cyc in (1, 2):
            r_ex = subprocess.run(
                [
                    sys.executable, "scripts/demo/capsule_dispatcher.py",
                    "--rpc-url", rpc_url, "--private-key-file", pk_file,
                    "--addresses-file", addr_file, "--vault-file", vault_good,
                    "--checkpoint", cp_fin_exhaust, "--ipfs-gateway", lag_gw_url,
                    "--siwe-domain", gw_host_port,
                    "--gateway-finality-max-retries", "1", "--gateway-finality-backoff-sec", "0",
                ],
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
            )
            assert r_ex.returncode == 0, f"Finality exhaust cycle {cyc} failed: {r_ex.stderr}"
            cp_ex_data = json.load(open(cp_fin_exhaust, "r", encoding="utf-8"))
            if cyc == 1:
                assert order_k in cp_ex_data["pendingOrders"], "F-02 FAIL: Cycle 1 403 did not defer into pendingOrders!"
                assert order_k not in cp_ex_data["quarantined"], "F-02 FAIL: Cycle 1 403 prematurely quarantined active escrow!"
            else:
                assert order_k in cp_ex_data["quarantined"], "F-02 FAIL: Exhausted finality budget did not quarantine!"
                assert "gateway_finality_budget_exhausted_http_403" in cp_ex_data["quarantined"][order_k]["reason"]

        # (ii) Safe-lag 403 -> 200 recovery: Cycle 1 hits 403 (deferred), then safe catches up (deny=False) -> Cycle 2 delivers!
        cp_ok = os.path.join(td, "cp_ok.json")
        r_lag1 = subprocess.run(
            [
                sys.executable, "scripts/demo/capsule_dispatcher.py",
                "--rpc-url", rpc_url, "--private-key-file", pk_file,
                "--addresses-file", addr_file, "--vault-file", vault_good,
                "--checkpoint", cp_ok, "--ipfs-gateway", lag_gw_url,
                "--siwe-domain", gw_host_port,
                "--gateway-finality-max-retries", "5", "--gateway-finality-backoff-sec", "0",
            ],
            capture_output=True, text=True, timeout=30,
            env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
        )
        assert r_lag1.returncode == 0
        assert_not_delivered("Safe-lag Cycle 1 (403 deferred)")
        cp_lag1_data = json.load(open(cp_ok, "r", encoding="utf-8"))
        assert order_k in cp_lag1_data["pendingOrders"] and order_k not in cp_lag1_data["quarantined"]

        # Now 'safe' catches up to 'latest' ('HTTP 200') + default verify_ipfs_artifacts=True (no --verify-ipfs-artifacts flag needed!)
        lag_state["deny"] = False
        def _mine_second_conf():
            start_b = w3.eth.block_number
            deadline = time.time() + 20
            while time.time() < deadline:
                if w3.eth.block_number > start_b:
                    w3.provider.make_request("evm_mine", [])
                    return
                time.sleep(0.15)
        threading.Thread(target=_mine_second_conf, daemon=True).start()

        r_ok = subprocess.run(
            [
                sys.executable, "scripts/demo/capsule_dispatcher.py",
                "--rpc-url", rpc_url, "--private-key-file", pk_file,
                "--addresses-file", addr_file, "--vault-file", vault_good,
                "--checkpoint", cp_ok, "--ipfs-gateway", lag_gw_url,
                "--siwe-domain", gw_host_port,
                "--confirmations", "2",
            ],
            capture_output=True, text=True, timeout=45,
            env={**os.environ, "DISPATCHER_VAULT_KEY_FILE": vkey_file},
        )
    finally:
        lag_srv.shutdown(); lag_srv.server_close()
    assert r_ok.returncode == 0, f"Live delivery failed: {r_ok.stdout}\\n{r_ok.stderr}"
    dep_ok = cd.unpack_abi_outputs(reg_abi, "escrowDeposits", reg.functions.escrowDeposits(1, buyer_cs).call())
    assert dep_ok["capsuleDelivered"] is True
    delivered_cap = reg.functions.buyerCapsules(1, buyer_cs).call({"from": disp_addr})
    cap_obj = json.loads(delivered_cap)
    assert cap_obj["recipient"].lower() == buyer_addr.lower()
    assert "summaryKeyCipher" in cap_obj and len(cap_obj["summaryKeyCipher"]) >= 512
    cp_ok_data = json.load(open(cp_ok, "r", encoding="utf-8"))
    assert int(cp_ok_data.get("cumulativeGasWeiSpent", 0)) > 0

    # Verify checkpoint sanitization & non-finality reset for finality fields
    sanitized_p = cd._sanitize_pending_orders({
        "1:0x" + "1" * 40: {
            "dataId": "1",
            "buyer": buyer_cs,
            "gatewayFinalityRetries": "3",
            "gatewayFinalityFirstAt": "1700000000",
            "nextRetryAfter": "corrupt_ts",
        }
    })
    only_rec = list(sanitized_p.values())[0]
    assert only_rec["gatewayFinalityRetries"] == 3
    assert only_rec["gatewayFinalityFirstAt"] == 1700000000
    assert "nextRetryAfter" not in only_rec
    cd.mark_pending_order(sanitized_p, list(sanitized_p.keys())[0], 1, buyer_cs, True, "transient_non_finality")
    reset_rec = list(sanitized_p.values())[0]
    assert "gatewayFinalityRetries" not in reset_rec
    assert "gatewayFinalityFirstAt" not in reset_rec
finally:
    gw_srv.shutdown(); gw_srv.server_close()
    kubo_srv.shutdown(); kubo_srv.server_close()

print("DISP02_LIVE_E2E_OK")
`;
      const res = await new Promise((resolve, reject) => {
        const child = spawn(
          PYTHON_BIN,
          [
            "-c",
            pyLiveScript,
            tmpDir,
            rpcUrl,
            addrFile,
            registry.target,
            dispWallet.privateKey,
            strangerWallet.privateKey,
            rawCid,
            sumCid,
            rawEnc.keyHex,
            sumKeyBuf.toString("hex"),
            buyer.address,
          ],
          {
            cwd: path.resolve("."),
            env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
          }
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => {
          stdout += d.toString("utf8");
        });
        child.stderr.on("data", (d) => {
          stderr += d.toString("utf8");
        });
        child.on("error", reject);
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });
      expect(res.status, `STDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`).to.equal(0);
      expect(res.stdout).to.include("DISP02_LIVE_E2E_OK");
    } finally {
      await new Promise((resolve) => rpcServer.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("CP-3 / DISP-01 & DISP-02: OnDemandSeedVault.reload() performs 0 bulk DEK decryptions at startup, and verify_dataset_artifacts_before_delivery fails closed to pending_orders on getArtifactHashes RPC/ABI/tuple faults while allowing verified legacy records", function () {
    const pyScript = `
import hashlib, io, json, os, tempfile
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import scripts.demo.capsule_dispatcher as cd

with tempfile.TemporaryDirectory() as td:
    vkey = os.urandom(32)
    key_file = os.path.join(td, "dispatcher_vault.key")
    with open(key_file, "w", encoding="utf-8") as kf:
        kf.write(vkey.hex())
    cd.enforce_restrictive_file_acl(key_file, is_directory=False)

    deks = {}
    seeds = []
    for d_id in (1, 2, 3):
        r_dek = os.urandom(32)
        s_dek = os.urandom(32)
        deks[d_id] = (r_dek, s_dek)
        nr, ns = os.urandom(12), os.urandom(12)
        seeds.append({
            "dataId": d_id,
            "encryptedKeyEnvelopeHex": (nr + AESGCM(vkey).encrypt(nr, r_dek, cd.build_vault_envelope_aad(d_id, "raw", 3))).hex(),
            "encryptedSummaryKeyEnvelopeHex": (ns + AESGCM(vkey).encrypt(ns, s_dek, cd.build_vault_envelope_aad(d_id, "summary", 3))).hex(),
        })
    vault_file = os.path.join(td, "dispatcher_seed_vault.json")
    with open(vault_file, "w", encoding="utf-8") as vf:
        json.dump({"vaultVersion": 3, "aadBinding": True, "usageProfile": "demo-seed-only", "seeds": seeds}, vf)

    os.environ["DISPATCHER_VAULT_KEY_FILE"] = key_file
    try:
        # 1. DISP-01: reload() MUST call unwrap_seed_key_envelope_bytes & load_dispatcher_vault_key ZERO times!
        with patch.object(cd, "unwrap_seed_key_envelope_bytes", wraps=cd.unwrap_seed_key_envelope_bytes) as spy_unwrap, \
             patch.object(cd, "load_dispatcher_vault_key", wraps=cd.load_dispatcher_vault_key) as spy_load:
            store = cd.OnDemandSeedVault(vault_file, td)
            assert len(store) == 3
            assert spy_unwrap.call_count == 0, f"reload() bulk-decrypted {spy_unwrap.call_count} DEKs!"
            assert spy_load.call_count == 0, f"reload() loaded master vault key {spy_load.call_count} times at startup!"

            # Checking out ONLY dataset #2 decrypts ONLY dataset #2's raw + summary DEKs (2 calls, NOT 6)
            with store.checkout_ephemeral_keys(2) as (r2, s2):
                assert bytes(r2) == deks[2][0]
                assert bytes(s2) == deks[2][1]
            assert spy_unwrap.call_count == 2
            assert spy_load.call_count == 1
    finally:
        os.environ.pop("DISPATCHER_VAULT_KEY_FILE", None)

# 2. DISP-02: Strict getArtifactHashes verification (missing ABI, RPC failure, malformed tuple, non-legacy zero summaryHash -> ArtifactMetadataUnavailableError; verified legacy raw!=0,sum==0,meta==0 -> PASS!)
raw_dek = os.urandom(32)
sum_dek = os.urandom(32)
nr, ns = os.urandom(12), os.urandom(12)
raw_ct = nr + AESGCM(raw_dek).encrypt(nr, b"##fileformat=VCFv4.2\\nchr12\\t111803962\\trs671\\tG\\tA\\n", None)
sum_ct = ns + AESGCM(sum_dek).encrypt(ns, b"%PDF-1.4 legacy summary", None)
raw_sha_bytes = hashlib.sha256(raw_ct).digest()
sum_sha_bytes = hashlib.sha256(sum_ct).digest()
meta_sha_bytes = hashlib.sha256(b'{"id":"meta"}').digest()
zero_32 = b"\\x00" * 32
CID_RAW = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_SUM = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

def _fake_stream(cid, **kw):
    return io.BytesIO(raw_ct if cid == CID_RAW else sum_ct)

class CallFn:
    def __init__(self, fn): self._fn = fn
    def call(self): return self._fn()

def _run_verify(reg_obj):
    with patch.object(cd, "_open_dispatcher_artifact_stream", side_effect=_fake_stream):
        return cd.verify_dataset_artifacts_before_delivery(
            registry=reg_obj,
            registry_abi=[],
            data_id=1,
            data_fields={"rawCiphertextCid": CID_RAW, "summaryCiphertextCid": CID_SUM, "rawDataHash": raw_sha_bytes},
            data_item=(),
            raw_dek_buf=bytearray(raw_dek),
            summary_dek_buf=bytearray(sum_dek),
            chain_id=31337,
            registry_address="0x" + "aa" * 20,
        )

# 2a. Missing getArtifactHashes ABI -> ArtifactMetadataUnavailableError (NOT ArtifactVerificationError, kept in pending_orders!)
reg_no_abi = type("R", (), {"functions": type("F", (), {})()})()
for label, reg_case in [
    ("missing_abi", reg_no_abi),
    ("rpc_error", type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (_ for _ in ()).throw(ConnectionError("rpc down"))))})()})()),
    ("malformed_2tuple", type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (raw_sha_bytes, sum_sha_bytes)))})()})()),
    ("malformed_bytes32", type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (b"short", zero_32, zero_32)))})()})()),
    ("non_legacy_zero_sum", type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (raw_sha_bytes, zero_32, meta_sha_bytes)))})()})()),
]:
    raised = False
    try:
        _run_verify(reg_case)
    except cd.ArtifactMetadataUnavailableError:
        raised = True
    assert raised, f"Case {label} MUST raise ArtifactMetadataUnavailableError!"

# 2b. Verified legacy record (raw!=0, sum==0, meta==0) -> succeeds cleanly!
reg_legacy = type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (raw_sha_bytes, zero_32, zero_32)))})()})()
out_legacy = _run_verify(reg_legacy)
assert out_legacy["raw"]["sha256"] == raw_sha_bytes.hex()
assert out_legacy["summary"]["sha256"] == sum_sha_bytes.hex()

# 2c. Full 3-artifact record -> verifies BOTH raw & summary hashes strictly (tampered summary rejected!)
reg_modern = type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (raw_sha_bytes, sum_sha_bytes, meta_sha_bytes)))})()})()
out_modern = _run_verify(reg_modern)
assert out_modern["summary"]["sha256"] == sum_sha_bytes.hex()

reg_tampered_sum = type("R", (), {"functions": type("F", (), {"getArtifactHashes": staticmethod(lambda i: CallFn(lambda: (raw_sha_bytes, b"\\xff" * 32, meta_sha_bytes)))})()})()
tampered_caught = False
try:
    _run_verify(reg_tampered_sum)
except cd.ArtifactVerificationError:
    tampered_caught = True
assert tampered_caught, "Tampered summary hash must raise ArtifactVerificationError!"

print("CP3_DISP01_DISP02_OK")
`;
    const res = spawnSync(PYTHON_BIN, ["-c", pyScript], {
      cwd: path.resolve("."),
      encoding: "utf8",
      timeout: 30000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    });
    expect(res.status, `STDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`).to.equal(0);
    expect(res.stdout).to.include("CP3_DISP01_DISP02_OK");
  });
});
