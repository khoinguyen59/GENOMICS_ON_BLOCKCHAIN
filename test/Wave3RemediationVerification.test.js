import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import http from "node:http";
import { execFile, execFileSync, spawn } from "node:child_process";
import { promisify } from "node:util";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const execFileAsync = promisify(execFile);

function resolveGitBash() {
  const candidates = [
    process.env.GIT_BASH_BIN,
    "C:\\Program Files\\Git\\bin\\bash.exe",
    "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
    "/bin/bash",
    "/usr/bin/bash",
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "bash";
}

function runPy(code, envExtra = {}, timeout = 60000) {
  return execFileSync(resolvePythonBin(), ["-c", code], {
    encoding: "utf8",
    timeout,
    env: { ...process.env, ...envExtra },
  });
}

describe("Wave 3 Remediation Verification Suite (F51..F66, F73 Gateway, F83 Shell, R18-08a)", function () {
  this.timeout(180000);

  // =========================================================================
  // 1. F52 [3/3 Medium]: Zero Raw Exception / API-Key Leaks in HTTP 502 & Logs
  // =========================================================================
  it("W3-F52: Sanitizes all gateway HTTP 502 error JSON bodies (zero API keys/tokens/internal hosts) and redacts secrets in logs", function () {
    const pyCode = String.raw`
import hashlib, json, os, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
sys.path.insert(0, os.path.abspath("scripts/demo"))
import ipfs_access_gateway as gw
import capsule_dispatcher as cd

SECRET_ALCHEMY = "SUPER_SECRET_ALCHEMY_KEY_99887766"
SECRET_TOKEN = "SECRET_KUBO_TOKEN_55443322"
SECRET_PASS = "TopSecretBasicPass123"
SECRET_JWT = "eyJhbGciOiJIUzI1NiJ9.SUPERSECRETJWTTOKEN"
SECRET_QUICKNODE = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
LEAKY_URL = f"https://admin:{SECRET_PASS}@eth-sepolia.g.alchemy.com/v2/{SECRET_ALCHEMY}?api_key=RAW_API_KEY_111&token={SECRET_TOKEN}"
QUICKNODE_URL = f"https://my-node.base-sepolia.quiknode.pro/{SECRET_QUICKNODE}/"

# 1. Verify redaction helper in BOTH gateway and dispatcher (incl. QuickNode root-path token + emit_log central redaction)
for mod_name, mod in (("gateway", gw), ("dispatcher", cd)):
    red = mod.redact_sensitive_url_text(f"429 Too Many Requests for url: {LEAKY_URL} fallback={QUICKNODE_URL} Authorization: Bearer {SECRET_JWT}")
    for forbidden in (SECRET_ALCHEMY, SECRET_TOKEN, SECRET_PASS, "RAW_API_KEY_111", SECRET_JWT, SECRET_QUICKNODE):
        assert forbidden not in red, f"{mod_name} redactor leaked secret {forbidden!r}: {red}"
    assert "[REDACTED]" in red and "***:***@" in red, f"Unexpected redaction output: {red}"
    # Preserve legitimate /ipfs/<cid> paths!
    preserved = mod.redact_sensitive_url_text("https://ipfs.genochain.example.com/ipfs/QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
    assert "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG" in preserved

import io, contextlib
buf_log = io.StringIO()
with contextlib.redirect_stdout(buf_log):
    cd.emit_log(True, "warn", "task_error", f"RPC failed for {LEAKY_URL} and {QUICKNODE_URL}", error=f"err {QUICKNODE_URL}")
    cd.emit_log(False, "warn", "task_error", f"Plaintext RPC failed for {LEAKY_URL} and {QUICKNODE_URL}")
emitted_out = buf_log.getvalue()
for forbidden in (SECRET_ALCHEMY, SECRET_TOKEN, SECRET_PASS, SECRET_QUICKNODE):
    assert forbidden not in emitted_out, f"dispatcher emit_log leaked secret {forbidden!r}: {emitted_out}"

CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
OWNER = Account.create()
BUYER = Account.create()
CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_META = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"

def sign_get(acct, cid, data_id, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REG, data_id, cid, acct.address, ts, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
    }

def sign_up(acct, sha, ts, nonce):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REG, sha, acct.address, ts, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha,
    }

class LeakyRpcReg:
    def __init__(self):
        self.mode = "ok"
        self.ds = [{"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_META, "status": 0}]
    def is_connected(self): return True
    def get_all_datasets(self): return list(self.ds)
    def get_genomic_data(self, d):
        if self.mode == "fail_gd":
            raise RuntimeError(f"429 Client Error for url: {LEAKY_URL}")
        return dict(self.ds[0])
    def has_active_access(self, d, b):
        if self.mode == "fail_access":
            raise RuntimeError(f"HTTPSConnectionPool: Max retries exceeded for url: {LEAKY_URL}")
        return True
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
        if self.mode == "fail_elig":
            raise RuntimeError(f"500 Server Error for url: {LEAKY_URL}")
        return True, "ok", False

class LeakyKubo:
    def __init__(self):
        self.mode = "ok"
    def health_check(self): return True
    def open_cid_stream(self, cid):
        if self.mode == "fail_fetch":
            raise RuntimeError(f"ConnectionError http://10.0.42.99:5001/api/v0/cat?token={SECRET_TOKEN}")
        raise FileNotFoundError(f"http://10.0.42.99:5001/api/v0/cat?token={SECRET_TOKEN} not found")
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        stream.read(content_length)
        if self.mode == "fail_add" and only_hash:
            raise RuntimeError(f"Kubo error http://10.0.42.99:5001/api/v0/add?token={SECRET_TOKEN}")
        if self.mode == "fail_pin" and not only_hash:
            raise RuntimeError(f"Kubo pin error http://10.0.42.99:5001/api/v0/pin/add?token={SECRET_TOKEN}")
        return {"cid": CID_PRIV, "size": content_length}

def assert_sanitized_502(req):
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("Expected HTTP 502!")
    except urllib.error.HTTPError as e:
        assert e.code == 502, f"Expected 502, got {e.code}"
        body = e.read().decode("utf-8")
        for forbidden in (SECRET_ALCHEMY, SECRET_TOKEN, SECRET_PASS, "10.0.42.99", "alchemy.com", "RAW_API_KEY_111"):
            assert forbidden not in body, f"HTTP 502 leaked secret/topology {forbidden!r}: {body}"

with tempfile.TemporaryDirectory() as td:
    reg = LeakyRpcReg()
    kubo = LeakyKubo()
    now = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=os.path.join(td, "f52.sqlite"),
        upload_policy="onchain-eligible", now_fn=lambda: now,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 502 #1: get_genomic_data RPC error
        reg.mode = "fail_gd"
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}", headers=sign_get(BUYER, CID_PRIV, 1, now, "f52noncegd000001")))
        # 502 #2: has_active_access RPC error
        reg.mode = "fail_access"
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}", headers=sign_get(BUYER, CID_PRIV, 1, now, "f52nonceacc00001")))
        # 502 #3: Kubo stream fetch error (even on unauth public metadata GET!)
        reg.mode = "ok"
        kubo.mode = "fail_fetch"
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_META}"))
        # 502 #4: upload eligibility RPC error
        reg.mode = "fail_elig"
        kubo.mode = "ok"
        b = b"payload-f52"
        sha = hashlib.sha256(b).hexdigest()
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=b, headers=sign_up(BUYER, sha, now, "f52nonceelig0001"), method="POST"))
        # 502 #5: Kubo add_stream upload error
        reg.mode = "ok"
        kubo.mode = "fail_add"
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=b, headers=sign_up(OWNER, sha, now, "f52nonceadd00001"), method="POST"))
        # 502 #6: Kubo pin error
        kubo.mode = "fail_pin"
        assert_sanitized_502(urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=b, headers=sign_up(OWNER, sha, now, "f52noncepin00001"), method="POST"))
        # 404 sanitized JSON (never leaks internal Kubo URL/token from FileNotFoundError)
        kubo.mode = "ok"
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_META}"), timeout=5)
            raise AssertionError("Expected 404!")
        except urllib.error.HTTPError as e404:
            assert e404.code == 404
            b404 = e404.read().decode("utf-8")
            assert SECRET_TOKEN not in b404 and "10.0.42.99" not in b404, f"HTTP 404 leaked Kubo URL: {b404}"
    finally:
        srv.shutdown()
        srv.server_close()

print("W3_F52_OK")
`;
    expect(runPy(pyCode)).to.include("W3_F52_OK");
  });

  // =========================================================================
  // 2. F73 (Gateway): Owner Download on Paused (200) vs Buyer (403) vs Revoked (403)
  // =========================================================================
  it("W3-F73: Gateway permits authenticated live nftOwner to download own Paused dataset (200), while blocking buyers on Paused (403), unauth metadata on Paused (401), and everyone on Revoked (403)", function () {
    const pyCode = String.raw`
import os, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
OWNER = Account.create()
BUYER = Account.create()
ATTACKER = Account.create()
CID_RAW = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_META = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"

def sign_get(acct, cid, data_id, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REG, data_id, cid, acct.address, ts, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
    }

class PauseReg:
    def __init__(self):
        self.status = 1  # Paused
        self.datasets = [
            {"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_RAW, "summaryCid": "", "metadataCid": CID_META, "status": 1},
            {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "rawCid": CID_RAW, "summaryCid": "", "metadataCid": CID_META, "status": 1},
        ]
    def is_connected(self): return True
    def get_all_datasets(self):
        self.datasets[0]["status"] = self.status
        return list(self.datasets)
    def get_genomic_data(self, d):
        self.datasets[0]["status"] = self.status
        for item in self.datasets:
            if item["dataId"] == int(d):
                return dict(item)
        raise KeyError("DataNotFound")
    def has_active_access(self, d, b):
        return b.lower() == BUYER.address.lower()

class MemKubo:
    def health_check(self): return True
    def cat_cid(self, cid): return b"CIPHERTEXT_PAUSED_OK"

with tempfile.TemporaryDirectory() as td:
    reg = PauseReg()
    now = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=reg, kubo_adapter=MemKubo(), state_db_path=os.path.join(td, "f73.sqlite"),
        now_fn=lambda: now,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 1. Owner downloads own Paused (status==1) rawCid & metadataCid -> 200 OK
        for idx, c in enumerate((CID_RAW, CID_META)):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{c}", headers=sign_get(OWNER, c, 1, now, f"f73ownerpaused000{idx}"))
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.status == 200 and r.read() == b"CIPHERTEXT_PAUSED_OK"
                assert r.headers.get("X-GenoChain-Access-Role") == "owner"

        # 2. Licensed buyer on Paused dataset -> strictly 403!
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_RAW}", headers=sign_get(BUYER, CID_RAW, 1, now, "f73buyerpaused0001")), timeout=5)
            raise AssertionError("Buyer should NOT download Paused dataset!")
        except urllib.error.HTTPError as e:
            assert e.code == 403, f"Expected 403 for buyer on Paused, got {e.code}"

        # 3. Unauth GET metadataCid on Paused dataset -> strictly 401!
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_META}"), timeout=5)
            raise AssertionError("Unauth GET on Paused metadata should fail 401!")
        except urllib.error.HTTPError as e:
            assert e.code == 401, f"Expected 401 for unauth Paused metadata, got {e.code}"

        # 4. Cross-owner attacker aliasing victim's CID on their own Paused dataset #2 -> strictly 403!
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_RAW}", headers=sign_get(ATTACKER, CID_RAW, 2, now, "f73atkpaused00001")), timeout=5)
            raise AssertionError("Attacker aliasing victim CID on Paused dummy dataset must be 403!")
        except urllib.error.HTTPError as e:
            assert e.code == 403, f"Expected 403 on cross-owner Paused alias, got {e.code}"

        # 5. Owner on Revoked (status==2) dataset -> strictly 403!
        reg.status = 2
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/ipfs/{CID_RAW}", headers=sign_get(OWNER, CID_RAW, 1, now, "f73ownerrevoked001")), timeout=5)
            raise AssertionError("Owner must NOT download Revoked dataset!")
        except urllib.error.HTTPError as e:
            assert e.code == 403, f"Expected 403 for owner on Revoked, got {e.code}"
    finally:
        srv.shutdown()
        srv.server_close()

print("W3_F73_OK")
`;
    expect(runPy(pyCode)).to.include("W3_F73_OK");
  });

  // =========================================================================
  // 3. F51: Per-IP Upload Sybil Quota + Kubo 300s Stream Timeout + Runbook
  // =========================================================================
  it("W3-F51: Per-IP upload byte/count quota blocks 5-EOA Sybil bursts from exhausting global budget, aligns Kubo stream timeout to 300s, and reconciles WireGuard HA runbook", function () {
    const pyCode = String.raw`
import hashlib, os, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

# 1. KuboHttpAdapter stream_timeout_sec aligned to Caddy 300s
ka = gw.KuboHttpAdapter("http://127.0.0.1:5001")
assert ka.stream_timeout_sec == 300.0, f"Expected 300.0s Kubo stream timeout, got {ka.stream_timeout_sec}"

CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
SYBILS = [Account.create() for _ in range(5)]
HONEST = Account.create()

def sign_up(acct, sha, ts, nonce, xff):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REG, sha, acct.address, ts, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha,
        "X-Forwarded-For": xff,
    }

class EligReg:
    def is_connected(self): return True
    def get_all_datasets(self): return []
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
        return True, "geno_balance", False

class OkKubo:
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        d = hashlib.sha256(data).digest()
        import base64
        cid = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + d).decode("ascii").rstrip("=").lower()
        return {"cid": cid, "size": len(data)}

with tempfile.TemporaryDirectory() as td:
    now = int(time.time())
    # Per-wallet = 2048 B, Per-IP = 2048 B, Global = 10240 B (exact 1:1:5 ratio matching 2 GiB / 2 GiB / 10 GiB)
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=EligReg(), kubo_adapter=OkKubo(), state_db_path=os.path.join(td, "f51.sqlite"),
        upload_policy="onchain-eligible", trusted_proxy_cidrs="127.0.0.1/32",
        max_upload_bytes_per_hour=2048, max_upload_bytes_per_ip_per_hour=2048,
        max_global_upload_bytes_per_hour=10240, max_uploads_per_ip_per_hour=20,
        now_fn=lambda: now,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Sybil EOAs #0 and #1 from SAME IP upload 1024 B each = 2048 B (hits per-IP cap!)
        for i in range(2):
            body = bytes([65 + i]) * 1024
            sha = hashlib.sha256(body).hexdigest()
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=body, headers=sign_up(SYBILS[i], sha, now, f"f51sybilok000000{i}", "203.0.113.55"), method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.status == 200

        # Sybil EOAs #2, #3, #4 from SAME IP MUST be rejected 429 (cannot starve 10240 B global cap!)
        for i in range(2, 5):
            body = bytes([65 + i]) * 1024
            sha = hashlib.sha256(body).hexdigest()
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=body, headers=sign_up(SYBILS[i], sha, now, f"f51sybilblk00000{i}", "203.0.113.55"), method="POST")
            try:
                urllib.request.urlopen(req, timeout=5)
                raise AssertionError(f"Sybil EOA #{i} bypassed per-IP byte quota!")
            except urllib.error.HTTPError as e:
                assert e.code == 429 and "Per-IP" in e.read().decode("utf-8"), f"Expected 429 Per-IP quota error, got {e.code}"

        # Honest donor from DIFFERENT IP STILL succeeds 200 (global budget preserved!)
        hbody = b"H" * 1024
        hsha = hashlib.sha256(hbody).hexdigest()
        hreq = urllib.request.Request(f"http://127.0.0.1:{port}/api/v0/upload", data=hbody, headers=sign_up(HONEST, hsha, now, "f51honestok00001", "198.51.100.88"), method="POST")
        with urllib.request.urlopen(hreq, timeout=5) as r:
            assert r.status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    # Verify pre-Wave-3 SQLite DB (upload_quota_events without client_ip column) migrates cleanly!
    import sqlite3
    legacy_db = os.path.join(td, "legacy_pre_w3.sqlite")
    con = sqlite3.connect(legacy_db)
    con.execute("CREATE TABLE upload_quota_events (id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT NOT NULL, size_bytes INTEGER NOT NULL, ts INTEGER NOT NULL)")
    con.execute("INSERT INTO upload_quota_events(address, size_bytes, ts) VALUES('0xabc', 100, ?)", (now,))
    con.commit()
    con.close()
    lim_mig = gw.UploadRateLimiter(db_path=legacy_db, max_uploads_per_ip_per_hour=5, max_bytes_per_ip_per_hour=4096)
    ok_mig, _, tok_mig = lim_mig.reserve("0xdef", 512, now, client_ip="203.0.113.9")
    assert ok_mig and tok_mig
    assert lim_mig.commit(tok_mig, 512, now, fallback_client_ip="203.0.113.9") is True
    lim_mig.close()

print("W3_F51_OK")
`;
    expect(runPy(pyCode)).to.include("W3_F51_OK");

    const runbook = fs.readFileSync(path.resolve("deploy/DEPLOYMENT_RUNBOOK.md"), "utf8");
    expect(runbook).to.include("Routing.Type=none");
    expect(runbook).to.include("internal: true");
    expect(runbook).to.include("incompatible with the default air-gapped Compose file");
  });

  // =========================================================================
  // 4. F53 + F54 + F56: force_authoritative Non-Staleness, DEPLOYED_BLOCK=0 Guard,
  //    DAG-PB Child Leaf _private_mhs + Codec Parity, GDPR Reconciler RPC Isolation
  // =========================================================================
  it("W3-F53-F54-F56: Closes force_authoritative stale coalescing, DEPLOYED_BLOCK=0 genesis scan, DAG-PB child leaf aliasing + raw/dag-pb codec dump, and GDPR reconciler uncaught RPC aborts", function () {
    const pyCode = String.raw`
import base64, hashlib, http.server, json, os, socketserver, sys, tempfile, threading, time
from eth_account import Account

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

OWNER = Account.create()
ATTACKER = Account.create()
BUYER = Account.create()

def make_cidv1(payload_bytes, codec=0x70):
    d = hashlib.sha256(payload_bytes).digest()
    return "b" + base64.b32encode(bytes([0x01, codec, 0x12, 0x20]) + d).decode("ascii").rstrip("=").lower()

CID_ROOT_DAGPB = make_cidv1(b"f54-root-dagpb-node", 0x70)
CID_ROOT_RAW = make_cidv1(b"f54-root-dagpb-node", 0x55)  # Same multihash, wrong codec (raw)
CID_LEAF_1 = make_cidv1(b"f54-child-leaf-chunk-1", 0x55)
CID_LEAF_2 = make_cidv1(b"f54-child-leaf-chunk-2", 0x55)
CID_META = make_cidv1(b"f54-honest-metadata-json", 0x70)

# --- PART A: F53 force_authoritative=True coalescing onto older in-flight scan MUST run fresh scan ---
scan1_entered = threading.Event()
scan1_release = threading.Event()
class StaleRaceReg:
    def __init__(self):
        self.calls = 0
        self.status = 0
    def get_all_datasets(self):
        self.calls += 1
        c = self.calls
        snap_status = self.status
        if c == 1:
            scan1_entered.set()
            scan1_release.wait(timeout=5.0)
        return [{"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_ROOT_DAGPB, "summaryCid": "", "metadataCid": CID_META, "status": snap_status}]

race_reg = StaleRaceReg()
idx_f53 = gw.PublicMetadataCatalogIndex(race_reg, refresh_ttl_sec=60.0, min_forced_refresh_sec=0.5)
t1 = threading.Thread(target=lambda: idx_f53._run_refresh_if_needed(force_unseen=True))
t1.start()
assert scan1_entered.wait(timeout=3.0), "Scan #1 did not start"
# Mutate on-chain dataset to Revoked (status=2) while Scan #1 is still in flight with pre-mutation status=0!
race_reg.status = 2
auth_done = threading.Event()
def _auth_caller():
    idx_f53._run_refresh_if_needed(force_authoritative=True)
    auth_done.set()
t2 = threading.Thread(target=_auth_caller)
t2.start()
time.sleep(0.08)
scan1_release.set()
t1.join(timeout=5.0)
t2.join(timeout=5.0)
assert auth_done.is_set(), "force_authoritative caller hung!"
assert race_reg.calls == 2, f"force_authoritative returned stale scan #1 without running fresh scan #2! calls={race_reg.calls}"
assert idx_f53.is_public_active_metadata_cid(CID_META) is False, "Stale status=0 persisted after force_authoritative!"

# --- PART A2: F53 sibling race: get_first_registrant_info(..., allow_authoritative_refresh=True) racing scan #1 ---
sib_entered = threading.Event()
sib_release = threading.Event()
NEW_CID_SIB = make_cidv1(b"f53-newly-registered-sibling", 0x70)
NEW_MH_SIB = gw.extract_canonical_multihash(NEW_CID_SIB)
class SibRaceReg:
    def __init__(self):
        self.calls = 0
        self.registered = False
    def get_all_datasets(self):
        self.calls += 1
        snap = self.registered
        if self.calls == 1:
            sib_entered.set()
            sib_release.wait(timeout=5.0)
        if not snap:
            return []
        return [{"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": NEW_CID_SIB, "summaryCid": "", "metadataCid": CID_META, "status": 0}]

sib_reg = SibRaceReg()
idx_sib = gw.PublicMetadataCatalogIndex(sib_reg, refresh_ttl_sec=60.0, min_forced_refresh_sec=0.5)
ts1 = threading.Thread(target=lambda: idx_sib._run_refresh_if_needed(force_unseen=False))
ts1.start()
assert sib_entered.wait(timeout=3.0)
sib_reg.registered = True
sib_result = [None]
def _sib_auth():
    sib_result[0] = idx_sib.get_first_registrant_info(NEW_MH_SIB, allow_authoritative_refresh=True)
ts2 = threading.Thread(target=_sib_auth)
ts2.start()
time.sleep(0.08)
sib_release.set()
ts1.join(timeout=5.0)
ts2.join(timeout=5.0)
assert sib_reg.calls == 2, f"F53 sibling FAIL: get_first_registrant_info skipped force_authoritative! calls={sib_reg.calls}"
assert sib_result[0] is not None and sib_result[0][0] == 1, f"F53 sibling FAIL: returned stale None: {sib_result[0]}"

# --- PART B: F54 Kubo /api/v0/refs (offline=true, NDJSON Err non-poisoning, DAG-PB child leaves blocked & cached) ---
refs_hits = [0]
refs_mode = ["missing"]  # First refresh returns Kubo HTTP 200 NDJSON {"Err": "block was not found locally (offline)"}!
refs_paths = []
class MockRefsHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a): pass
    def do_POST(self):
        if self.path.startswith("/api/v0/refs"):
            refs_hits[0] += 1
            refs_paths.append(self.path)
            if refs_mode[0] == "missing":
                ndjson = json.dumps({"Ref": "", "Err": "block was not found locally (offline): ipld: could not find"}) + "\n"
            else:
                ndjson = "\n".join([
                    json.dumps({"Ref": CID_LEAF_1, "Err": ""}),
                    json.dumps({"Ref": CID_LEAF_2, "Err": ""}),
                ]) + "\n"
            b = ndjson.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        else:
            self.send_response(404); self.end_headers()

refs_srv = socketserver.TCPServer(("127.0.0.1", 0), MockRefsHandler)
refs_port = refs_srv.server_address[1]
threading.Thread(target=refs_srv.serve_forever, daemon=True).start()
try:
    kubo_refs = gw.KuboHttpAdapter(f"http://127.0.0.1:{refs_port}", offline=True)
    # 1. Verify Kubo NDJSON {"Err": "not found"} raises FileNotFoundError and passes offline=true!
    miss_raised = False
    try:
        kubo_refs.list_dag_refs(CID_ROOT_DAGPB)
    except FileNotFoundError:
        miss_raised = True
    assert miss_raised, "F54 FAIL: Kubo NDJSON Err was silently ignored instead of raising FileNotFoundError!"
    assert any("offline=true" in p for p in refs_paths), f"F54 FAIL: list_dag_refs omitted offline=true: {refs_paths}"

    class DagReg:
        def get_all_datasets(self):
            return [
                {"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_ROOT_DAGPB, "summaryCid": "", "metadataCid": CID_META, "status": 0},
                # Attacker registers victim's child leaf CID_LEAF_1 as a fake Active metadataCid!
                {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "rawCid": make_cidv1(b"atk-raw", 0x55), "summaryCid": "", "metadataCid": CID_LEAF_1, "status": 0},
            ]
        def get_genomic_data(self, d):
            for ds in self.get_all_datasets():
                if ds["dataId"] == int(d): return ds
            raise KeyError("DataNotFound")
        def has_active_access(self, d, b): return True
    dag_reg = DagReg()
    idx_f54 = gw.PublicMetadataCatalogIndex(dag_reg, kubo_adapter=kubo_refs, dag_refs_missing_ttl_sec=30.0)
    # Refresh #1 while block is NOT yet pinned in Kubo -> must NOT permanently poison _dag_child_mhs_cache!
    idx_f54.refresh_now()
    # Now block is pinned & upload commit invalidates negative missing cache -> Refresh #2 indexes leaves!
    refs_mode[0] = "ok"
    idx_f54.invalidate_dag_refs_cache(gw.extract_canonical_multihash(CID_ROOT_DAGPB))
    idx_f54.refresh_now()
    assert idx_f54.is_public_active_metadata_cid(CID_META) is True
    assert idx_f54.is_public_active_metadata_cid(CID_LEAF_1) is False, "F54 FAIL: DAG-PB child leaf served unauth via fake metadataCid!"
    assert idx_f54.is_public_active_metadata_cid(CID_LEAF_2) is False
    hits_after_pin = refs_hits[0]
    idx_f54.refresh_now()
    assert refs_hits[0] == hits_after_pin, "F54 DAG refs cache missed on subsequent refresh!"

    # Codec parity in authorize_cid_access: dag-pb root matches dag-pb (200), rejects raw 0x55 reinterpretation (403)!
    ok_dag, st_dag, _ = gw.authorize_cid_access(dag_reg, 1, CID_ROOT_DAGPB, BUYER.address, catalog_index=idx_f54)
    assert ok_dag and st_dag == 200
    ok_raw, st_raw, _ = gw.authorize_cid_access(dag_reg, 1, CID_ROOT_RAW, BUYER.address, catalog_index=idx_f54)
    assert (not ok_raw) and st_raw == 403, f"F54 FAIL: raw 0x55 alias of dag-pb root allowed! ({ok_raw}, {st_raw})"
finally:
    refs_srv.shutdown()
    refs_srv.server_close()

# --- PART C: F53 DEPLOYED_BLOCK=0 lookback bound + F56 GdprErasureReconciler uncaught RPC catch ---
with tempfile.TemporaryDirectory() as td:
    for fail_mode in ("fail_all_datasets", "fail_artifact_hashes", "fail_phase1"):
        gc_called = [0]
        class FaultyGdprReg:
            def get_block_number(self):
                if fail_mode == "fail_phase1":
                    raise RuntimeError("transient phase1 RPC error")
                return 25_000_000
            def get_status_updated_events(self, f_blk, t_blk):
                assert f_blk == 24_995_000, f"F53 FAIL: expected bounded scan_from 24995000, got {f_blk}"
                return [{"dataId": 1, "newStatus": 2, "blockNumber": 24_999_999}]
            def get_genomic_data(self, d):
                return {"dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address, "rawCid": CID_ROOT_DAGPB, "summaryCid": "", "metadataCid": CID_META, "status": 2, "rawDataHash": "0x" + "11" * 32}
            def get_all_datasets(self):
                if fail_mode == "fail_all_datasets":
                    raise RuntimeError("transient get_all_datasets RPC error")
                return [self.get_genomic_data(1)]
            def get_artifact_hashes(self, d):
                if fail_mode == "fail_artifact_hashes":
                    raise RuntimeError("transient get_artifact_hashes RPC error")
                return ("11" * 32, "22" * 32, "33" * 32)
        class TrackGcKubo:
            def list_recursive_pins(self): return []
            def unpin_cid(self, c): return True
            def run_gc(self):
                gc_called[0] += 1
                return True
        rec = gw.GdprErasureReconciler(
            FaultyGdprReg(), TrackGcKubo(), start_block=0,
            db_path=os.path.join(td, f"f56_{fail_mode}.sqlite"),
            max_initial_lookback_blocks=5000,
        )
        rec.mark_gc_pending()
        res = rec.reconcile_once()
        assert gc_called[0] == 1, f"F56 FAIL ({fail_mode}): run_gc() aborted instead of running! res={res}"
        assert 1 not in rec.erased_data_ids, f"F56 FAIL ({fail_mode}): dataset marked erased despite RPC failure!"
        rec.close()

print("W3_F53_F54_F56_OK")
`;
    expect(runPy(pyCode)).to.include("W3_F53_F54_F56_OK");
  });

  // =========================================================================
  // 5. F58 & F59: Dispatcher summaryKeyHex, RPC Error Distinction, opted_out Eviction,
  //    KMS AWS_KMS_KEY_ID Pinning, AES-GCM AAD Cross-Dataset Swap Rejection, st_ino & --private-key Warning
  // =========================================================================
  it("W3-F58-F59: Enforces dispatcher summaryKeyHex validation, RPC-vs-not-delivered distinction, opted_out eviction, KMS key/context pinning, AES-GCM AAD cross-dataset swap rejection, st_ino, and --private-key warning", function () {
    // Encrypt a real v3 AAD-bound envelope using Node's exact deploy.js logic to prove cross-language Node <-> Python parity!
    const vaultKey = crypto.randomBytes(32);
    const rawKey1 = crypto.randomBytes(32);
    const sumKey1 = crypto.randomBytes(32);
    const wrapNodeV3 = (keyBuf, dataId, role) => {
      const nonce = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", vaultKey, nonce);
      cipher.setAAD(Buffer.from(`GENOCHAIN_SEED_VAULT_AAD_V3|dataId=${dataId}|role=${role}|vaultVersion=3`, "utf8"));
      return Buffer.concat([nonce, cipher.update(keyBuf), cipher.final(), cipher.getAuthTag()]).toString("hex");
    };
    const envRaw1 = wrapNodeV3(rawKey1, 1, "raw");
    const envSum1 = wrapNodeV3(sumKey1, 1, "summary");

    const pyCode = String.raw`
import base64, json, os, subprocess, sys, tempfile
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidTag

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

VAULT_KEY_HEX = os.environ["TEST_VAULT_KEY_HEX"]
RAW_KEY_1_HEX = os.environ["TEST_RAW_KEY_1_HEX"]
SUM_KEY_1_HEX = os.environ["TEST_SUM_KEY_1_HEX"]
ENV_RAW_1 = os.environ["TEST_ENV_RAW_1"]
ENV_SUM_1 = os.environ["TEST_ENV_SUM_1"]

# 1. F58: package_rsa_capsule rejects malformed summaryKeyHex explicitly instead of silently dropping
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
for bad_sum in ("deadbeef", "0x1234", "zz" * 32, "aa" * 31, "aa" * 33):
    raised = False
    try:
        cd.package_rsa_capsule(RAW_KEY_1_HEX, pub_pem, "0x" + "22" * 20, "0x" + "11" * 20, summary_key_hex=bad_sum)
    except ValueError:
        raised = True
    assert raised, f"F58 FAIL: malformed summary_key_hex={bad_sum!r} was silently dropped!"

# Valid 64-hex summaryKeyHex succeeds and includes summaryKeyCipher
cap_ok = json.loads(cd.package_rsa_capsule(RAW_KEY_1_HEX, pub_pem, "0x" + "22" * 20, "0x" + "11" * 20, summary_key_hex=SUM_KEY_1_HEX))
assert "summaryKeyCipher" in cap_ok and len(cap_ok["summaryKeyCipher"]) >= 512

# 2. F58: check_delivered_same_key_status distinguishes transient RPC error from not_delivered
orig_fetch = cd.fetch_researcher_pubkey_safe
try:
    cp_disp = {"1:0x" + "22" * 20: {"pubkeyHash": cd.compute_pubkey_hash(pub_pem)}}
    cd.fetch_researcher_pubkey_safe = lambda w3, reg, b: (_ for _ in ()).throw(ConnectionError("RPC 503 timeout"))
    assert cd.check_delivered_same_key_status(None, None, cp_disp, "1:0x" + "22" * 20, "0x" + "22" * 20) == "rpc_error"
    cd.fetch_researcher_pubkey_safe = lambda w3, reg, b: (_ for _ in ()).throw(cd.InvalidUtf8PubkeyError(b"\xff\xff"))
    assert cd.check_delivered_same_key_status(None, None, cp_disp, "1:0x" + "22" * 20, "0x" + "22" * 20) == "not_delivered"
    cd.fetch_researcher_pubkey_safe = lambda w3, reg, b: pub_pem
    assert cd.check_delivered_same_key_status(None, None, cp_disp, "1:0x" + "22" * 20, "0x" + "22" * 20) == "delivered"
finally:
    cd.fetch_researcher_pubkey_safe = orig_fetch

# 3. F59: Cross-language Node deploy.js v3 AAD vault -> Python load_vault_keys passes for dataId=1, REJECTS cross-dataset swap to dataId=2 & role swap!
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, "dispatcher_vault.key"), "w", encoding="utf-8") as kf:
        kf.write(VAULT_KEY_HEX)
    v_ok = os.path.join(td, "vault_v3_ok.json")
    with open(v_ok, "w", encoding="utf-8") as f:
        json.dump({
            "vaultVersion": 3, "aadBinding": "GENOCHAIN_SEED_VAULT_AAD_V3",
            "vaultKdf": {"mode": "keyfile", "algorithm": "raw-256"},
            "seeds": [{"dataId": 1, "encryptedKeyEnvelopeHex": ENV_RAW_1, "encryptedSummaryKeyEnvelopeHex": ENV_SUM_1}],
        }, f)
    sk, ssk = cd.load_vault_keys(v_ok, os.getcwd())
    assert sk[1] == RAW_KEY_1_HEX and ssk[1] == SUM_KEY_1_HEX

    # Swap Dataset #1's envelope into Dataset #2 -> MUST raise InvalidTag!
    v_swap = os.path.join(td, "vault_v3_swap.json")
    with open(v_swap, "w", encoding="utf-8") as f:
        json.dump({
            "vaultVersion": 3, "aadBinding": "GENOCHAIN_SEED_VAULT_AAD_V3",
            "vaultKdf": {"mode": "keyfile", "algorithm": "raw-256"},
            "seeds": [{"dataId": 2, "encryptedKeyEnvelopeHex": ENV_RAW_1}],
        }, f)
    swap_failed = False
    try:
        cd.load_vault_keys(v_swap, os.getcwd())
    except InvalidTag:
        swap_failed = True
    assert swap_failed, "F59 FAIL: Cross-dataset envelope swap was NOT rejected by AES-GCM AAD!"

    # Swap raw envelope into summary field -> MUST raise InvalidTag!
    role_failed = False
    try:
        cd.unwrap_seed_key_envelope(ENV_RAW_1, bytes.fromhex(VAULT_KEY_HEX), data_id=1, key_role="summary", vault_version=3)
    except InvalidTag:
        role_failed = True
    assert role_failed, "F59 FAIL: Cross-role envelope swap was NOT rejected by AES-GCM AAD!"

    # 4. F59: get_vault_file_stat_sig includes st_ino (3-tuple)
    sig1 = cd.get_vault_file_stat_sig(v_ok)
    assert isinstance(sig1, tuple) and len(sig1) == 3 and sig1[2] == os.stat(v_ok).st_ino

# 5. F59: KMS envelope encryption enforces trusted AWS_KMS_KEY_ID precedence, non-empty EncryptionContext & dataId AAD
class MockKms:
    def __init__(self):
        self.dek = os.urandom(32)
        self.last_decrypt = None
    def generate_data_key(self, KeyId, KeySpec, EncryptionContext):
        return {"Plaintext": self.dek, "CiphertextBlob": b"enc-dek-" + KeyId.encode()}
    def decrypt(self, CiphertextBlob, EncryptionContext, KeyId):
        self.last_decrypt = {"KeyId": KeyId, "EncryptionContext": dict(EncryptionContext)}
        return {"Plaintext": self.dek}

kms = MockKms()
TRUSTED_KEY = "arn:aws:kms:ap-southeast-1:111122223333:key/trusted-key-id"
env_kms = cd.kms_encrypt_seed_key(RAW_KEY_1_HEX, kms_key_id=TRUSTED_KEY, kms_client=kms, data_id=7, key_role="raw")
assert env_kms["mode"] == "aws-kms-envelope-v2" and env_kms["aadBound"] is True

os.environ["AWS_KMS_KEY_ID"] = TRUSTED_KEY
try:
    # Legitimate decrypt succeeds & passes trusted KeyId + EncryptionContext
    dec_ok = cd.kms_decrypt_seed_key(env_kms, kms_client=kms, expected_data_id=7, key_role="raw")
    assert dec_ok == RAW_KEY_1_HEX
    assert kms.last_decrypt["KeyId"] == TRUSTED_KEY
    assert kms.last_decrypt["EncryptionContext"]["dataId"] == "7"

    # Untrusted JSON kmsKeyId != AWS_KMS_KEY_ID -> MUST fail closed!
    tampered_key = dict(env_kms, kmsKeyId="arn:aws:kms:us-east-1:999999999999:key/attacker-key")
    key_mismatch_rejected = False
    try:
        cd.kms_decrypt_seed_key(tampered_key, kms_client=kms, expected_data_id=7, key_role="raw")
    except ValueError:
        key_mismatch_rejected = True
    assert key_mismatch_rejected, "F59 FAIL: Untrusted envelope kmsKeyId overrode AWS_KMS_KEY_ID!"

    # Empty EncryptionContext -> MUST fail closed!
    no_ctx = dict(env_kms, encryptionContext={})
    empty_ctx_rejected = False
    try:
        cd.kms_decrypt_seed_key(no_ctx, kms_client=kms, expected_data_id=7, key_role="raw")
    except ValueError:
        empty_ctx_rejected = True
    assert empty_ctx_rejected, "F59 FAIL: Empty EncryptionContext was accepted!"

    # Cross-dataset KMS envelope swap (dataId 7 -> 8) -> MUST fail closed!
    kms_swap_rejected = False
    try:
        cd.kms_decrypt_seed_key(env_kms, kms_client=kms, expected_data_id=8, key_role="raw")
    except (ValueError, InvalidTag):
        kms_swap_rejected = True
    assert kms_swap_rejected, "F59 FAIL: Cross-dataset KMS envelope swap succeeded!"
finally:
    os.environ.pop("AWS_KMS_KEY_ID", None)

# 6. F59: --private-key CLI flag logs explicit deprecation warning
r_dep = subprocess.run(
    [sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"), "--private-key", "0x" + "11" * 32, "--rpc-url", "http://127.0.0.1:1", "--rpc-connect-retries", "1"],
    capture_output=True, text=True, timeout=15,
)
assert "DEPRECATED: --private-key" in r_dep.stdout, f"Missing --private-key deprecation warning: {r_dep.stdout}"

# 7. F58: Live cycle proves non-escrow opted_out order (with data_id IN seed_keys) is evicted from pendingOrders,
#    while unfulfilled opted_out escrow remains tracked (R18-06q symmetry)
import http.server, socketserver, threading, time
from web3 import Web3
from eth_account import Account
from eth_abi import encode as abi_encode

WORKER_ACCT = Account.create()
OWNER_ADDR = "0x1111111111111111111111111111111111111111"
REG_ADDR = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
NFT_ADDR = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
BUYER_NON_ESCROW = "0x2222222222222222222222222222222222222222"
BUYER_UNFULFILLED_ESC = "0x3333333333333333333333333333333333333333"
BUYER_FULFILLED_ESC = "0x4444444444444444444444444444444444444444"
SEL_CAPSULE_DISP = Web3.keccak(text="capsuleDispatcher()")[:4].hex()
SEL_GENOMIC_NFT = Web3.keccak(text="genomicNFT()")[:4].hex()
SEL_OWNER_OF = Web3.keccak(text="ownerOf(uint256)")[:4].hex()
SEL_GET_DATA = Web3.keccak(text="getGenomicData(uint256)")[:4].hex()
SEL_ESCROW = Web3.keccak(text="escrowDeposits(uint256,address)")[:4].hex()
SEL_ESC_DISP = Web3.keccak(text="escrowDisputed(uint256,address)")[:4].hex()
SEL_LOCK_DL = Web3.keccak(text="getEscrowLockDeadline(uint256,address)")[:4].hex()
SEL_HAS_ACCESS = Web3.keccak(text="hasActiveAccess(uint256,address)")[:4].hex()
SEL_IS_WORKER = Web3.keccak(text="isAuthorizedWorker(uint256,address)")[:4].hex()
SEL_DISP_DIS = Web3.keccak(text="dispatcherDisabled(uint256)")[:4].hex()
NOW_CHAIN_TS = int(time.time())

class OptOutRpcHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(n).decode("utf-8"))
        m = req.get("method")
        p = req.get("params") or []
        if m == "eth_chainId":
            res = hex(31337)
        elif m == "net_version":
            res = "31337"
        elif m == "eth_getCode":
            res = "0x60806040"
        elif m == "eth_blockNumber":
            res = hex(25)
        elif m == "eth_getBlockByNumber":
            res = {
                "number": hex(25), "hash": "0x" + "19" * 32, "parentHash": "0x" + "18" * 32,
                "timestamp": hex(NOW_CHAIN_TS), "baseFeePerGas": hex(1_000_000_000),
                "gasLimit": hex(30_000_000), "gasUsed": "0x0", "transactions": [], "uncles": [],
            }
        elif m == "eth_getLogs":
            res = []
        elif m == "eth_getTransactionCount":
            res = "0x0"
        elif m == "eth_call":
            tx = p[0]
            data_hex = (tx.get("data") or tx.get("input") or "0x")[2:].lower()
            sel = data_hex[:8]
            if sel == SEL_CAPSULE_DISP:
                res = "0x" + abi_encode(["address"], [WORKER_ACCT.address]).hex()
            elif sel == SEL_GENOMIC_NFT:
                res = "0x" + abi_encode(["address"], [NFT_ADDR]).hex()
            elif sel == SEL_OWNER_OF:
                res = "0x" + abi_encode(["address"], [OWNER_ADDR]).hex()
            elif sel == SEL_GET_DATA:
                res = "0x" + abi_encode(
                    ["(uint256,uint256,address,bytes32,string,string,string,uint256,uint256,uint8,uint256,uint256)"],
                    [(1, 1, OWNER_ADDR, b"\x01" * 32, "QmRaw", "QmSum", "QmMeta", 100, 86400, 0, 0, NOW_CHAIN_TS - 100)],
                ).hex()
            elif sel == SEL_ESCROW:
                buyer_arg = ("0x" + data_hex[-40:]).lower()
                if buyer_arg == BUYER_UNFULFILLED_ESC.lower():
                    res = "0x" + abi_encode(
                        ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                        [BUYER_UNFULFILLED_ESC, False, False, False, OWNER_ADDR, 100, NOW_CHAIN_TS - 60, 86400],
                    ).hex()
                elif buyer_arg == BUYER_FULFILLED_ESC.lower():
                    res = "0x" + abi_encode(
                        ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                        [BUYER_FULFILLED_ESC, False, False, True, OWNER_ADDR, 100, NOW_CHAIN_TS - 60, 86400],
                    ).hex()
                else:
                    res = "0x" + abi_encode(
                        ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                        [OWNER_ADDR, False, False, False, OWNER_ADDR, 0, 0, 0],
                    ).hex()
            elif sel == SEL_LOCK_DL:
                res = "0x" + abi_encode(["uint256"], [NOW_CHAIN_TS + 86400]).hex()
            elif sel == SEL_ESC_DISP:
                res = "0x" + abi_encode(["bool"], [False]).hex()
            elif sel == SEL_HAS_ACCESS:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_IS_WORKER:
                res = "0x" + abi_encode(["bool"], [False]).hex()
            elif sel == SEL_DISP_DIS:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            else:
                res = "0x" + ("00" * 32)
        else:
            res = None
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": res}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class ReuseRpc(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

rpc_srv = ReuseRpc(("127.0.0.1", 0), OptOutRpcHandler)
rpc_port = rpc_srv.server_address[1]
threading.Thread(target=rpc_srv.serve_forever, daemon=True).start()
try:
    with tempfile.TemporaryDirectory() as td_oo:
        with open(os.path.join(td_oo, "dispatcher_vault.key"), "w", encoding="utf-8") as kf:
            kf.write(VAULT_KEY_HEX)
        vp = os.path.join(td_oo, "vault.json")
        with open(vp, "w", encoding="utf-8") as vf:
            json.dump({
                "vaultVersion": 3, "aadBinding": "GENOCHAIN_SEED_VAULT_AAD_V3",
                "vaultKdf": {"mode": "keyfile", "algorithm": "raw-256"},
                "seeds": [{"dataId": 1, "encryptedKeyEnvelopeHex": ENV_RAW_1}],
            }, vf)
        cp_path = os.path.join(td_oo, "ckpt.json")
        k_non_esc = f"1:{BUYER_NON_ESCROW.lower()}"
        k_unf_esc = f"1:{BUYER_UNFULFILLED_ESC.lower()}"
        k_ful_esc = f"1:{BUYER_FULFILLED_ESC.lower()}"
        with open(cp_path, "w", encoding="utf-8") as cf:
            json.dump({
                "lastBlock": 20, "dispatchedKeys": {}, "quarantined": {},
                "pendingOrders": {
                    k_non_esc: {"dataId": 1, "buyer": BUYER_NON_ESCROW, "isEscrow": False, "reason": "opted_out"},
                    k_unf_esc: {"dataId": 1, "buyer": BUYER_UNFULFILLED_ESC, "isEscrow": True, "reason": "opted_out"},
                    k_ful_esc: {"dataId": 1, "buyer": BUYER_FULFILLED_ESC, "isEscrow": True, "reason": "opted_out"},
                },
            }, cf)
        p_oo = subprocess.run([
            sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"),
            "--rpc-url", f"http://127.0.0.1:{rpc_port}",
            "--vault-file", vp, "--checkpoint", cp_path,
            "--registry-address", REG_ADDR, "--expected-chain-id", "31337",
            "--deployed-block", "1", "--from-block", "20", "--max-cycles", "1", "--no-verify-ipfs-artifacts",
        ], capture_output=True, text=True, timeout=30, env={**os.environ, "DISPATCHER_PRIVATE_KEY": WORKER_ACCT.key.hex()})
        assert p_oo.returncode == 0, f"opted_out cycle failed: {p_oo.stdout}\n{p_oo.stderr}"
        with open(cp_path, "r", encoding="utf-8") as cf:
            cp_after = json.load(cf)
        assert k_non_esc not in cp_after["pendingOrders"], f"F58 FAIL: non-escrow opted_out order not evicted: {cp_after}"
        assert k_ful_esc not in cp_after["pendingOrders"], f"F58 FAIL: fulfilled-escrow opted_out order not evicted: {cp_after}"
        assert k_unf_esc in cp_after["pendingOrders"], f"R18-06q compat FAIL: unfulfilled opted_out escrow dropped: {cp_after}"
finally:
    rpc_srv.shutdown()
    rpc_srv.server_close()

print("W3_F58_F59_OK")
`;
    expect(
      runPy(pyCode, {
        TEST_VAULT_KEY_HEX: vaultKey.toString("hex"),
        TEST_RAW_KEY_1_HEX: rawKey1.toString("hex"),
        TEST_SUM_KEY_1_HEX: sumKey1.toString("hex"),
        TEST_ENV_RAW_1: envRaw1,
        TEST_ENV_SUM_1: envSum1,
      })
    ).to.include("W3_F58_F59_OK");
  });

  // =========================================================================
  // 6. F62 & F63: Startup chainId + get_code Fail-Closed, RPC Retry, CIDv1 Parity,
  //    Dockerfile Allowlist, Caddyfile Multi-CIDR, timelock_accept_ownership.js
  // =========================================================================
  it("W3-F62-F63: Enforces startup chainId & bytecode fail-closed checks, bounded RPC retry, CIDv1 parity, Dockerfile INSTALL_BOTO3 allowlist & Caddyfile multi-CIDR", function () {
    const pyCode = String.raw`
import base64, hashlib, os, sys
sys.path.insert(0, os.path.abspath("deploy"))
sys.path.insert(0, os.path.abspath("scripts/demo"))
import ipfs_access_gateway as gw
import capsule_dispatcher as cd

# 1. F62: Bounded startup RPC retry succeeds on attempt 3 in BOTH gateway & dispatcher
for name, mod in (("gateway", gw), ("dispatcher", cd)):
    attempts = [0]
    class FlakyW3:
        def is_connected(self):
            attempts[0] += 1
            return attempts[0] >= 3
    slept = []
    assert mod.connect_rpc_with_retry(FlakyW3(), "https://rpc.example/v2/SECRET_KEY_123456", retries=4, initial_backoff_sec=0.1, sleep_fn=lambda d: slept.append(d)) is True
    assert attempts[0] == 3 and len(slept) == 2, f"{name} retry mismatch: attempts={attempts[0]} slept={slept}"

# 2. F63: Startup chainId mismatch & empty get_code fail closed in BOTH gateway & dispatcher
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
baked_addrs = {"chainId": 31337, "GenomicsRegistry": REG}

class MockEth:
    def __init__(self, cid, code):
        self.chain_id = cid
        self._code = code
    def get_code(self, addr):
        return self._code

class MockW3:
    def __init__(self, cid, code):
        self.eth = MockEth(cid, code)

for name, mod in (("gateway", gw), ("dispatcher", cd)):
    # Mismatched chainId (live 84532 vs baked 31337) -> MUST raise ValueError!
    mismatch_failed = False
    try:
        mod.validate_startup_chain_and_registry(MockW3(84532, b"\x60\x80"), baked_addrs)
    except ValueError as e:
        mismatch_failed = "Chain ID mismatch" in str(e)
    assert mismatch_failed, f"{name} allowed chainId mismatch!"

    # Empty bytecode at GenomicsRegistry (b"") -> MUST raise ValueError!
    empty_code_failed = False
    try:
        mod.validate_startup_chain_and_registry(MockW3(84532, b""), baked_addrs, registry_override=REG, expected_chain_id_override="84532")
    except ValueError as e:
        empty_code_failed = "No contract bytecode" in str(e)
    assert empty_code_failed, f"{name} allowed empty bytecode registry!"

    # Malformed non-integer chainId in contractAddresses.json -> MUST fail closed!
    bad_cid_failed = False
    try:
        mod.validate_startup_chain_and_registry(MockW3(31337, b"\x60\x80"), {"chainId": "not-a-number", "GenomicsRegistry": REG})
    except ValueError as e:
        bad_cid_failed = "Malformed chainId" in str(e)
    assert bad_cid_failed, f"{name} silently ignored malformed chainId in contractAddresses.json!"

    # Matching chainId + deployed bytecode -> SUCCEEDS!
    cid_ok, addr_ok = mod.validate_startup_chain_and_registry(MockW3(84532, b"\x60\x80\x60\x40"), baked_addrs, registry_override=REG, expected_chain_id_override="84532")
    assert cid_ok == 84532 and addr_ok == REG

# 3. F63: Gateway CIDv1 validation matches GenomicNFT.sol (rejects uppercase B & unsupported codec 0x99)
dig = hashlib.sha256(b"f63-cid-parity").digest()
valid_v1 = "b" + base64.b32encode(bytes([0x01, 0x70, 0x12, 0x20]) + dig).decode("ascii").rstrip("=").lower()
upper_v1 = "B" + base64.b32encode(bytes([0x01, 0x70, 0x12, 0x20]) + dig).decode("ascii").rstrip("=").upper()
bad_codec_v1 = "b" + base64.b32encode(bytes([0x01, 0x99, 0x12, 0x20]) + dig).decode("ascii").rstrip("=").lower()
assert gw.extract_canonical_multihash(valid_v1).startswith("mh:12:32:")
for bad_c in (upper_v1, bad_codec_v1):
    rejected = False
    try:
        gw.extract_canonical_multihash(bad_c)
    except ValueError:
        rejected = True
    assert rejected, f"F63 FAIL: gateway accepted non-Solidity CIDv1 {bad_c}"

print("W3_F62_F63_OK")
`;
    expect(runPy(pyCode)).to.include("W3_F62_F63_OK");

    // Static checks on Dockerfile, Caddyfile, requirements, timelock_accept_ownership.js
    const dfDisp = fs.readFileSync(path.resolve("deploy/Dockerfile.dispatcher"), "utf8");
    expect(dfDisp).to.include('case "$INSTALL_BOTO3"');
    expect(dfDisp).to.include("requirements.dispatcher-kms.txt");
    expect(dfDisp).to.not.include('pip install --no-cache-dir "$INSTALL_BOTO3"');
    expect(fs.existsSync(path.resolve("deploy/requirements.dispatcher-kms.txt"))).to.equal(true);
    expect(fs.existsSync(path.resolve("requirements-dev.txt"))).to.equal(true);

    // Execute Dockerfile.dispatcher's exact INSTALL_BOTO3 allowlist case logic in bash
    const bashBin = resolveGitBash();
    const caseProbe =
      'case "$INSTALL_BOTO3" in ""|"false"|"0"|"FALSE") echo SKIP ;; "true"|"1"|"TRUE") echo KMS ;; *) echo REJECT >&2; exit 1 ;; esac';
    expect(execFileSync(bashBin, ["-c", caseProbe], { encoding: "utf8", env: { ...process.env, INSTALL_BOTO3: "false" } }).trim()).to.equal("SKIP");
    expect(execFileSync(bashBin, ["-c", caseProbe], { encoding: "utf8", env: { ...process.env, INSTALL_BOTO3: "true" } }).trim()).to.equal("KMS");
    let evilRejected = false;
    try {
      execFileSync(bashBin, ["-c", caseProbe], { encoding: "utf8", stdio: "pipe", env: { ...process.env, INSTALL_BOTO3: "evilpkg==1.0" } });
    } catch {
      evilRejected = true;
    }
    expect(evilRejected, "INSTALL_BOTO3 allowlist failed to reject arbitrary package string").to.equal(true);

    const caddy = fs.readFileSync(path.resolve("deploy/Caddyfile.example"), "utf8");
    expect(caddy).to.include("SINGLE CIDR token");
    expect(caddy).to.include("METRICS_SCRAPER_CIDR_2");

    const tlAccept = fs.readFileSync(path.resolve("scripts/deploy/timelock_accept_ownership.js"), "utf8");
    expect(tlAccept).to.include("handoff?.chainId");
    expect(tlAccept).to.include('"default"');
  });

  // =========================================================================
  // 7. F64 [3/3 Medium]: deploy.js Non-Local Fail-Closed Guards & SKIP_SEEDING=1 Vault Preservation
  // =========================================================================
  it("W3-F64: deploy.js fails closed on non-local missing Timelock/proposers/unsafe delay/dev VK and preserves existing dispatcher_seed_vault.json under SKIP_SEEDING=1", async function () {
    // Part A: Run real scripts/deploy/deploy.js against a lightweight mock JSON-RPC returning chainId=8453 (Base Mainnet)
    // to prove EVERY fail-closed guard triggers BEFORE sending any transaction!
    let mockChainIdHex = "0x2105"; // 8453 (Base Mainnet)
    const mockRpc = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const parsed = JSON.parse(body || "{}");
        const handleOne = (item) => {
          const m = item.method;
          let result = null;
          if (m === "eth_chainId") result = mockChainIdHex;
          else if (m === "net_version") result = String(parseInt(mockChainIdHex, 16));
          else if (m === "eth_accounts") result = ["0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"];
          else if (m === "eth_blockNumber") result = "0x100";
          else result = "0x0";
          return { jsonrpc: "2.0", id: item.id ?? 1, result };
        };
        const out = Array.isArray(parsed) ? parsed.map(handleOne) : handleOne(parsed);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(out));
      });
    });

    await new Promise((resolve) => mockRpc.listen(0, "127.0.0.1", resolve));
    const mockPort = mockRpc.address().port;
    const hhCli = path.resolve("node_modules/hardhat/dist/src/cli.js");
    const runDeployExpectFail = async (envOverrides, expectedSubstr) => {
      let failedMsg = "";
      try {
        await execFileAsync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "base"], {
          encoding: "utf8",
          timeout: 60000,
          env: {
            ...process.env,
            BASE_MAINNET_RPC_URL: `http://127.0.0.1:${mockPort}`,
            BASE_MAINNET_DEPLOYER_PRIVATE_KEY: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            DISABLE_FAUCET: "1",
            SKIP_SEEDING: "1",
            ...envOverrides,
          },
        });
      } catch (err) {
        failedMsg = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`;
      }
      expect(failedMsg, `Expected deploy.js to fail with "${expectedSubstr}"`).to.include(expectedSubstr);
    };

    try {
      // (i) Missing ENABLE_TIMELOCK=1 on non-local mainnet
      await runDeployExpectFail({ ENABLE_TIMELOCK: "0", SKIP_ZK_CEREMONY: "1" }, "without ENABLE_TIMELOCK=1");
      // (ii) Single-process local dev Groth16 VK on non-local mainnet without SKIP_ZK_CEREMONY=1
      await runDeployExpectFail(
        {
          ENABLE_TIMELOCK: "1",
          SKIP_ZK_CEREMONY: "0",
          TIMELOCK_PROPOSERS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
          TIMELOCK_EXECUTORS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        },
        "single-process local dev Groth16 VK"
      );
      // (iii) Empty TIMELOCK_PROPOSERS -> refuses silent [deployer.address] fallback!
      await runDeployExpectFail(
        { ENABLE_TIMELOCK: "1", SKIP_ZK_CEREMONY: "1", TIMELOCK_PROPOSERS: "", TIMELOCK_EXECUTORS: "" },
        "refusing silent fallback to hot deployer EOA"
      );
      // (iv) Unsafe TIMELOCK_DELAY_SEC=60 on mainnet -> refuses silent 60s clamp!
      await runDeployExpectFail(
        {
          ENABLE_TIMELOCK: "1",
          SKIP_ZK_CEREMONY: "1",
          TIMELOCK_DELAY_SEC: "60",
          TIMELOCK_PROPOSERS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
          TIMELOCK_EXECUTORS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        },
        "Refusing unsafe TIMELOCK_DELAY_SEC=60s on mainnet"
      );
      // (v) Conflicting SKIP_ZK_CEREMONY=1 + VERIFIED_ZK_CEREMONY_VK_PATH -> fail-fast!
      await runDeployExpectFail(
        {
          ENABLE_TIMELOCK: "1",
          SKIP_ZK_CEREMONY: "1",
          VERIFIED_ZK_CEREMONY_VK_PATH: "nonexistent_vk.json",
          TIMELOCK_PROPOSERS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
          TIMELOCK_EXECUTORS: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        },
        "Conflicting flags"
      );
    } finally {
      await new Promise((resolve) => mockRpc.close(resolve));
    }

    // Part B: Live SKIP_SEEDING=1 + ENABLE_COMMIT_REVEAL=1 deploy on Hardhat in-process ("default") in isolated temp dirs
    // proves pre-existing dispatcher_seed_vault.json is PRESERVED (never wiped to seeds: [])!
    // AND Part C: Live SKIP_SEEDING=0 + ENABLE_COMMIT_REVEAL=1 proves seeding completes BEFORE commitRevealRequired=true!
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "genochain-f64-"));
    try {
      const vaultDir = path.join(tmpDir, "vault");
      const outContractsDir = path.join(tmpDir, "contracts");
      fs.mkdirSync(vaultDir, { recursive: true });
      const sentinelVault = { vaultVersion: 3, sentinel: "DO_NOT_WIPE", seeds: [{ dataId: 99, encryptedKeyEnvelopeHex: "aa".repeat(44) }] };
      const vaultFile = path.join(vaultDir, "dispatcher_seed_vault.json");
      fs.writeFileSync(vaultFile, JSON.stringify(sentinelVault, null, 2));

      const out = execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js"], {
        encoding: "utf8",
        timeout: 60000,
        env: {
          ...process.env,
          DEPLOY_TARGET_NETWORK: "default",
          SKIP_SEEDING: "1",
          SKIP_ZK_CEREMONY: "1",
          ENABLE_COMMIT_REVEAL: "1",
          LOCAL_VAULT_DIR: vaultDir,
          OUTPUT_CONTRACTS_DIR: outContractsDir,
        },
      });
      expect(out).to.include("commitRevealRequired=true enforced");
      expect(out).to.include("preserved existing");
      const afterVault = JSON.parse(fs.readFileSync(vaultFile, "utf8"));
      expect(afterVault).to.deep.equal(sentinelVault);

      // Part C: Seeded deploy WITH ENABLE_COMMIT_REVEAL=1 MUST NOT crash with CommitmentNotFound()!
      const vaultDirSeeded = path.join(tmpDir, "vault_seeded");
      const outContractsSeeded = path.join(tmpDir, "contracts_seeded");
      const outSeeded = execFileSync(process.execPath, [hhCli, "run", "--no-compile", "scripts/deploy/deploy.js"], {
        encoding: "utf8",
        timeout: 60000,
        env: {
          ...process.env,
          DEPLOY_TARGET_NETWORK: "default",
          SKIP_SEEDING: "0",
          SKIP_ZK_CEREMONY: "1",
          ALLOW_OFFLINE_IPFS: "1",
          REQUIRE_IPFS: "0",
          ENABLE_COMMIT_REVEAL: "1",
          LOCAL_VAULT_DIR: vaultDirSeeded,
          OUTPUT_CONTRACTS_DIR: outContractsSeeded,
        },
      });
      expect(outSeeded).to.include("DEPLOYMENT FINISHED SUCCESSFULLY (13 COHORTS SEEDED)");
      expect(outSeeded).to.include("commitRevealRequired=true enforced");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // 8. F65 & F66: Modernized Python/JS Demo Scripts & Per-Network Hardhat Key Isolation
  // =========================================================================
  it("W3-F65-F66: Verifies web3_demo.py/live_chain_audit.py/live_execution_e2e.mjs modernization and hardhat.config.js per-network key isolation + fail-fast key validation", function () {
    // F65: web3_demo.py --offline-demo executes cleanly + URL encoding & clean GENO-PRE-v2
    const offlineOut = execFileSync(resolvePythonBin(), ["scripts/demo/web3_demo.py", "--offline-demo"], {
      encoding: "utf8",
      timeout: 30000,
      env: { ...process.env, RPC_URL: "http://127.0.0.1:1" },
    });
    expect(offlineOut).to.include("registerGenomicDataBundle");
    expect(offlineOut).to.include("Phenopacket v2");
    const web3DemoSrc = fs.readFileSync(path.resolve("scripts/demo/web3_demo.py"), "utf8");
    expect(web3DemoSrc).to.include("urllib.parse.urlencode");
    expect(web3DemoSrc).to.include("Web3.to_checksum_address");
    expect(web3DemoSrc).to.include("registerGenomicDataBundle");
    expect(web3DemoSrc).to.include("build_demo_phenopacket_pair");
    expect(web3DemoSrc).to.include("validate_ga4gh_phenopacket_v2_schema");
    expect(web3DemoSrc).to.include("validate_genochain_demo_policy");
    expect(web3DemoSrc).to.not.include('"summaryIv":');

    // DEMO-06: Unit-verify shared build_demo_phenopacket_pair & split GA4GH v2 vs GenoChain policy validators
    const demo06Py = String.raw`
import copy, hashlib, json, os, sys
sys.path.insert(0, os.path.abspath("scripts/demo"))
import web3_demo as wd

raw_hash = hashlib.sha256(b"demo06-raw").digest()
sum_hash = hashlib.sha256(b"demo06-sum").digest()
sum_key = os.urandom(32)
clin, pub = wd.build_demo_phenopacket_pair(
    pseudonym_subj="ANON_" + "a" * 32,
    now_iso="2026-11-29T20:00:00Z",
    pinned_raw_cid="QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
    pinned_summary_cid="QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ",
    raw_data_hash=raw_hash,
    summary_artifact_hash=sum_hash,
    summary_key=sum_key,
)
assert wd.validate_ga4gh_phenopacket_v2_schema(clin)[0] is True
assert wd.validate_ga4gh_phenopacket_v2_schema(pub)[0] is True
assert wd.validate_genochain_demo_policy(clin, layer="clinical")[0] is True
assert wd.validate_genochain_demo_policy(pub, layer="public")[0] is True

# Pure GA4GH v2 schema allows omitting optional subject, taxonomy & phenotypicFeatures while requiring created, createdBy & non-empty resources
for ver in ("2.0", "2.0.0"):
    minimal = {
        "id": "ga4gh-min",
        "phenotypicFeatures": [],
        "metaData": {
            "created": "2026-11-30T00:00:00Z",
            "createdBy": "GenoChain-Test",
            "phenopacketSchemaVersion": ver,
            "resources": [clin["metaData"]["resources"][0]],
        },
    }
    assert wd.validate_ga4gh_phenopacket_v2_schema(minimal)[0] is True

# Positive: phenotypicFeatures omitted altogether (0..* in GA4GH v2) + leap-year calendar date + omitted progressStatus non-mutating default
min_no_pf = {
    "id": "ga4gh-min-no-pf",
    "interpretations": [{"id": "i-default"}],
    "metaData": {
        "created": "2024-02-29T12:00:00Z",
        "createdBy": "GenoChain-Test",
        "phenopacketSchemaVersion": "2.0.0",
        "resources": [clin["metaData"]["resources"][0]],
    },
}
assert wd.validate_ga4gh_phenopacket_v2_schema(min_no_pf)[0] is True
assert "progressStatus" not in min_no_pf["interpretations"][0]  # non-mutating validator!
assert wd.resolve_ga4gh_interpretation_progress_status(min_no_pf["interpretations"][0]) == (True, "UNKNOWN_PROGRESS")
norm_pkt = wd.normalize_ga4gh_phenopacket_v2(min_no_pf)
assert norm_pkt["interpretations"][0]["progressStatus"] == "UNKNOWN_PROGRESS"
assert "progressStatus" not in min_no_pf["interpretations"][0]

# Negative 1: Layer-1 PII / trait leak rejected by GenoChain policy (while pure GA4GH schema may allow fileAttributes)
bad_pub = copy.deepcopy(pub)
bad_pub["files"][0]["fileAttributes"]["geneSymbol"] = "ALDH2"
assert wd.validate_genochain_demo_policy(bad_pub, layer="public")[0] is False

# Negative 2: Clinical missing HANCESTRO:0755 or having diagnosis/PATHOGENIC rejected by GenoChain policy
bad_clin_anc = copy.deepcopy(clin)
bad_clin_anc["phenotypicFeatures"] = [f for f in bad_clin_anc["phenotypicFeatures"] if f["type"]["id"] != "HANCESTRO:0755"]
assert wd.validate_genochain_demo_policy(bad_clin_anc, layer="clinical")[0] is False

bad_clin_diag = copy.deepcopy(clin)
bad_clin_diag["interpretations"] = [{"id": "i1", "progressStatus": "COMPLETED", "diagnosis": {"disease": {"id": "MONDO:0000001", "label": "X"}}}]
assert wd.validate_genochain_demo_policy(bad_clin_diag, layer="clinical")[0] is False

# Negative 3: Undeclared CURIE prefix, missing created/createdBy, empty resources, or diagnosis missing disease rejected by GA4GH v2 schema
bad_curie = copy.deepcopy(clin)
bad_curie["metaData"]["resources"] = [r for r in bad_curie["metaData"]["resources"] if r["namespacePrefix"] != "HP"]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_curie)[0] is False

bad_no_created = copy.deepcopy(clin)
del bad_no_created["metaData"]["created"]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_no_created)[0] is False

bad_no_created_by = copy.deepcopy(clin)
del bad_no_created_by["metaData"]["createdBy"]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_no_created_by)[0] is False

bad_empty_res = copy.deepcopy(clin)
bad_empty_res["metaData"]["resources"] = []
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_empty_res)[0] is False

bad_diag_no_disease = copy.deepcopy(clin)
bad_diag_no_disease["interpretations"] = [{"id": "i1", "diagnosis": {"genomicInterpretations": []}}]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_diag_no_disease)[0] is False

# Negative 4 (#5 DEMO-06 separate cases): invalid enum, CURIE missing localId ("TEST:"), missing disease label, undeclared disease CURIE prefix, impossible calendar dates
bad_prog_enum = copy.deepcopy(min_no_pf)
bad_prog_enum["interpretations"] = [{"id": "i-bad-enum", "progressStatus": "INVALID_ENUM"}]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_prog_enum)[0] is False

test_res = {
    "id": "test",
    "name": "Test Ont",
    "url": "https://example.org/test",
    "version": "1",
    "namespacePrefix": "TEST",
    "iriPrefix": "https://example.org/TEST_",
}
bad_curie_empty_local = copy.deepcopy(min_no_pf)
bad_curie_empty_local["metaData"]["resources"].append(test_res)
bad_curie_empty_local["interpretations"] = [{"id": "i1", "progressStatus": "COMPLETED", "diagnosis": {"disease": {"id": "TEST:", "label": "Dummy"}}}]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_curie_empty_local)[0] is False

bad_diag_no_label = copy.deepcopy(min_no_pf)
bad_diag_no_label["metaData"]["resources"].append(test_res)
bad_diag_no_label["interpretations"] = [{"id": "i1", "progressStatus": "COMPLETED", "diagnosis": {"disease": {"id": "TEST:0001"}}}]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_diag_no_label)[0] is False

bad_diag_undeclared = copy.deepcopy(min_no_pf)
bad_diag_undeclared["interpretations"] = [{"id": "i1", "progressStatus": "COMPLETED", "diagnosis": {"disease": {"id": "MONDO:0000001", "label": "Test Trait"}}}]
assert wd.validate_ga4gh_phenopacket_v2_schema(bad_diag_undeclared)[0] is False

for bad_date in ("2024-02-31T00:00:00Z", "2025-02-29T12:00:00Z"):
    bad_ts = copy.deepcopy(min_no_pf)
    bad_ts["metaData"]["created"] = bad_date
    assert wd.validate_ga4gh_phenopacket_v2_schema(bad_ts)[0] is False

# Negative 5 (#5 DEMO-06 unhashable/container fuzz): must return (False, errors) cleanly with zero TypeError/AttributeError
for bad_ver in ([], {}, {"v": "2.0.0"}, set(), 2.0, True, None, ""):
    fuzz_ver_pkt = copy.deepcopy(clin)
    fuzz_ver_pkt["metaData"]["phenopacketSchemaVersion"] = bad_ver
    ok_s, err_s = wd.validate_ga4gh_phenopacket_v2_schema(fuzz_ver_pkt)
    assert ok_s is False and len(err_s) > 0, f"Schema accepted/crashed on version={bad_ver!r}"
    for lyr in (None, "clinical", "public", []):
        ok_p, err_p = wd.validate_genochain_demo_policy(fuzz_ver_pkt, layer=lyr)
        assert ok_p is False and len(err_p) > 0, f"Policy({lyr!r}) accepted/crashed on version={bad_ver!r}"

bad_containers = [
    {"id": "bad-meta-list", "metaData": []},
    {"id": "bad-meta-int", "metaData": 123},
    {"id": "bad-extrefs-int", "metaData": {"phenopacketSchemaVersion": "2.0.0", "externalReferences": 123}},
    {"id": "bad-interps-int", "interpretations": 123, "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-interps-dict", "interpretations": {"diagnosis": {}}, "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-diseases-int", "diseases": 123, "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-files-str", "files": "bad", "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-fileattrs-list", "files": [{"uri": "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "fileAttributes": []}], "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-acmg-list", "files": [{"uri": "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "fileAttributes": {"acmgClassification": ["PATHOGENIC"]}}], "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "bad-pf-int", "phenotypicFeatures": 123, "metaData": {"phenopacketSchemaVersion": "2.0.0"}},
    {"id": "public-cohort-bad-subj", "subject": ["RAW_PATIENT_123"], "metaData": {"phenopacketSchemaVersion": "2.0.0", "externalReferences": 123}},
]
for idx_bad, pkt_bad in enumerate(bad_containers):
    ok_s, err_s = wd.validate_ga4gh_phenopacket_v2_schema(pkt_bad)
    assert ok_s is False and len(err_s) > 0, f"Schema unexpectedly passed container #{idx_bad}"
    for lyr in (None, "clinical", "public", []):
        ok_p, err_p = wd.validate_genochain_demo_policy(pkt_bad, layer=lyr)
        assert ok_p is False and len(err_p) > 0, f"Policy({lyr!r}) unexpectedly passed container #{idx_bad}"
print("DEMO06_VALIDATORS_OK")
`;
    expect(runPy(demo06Py)).to.include("DEMO06_VALIDATORS_OK");

    const auditPySrc = fs.readFileSync(path.resolve("scripts/audit/live_chain_audit.py"), "utf8");
    expect(auditPySrc).to.include('os.getenv("RPC_URL"');
    expect(auditPySrc).to.include("timeout=DEFAULT_RPC_TIMEOUT_SEC");
    expect(auditPySrc).to.include("Web3.to_checksum_address");
    expect(auditPySrc).to.include("_ensure_geno_balance");

    const liveE2eSrc = fs.readFileSync(path.resolve("scripts/demo/live_execution_e2e.mjs"), "utf8");
    expect(liveE2eSrc).to.not.include("escrowRecord[2]");
    expect(liveE2eSrc).to.not.include("escrowRecord[4]");

    // F66: Dynamic evaluation of hardhat.config.js with isolated env vars
    const cfgUrl = `file:///${path.resolve("hardhat.config.js").replace(/\\/g, "/")}`;
    const probeScript = `
      import cfg from ${JSON.stringify(cfgUrl)};
      console.log(JSON.stringify({
        hasSepolia: Boolean(cfg.networks?.sepolia),
        hasBaseSepolia: Boolean(cfg.networks?.baseSepolia),
        hasBaseMainnet: Boolean(cfg.networks?.base),
      }));
    `;
    const cleanBaseEnv = { ...process.env };
    delete cleanBaseEnv.DEPLOYER_PRIVATE_KEY;
    delete cleanBaseEnv.SEPOLIA_DEPLOYER_PRIVATE_KEY;
    delete cleanBaseEnv.BASE_SEPOLIA_DEPLOYER_PRIVATE_KEY;
    delete cleanBaseEnv.BASE_MAINNET_DEPLOYER_PRIVATE_KEY;
    delete cleanBaseEnv.SEPOLIA_RPC_URL;
    delete cleanBaseEnv.BASE_SEPOLIA_RPC_URL;
    delete cleanBaseEnv.BASE_MAINNET_RPC_URL;

    // (a) Generic DEPLOYER_PRIVATE_KEY + SEPOLIA key MUST NEVER configure mainnet `base`!
    const isoRes = JSON.parse(
      execFileSync(process.execPath, ["--input-type=module", "-e", probeScript], {
        encoding: "utf8",
        env: {
          ...cleanBaseEnv,
          DEPLOYER_PRIVATE_KEY: "0x" + "11".repeat(32),
          SEPOLIA_RPC_URL: "https://sepolia.example",
          SEPOLIA_DEPLOYER_PRIVATE_KEY: "0x" + "22".repeat(32),
          BASE_MAINNET_RPC_URL: "https://mainnet.base.org",
        },
      }).trim()
    );
    expect(isoRes.hasSepolia).to.equal(true);
    expect(isoRes.hasBaseMainnet).to.equal(false);

    // (b) Malformed or all-zero key MUST throw fail-fast instead of silently dropping network!
    for (const badVal of ["not-a-valid-hex-key", "0x" + "00".repeat(32)]) {
      let badKeyThrew = false;
      try {
        execFileSync(process.execPath, ["--input-type=module", "-e", probeScript], {
          encoding: "utf8",
          stdio: "pipe",
          env: {
            ...cleanBaseEnv,
            SEPOLIA_RPC_URL: "https://sepolia.example",
            SEPOLIA_DEPLOYER_PRIVATE_KEY: badVal,
          },
        });
      } catch (err) {
        badKeyThrew = `${err.stderr || ""}${err.message || ""}`.includes("Malformed private key");
      }
      expect(badKeyThrew, `hardhat.config.js silently accepted/dropped bad key ${badVal}`).to.equal(true);
    }
  });

  // =========================================================================
  // 9. F83 (Shell PYTHON_BIN Preservation + LF) & R18-08a Loopback Stability
  // =========================================================================
  it("W3-F83-R1808a: swarm_baseline_gate.sh preserves/exports caller PYTHON_BIN with strict LF and R18-08a half-close POST rejection stays 100% RST-free across repeated bursts", function () {
    const shPath = path.resolve("scripts/audit/swarm_baseline_gate.sh");
    const rawBytes = fs.readFileSync(shPath);
    expect(rawBytes.includes(Buffer.from("\r\n")), "swarm_baseline_gate.sh must have strict LF (0 CRLF)").to.equal(false);

    const bashBin = resolveGitBash();
    execFileSync(bashBin, ["-n", shPath], { encoding: "utf8" });

    // Execute the exact PYTHON_BIN resolution block (lines 1..28) with custom caller PYTHON_BIN
    const headerLines = rawBytes.toString("utf8").split("\n").slice(0, 28).join("\n");
    const testSh = `${headerLines}\n/usr/bin/env | grep '^PYTHON_BIN=' || printf 'PYTHON_BIN=%s\\n' "$PYTHON_BIN"\n`;
    const bashOut = execFileSync(bashBin, ["-c", testSh], {
      encoding: "utf8",
      env: { ...process.env, PYTHON_BIN: "/custom/ci/venv/bin/python" },
    });
    expect(bashOut).to.include("PYTHON_BIN=/custom/ci/venv/bin/python");

    // Repeated R18-08a loopback concurrent-nonce + bad-sig POST stability check (5 rounds -> 0 WinError 10053 RST!)
    const pyLoop = String.raw`
import hashlib, os, socket, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
OWNER = Account.create()

def sign_up(acct, sha, ts, nonce, bad_sig=False):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REG, sha, acct.address, ts, nonce)
    sig = "0x" + ("22" * 64) + "1b" if bad_sig else Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha,
    }

class RegOk:
    def is_connected(self): return True
    def get_all_datasets(self): return []
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0): return True, "ok", False

class KuboOk:
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        return {"cid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "size": len(data)}

with tempfile.TemporaryDirectory() as td:
    now = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=RegOk(), kubo_adapter=KuboOk(), state_db_path=os.path.join(td, "rst.sqlite"),
        bad_auth_rate_per_min=5, now_fn=lambda: now,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sha = hashlib.sha256(b"Z" * 1024).hexdigest()
        # 5x bad-sig 401 + 15x rate-limited 429 with 1 KiB body -> ZERO ConnectionResetError / WinError 10053!
        codes = []
        for i in range(20):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=b"Z" * 1024,
                headers=sign_up(OWNER, sha, now, f"rststability0000{i:02d}", bad_sig=True),
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=5)
                raise AssertionError("Should reject!")
            except urllib.error.HTTPError as e:
                codes.append(e.code)
        assert codes == ([401] * 5 + [429] * 15), f"Unexpected codes: {codes}"

        # Also probe 150 concurrent stalled unauth POSTs (> 128 reaper cap) to prove zero worker starvation & 0 leaked sockets!
        from concurrent.futures import ThreadPoolExecutor
        def _stalled(i):
            s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                s.sendall(f"POST /api/v0/upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10000000\r\nConnection: close\r\n\r\n".encode("ascii"))
                s.settimeout(2.0)
                resp = s.recv(4096)
                return b"401" in resp or b"429" in resp
            finally:
                s.close()
        t_flood0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=120) as ex:
            flood_ok = list(ex.map(_stalled, range(150)))
        assert all(flood_ok), f"Stalled POST flood failed: {sum(flood_ok)}/150"
        assert (time.monotonic() - t_flood0) < 3.0, "Reaper overload caused worker starvation!"
        time.sleep(0.15)
        with srv._half_close_reaper._lock:
            assert len(srv._half_close_reaper._sockets) == 0 and len(srv._half_close_reaper._pending_add) == 0
    finally:
        srv.shutdown()
        srv.server_close()

print("W3_R1808A_STABLE_OK")
`;
    expect(runPy(pyLoop)).to.include("W3_R1808A_STABLE_OK");
  });
});
