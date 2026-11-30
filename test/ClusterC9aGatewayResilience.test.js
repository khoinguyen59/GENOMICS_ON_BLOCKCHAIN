import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import {
  computeIpfsCidV0,
  buildSiweGatewayHeaders,
  uploadToPrivateGateway,
  fetchFromKuboGateway,
} from "../ipfs/pinata_uploader.js";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const PYTHON_BIN = resolvePythonBin();

describe("Cluster C9a — Python IPFS Access Gateway Resilience, EIP-4361 SIWE & Anti-Saturation (GW-01..04)", function () {
  this.timeout(180000);

  let ethers;

  before(async function () {
    ({ ethers } = await hre.network.create());
  });

  it("GW-01: 4 IPs x 16 slow-read connections on 64-worker server never starve /healthz (10/10 200 OK) and slow readers are rate-checked", function () {
    const pyScript = `
import http.client, io, json, os, socket, sys, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CID_PUB = "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH"

class SlowStreamResp:
    def __init__(self, total_bytes=2 * 1024 * 1024):
        self._rem = total_bytes
        self.headers = {"Content-Length": str(total_bytes)}
    def read(self, n=65536):
        if self._rem <= 0:
            return b""
        # Drip slowly while sockets do not read so streams stay open during probe
        time.sleep(0.08)
        take = min(n, self._rem)
        self._rem -= take
        return b"A" * take
    def close(self):
        self._rem = 0

class SlowReg:
    def is_connected(self): return True
    def get_all_datasets(self):
        return [{
            "dataId": 1, "tokenId": 1,
            "currentOwner": "0x1111111111111111111111111111111111111111",
            "rawDataHash": "0x" + "11" * 32,
            "rawCid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
            "summaryCid": "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx",
            "metadataCid": CID_PUB,
            "status": 0,
        }]

class SlowKubo:
    def health_check(self): return True
    def open_cid_stream(self, cid):
        return SlowStreamResp()

srv = gw.create_gateway_server(
    host="127.0.0.1",
    port=0,
    chain_id=31337,
    registry_address="0x2222222222222222222222222222222222222222",
    registry_adapter=SlowReg(),
    kubo_adapter=SlowKubo(),
    max_workers=64,
    max_concurrent_downloads_per_ip=16,
    trusted_proxy_cidrs="127.0.0.1/32",
    min_download_bytes_per_sec=8192,
    slow_read_grace_sec=0.35,
    state_db_path=":memory:",
)
port = srv.server_address[1]
assert srv.gateway_download_guard.max_global == 48, f"Expected global cap 48 on 64 workers, got {srv.gateway_download_guard.max_global}"
threading.Thread(target=srv.serve_forever, daemon=True).start()

raw_socks = []
status_429 = 0
status_200 = 0
lock = threading.Lock()

def open_slow_conn(fake_ip):
    global status_429, status_200
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    req = (
        f"GET /ipfs/{CID_PUB} HTTP/1.1\\r\\n"
        f"Host: 127.0.0.1:{port}\\r\\n"
        f"X-Forwarded-For: {fake_ip}\\r\\n\\r\\n"
    ).encode("ascii")
    s.sendall(req)
    head = s.recv(256).decode("latin1", errors="ignore")
    with lock:
        if " 429 " in head:
            status_429 += 1
            s.close()
        elif " 200 " in head:
            status_200 += 1
            raw_socks.append(s)
        else:
            s.close()

try:
    threads = []
    # Exact F1-48 PoC configuration: 4 IPs x 16 concurrent connections = 64 connections against 64 workers
    for ip_idx in range(1, 5):
        for _ in range(16):
            t = threading.Thread(target=open_slow_conn, args=(f"198.51.100.{ip_idx}",))
            t.start()
            threads.append(t)
    for t in threads:
        t.join(timeout=8)

    assert status_200 == 48, f"Expected 48 active downloads, got 200={status_200}, 429={status_429}"
    assert status_429 == 16, f"Expected 16 excess downloads rejected 429, got {status_429}"

    # Probe /healthz 10 times WHILE all 48 slow-read sockets are held open: ALL 10 MUST be 200 OK!
    for i in range(10):
        hc = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        hc.request("GET", "/healthz")
        hr = hc.getresponse()
        hbody = json.loads(hr.read().decode("utf-8"))
        hc.close()
        assert hr.status == 200 and hbody.get("status") == "ok", f"/healthz failed at probe {i}: {hr.status} {hbody}"

    # Verify sustained rate helper flags stalled readers after grace window
    assert srv.gateway_download_guard.check_sustained_rate(100, 10.0, now_mono=11.0) is False
    assert srv.gateway_download_guard.check_sustained_rate(32768, 10.0, now_mono=11.0) is True
    print("GW01_SLOW_READ_HEALTHZ_OK")
finally:
    for s in raw_socks:
        try: s.close()
        except Exception: pass
    srv.shutdown()
    srv.server_close()
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyScript], { encoding: "utf8", timeout: 60000 });
    expect(run.status, `GW-01 failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("GW01_SLOW_READ_HEALTHZ_OK");
  });

  it("GW-02: NonceStore rejects 100% of unexpired replays even at full capacity (zero LRU eviction) and isolates attacker /24 & /64 subnets from clean IPs", function () {
    const pyScript = `
import os, sys, tempfile
from eth_account import Account
from eth_account.messages import encode_defunct
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CHAIN_ID = 31337
REG = "0x3333333333333333333333333333333333333333"
CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
T0 = 1_760_000_000

with tempfile.TemporaryDirectory() as td:
    db_file = os.path.join(td, "gw02.sqlite")
    ns = gw.NonceStore(
        ttl_sec=420,
        max_entries=12,
        max_entries_per_address=10,
        max_entries_per_subnet=5,
        db_path=db_file,
    )
    try:
        # 1. Attacker spawns 10 Sybil wallets across 203.0.113.0/24 -> blocked at 5/12 ('subnet_saturated'),
        #    leaving capacity for clean IP subnets!
        used_records = []
        for i in range(8):
            sybil = Account.create()
            nonce = f"gw02sybilnonce00{i:04d}"
            ip = f"203.0.113.{10 + i}"
            st = ns.consume_checked(sybil.address, nonce, now_ts=T0, namespace="download", client_ip=ip)
            if i < 5:
                assert st == "ok", f"Expected ok at {i}, got {st}"
                used_records.append((sybil, nonce))
            else:
                assert st == "subnet_saturated", f"Expected subnet_saturated at {i}, got {st}"

        # Honest user on clean IPv4 198.51.100.77 succeeds immediately!
        honest = Account.create()
        assert ns.consume_checked(honest.address, "gw02honestclean00001", now_ts=T0, namespace="download", client_ip="198.51.100.77") == "ok"
        used_records.append((honest, "gw02honestclean00001"))

        # Fill remaining 6 slots across distinct clean /24 subnets until NonceStore hits 12/12 (100% full)
        for j in range(6):
            acct = Account.create()
            n_j = f"gw02fillsubnet00{j:04d}"
            st_j = ns.consume_checked(acct.address, n_j, now_ts=T0, namespace="download", client_ip=f"192.0.{50 + j}.9")
            assert st_j == "ok", f"Expected ok filling slot {j}, got {st_j}"
            used_records.append((acct, n_j))

        assert ns.count("download") == 12
        # Store is now 100% full: a brand-new nonce gets 'saturated' (NOT evicting any unexpired nonce!)
        fresh_acct = Account.create()
        assert ns.consume_checked(fresh_acct.address, "gw02overflownew00001", now_ts=T0 + 10, namespace="download", client_ip="198.18.99.1") == "saturated"

        # 2. MANDATORY GW-02 PROOF: Replay EVERY SINGLE ONE of the 12 used unexpired signatures while store is 100% full -> 100% REJECTED!
        for acct, used_nonce in used_records:
            msg = gw.build_siwe_auth_message(
                CHAIN_ID, REG, 1, CID_PRIV, acct.address, T0 + 5, used_nonce,
                domain="gw.genochain.org", uri=f"https://gw.genochain.org/ipfs/{CID_PRIV}"
            )
            sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
            ok, err, _ = gw.verify_siwe_request(
                chain_id=CHAIN_ID,
                registry_address=REG,
                data_id=1,
                cid=CID_PRIV,
                claimed_address=acct.address,
                timestamp=T0 + 5,
                nonce=used_nonce,
                signature=sig,
                nonce_store=ns,
                now_ts=T0 + 10,
                consume_nonce=True,
                claimed_domain="gw.genochain.org",
                claimed_uri=f"https://gw.genochain.org/ipfs/{CID_PRIV}",
                expected_domain="gw.genochain.org",
                expected_path=f"/ipfs/{CID_PRIV}",
                require_domain_binding=True,
            )
            assert ok is False and "replay" in err.lower(), f"Replay was NOT rejected when NonceStore full: ok={ok}, err={err}"

        # 3. Only after strict TTL expiry (T0 + 421 > T0 + 420) are expired nonces pruned
        assert ns.consume_checked(fresh_acct.address, "gw02afterexpiry00001", now_ts=T0 + 421, namespace="download", client_ip="198.18.99.1") == "ok"
        print("GW02_ZERO_REPLAY_AT_FULL_CAPACITY_OK")
    finally:
        ns.close()
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyScript], { encoding: "utf8", timeout: 30000 });
    expect(run.status, `GW-02 failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("GW02_ZERO_REPLAY_AT_FULL_CAPACITY_OK");
  });

  it("GW-03 & GW-04: enforces cross-language EIP-4361 SIWE, rejects legacy V1/missing SIWE_DOMAIN/non-local open-dev, buckets IPv6 /64, supports fallback RPCs & limited Dispatcher ACL", async function () {
    const [owner, buyer, dispatcher, randomUser] = await ethers.getSigners();
    const payload = new TextEncoder().encode("EIP4361_CROSS_LANGUAGE_CIPHERTEXT_V1");
    const validCid = await computeIpfsCidV0(payload);
    const regAddr = "0x4444444444444444444444444444444444444444";

    // 1. Verify JS buildSiweGatewayHeaders emits standard EIP-4361 message structure & rejects missing domain on non-31337
    let capturedMsg = "";
    const spySigner = {
      getAddress: async () => buyer.address,
      signMessage: async (m) => {
        capturedMsg = m;
        return buyer.signMessage(m);
      },
    };
    const hdrs = await buildSiweGatewayHeaders({
      signer: spySigner,
      dataId: 7,
      cid: validCid,
      chainId: 84532,
      registryAddress: regAddr,
      gatewayUrl: "https://ipfs.genochain.example.com",
    });
    expect(capturedMsg).to.include("ipfs.genochain.example.com wants you to sign in with your Ethereum account:\n");
    expect(capturedMsg).to.include(`\n${buyer.address}\n`);
    expect(capturedMsg).to.include("\nURI: https://ipfs.genochain.example.com/ipfs/");
    expect(capturedMsg).to.include("\nVersion: 1\nChain ID: 84532\nNonce: ");
    expect(capturedMsg).to.include("\nIssued At: ");
    expect(capturedMsg).to.include("\nExpiration Time: ");
    expect(capturedMsg).to.include("\nResources:\n- urn:genochain:registry:");
    expect(hdrs["X-GenoChain-Domain"]).to.equal("ipfs.genochain.example.com");

    let missingDomFailed = false;
    try {
      await buildSiweGatewayHeaders({
        signer: buyer,
        dataId: 1,
        cid: validCid,
        chainId: 84532,
        registryAddress: regAddr,
      });
    } catch {
      missingDomFailed = true;
    }
    expect(missingDomFailed).to.equal(true);

    // 2. Verify narrow Docker XFF CIDR in deploy/docker-compose.vps.yml
    const composeSrc = fs.readFileSync(path.resolve("deploy/docker-compose.vps.yml"), "utf8");
    expect(composeSrc).to.include("172.29.240.0/28");
    expect(composeSrc).to.not.include("172.16.0.0/12,10.0.0.0/8,192.168.0.0/16");

    // 3. Verify Python gateway EIP-4361, V1 rejection, non-dev SIWE_DOMAIN & open-dev locks, IPv6 /64, fallback RPCs, and Dispatcher ACL
    const pyScript = `
import json, os, sys
from eth_account import Account
from eth_account.messages import encode_defunct
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

hdrs = json.loads(sys.argv[1])
cid = sys.argv[2]
reg_addr = sys.argv[3]
owner_addr = sys.argv[4]
buyer_addr = sys.argv[5]
disp_addr = sys.argv[6]
rand_addr = sys.argv[7]

# A. Cross-language JS EIP-4361 signature verifies cleanly in Python
ns = gw.NonceStore()
ok_js, reason_js, rec_js = gw.verify_siwe_request(
    chain_id=84532,
    registry_address=reg_addr,
    data_id=7,
    cid=cid,
    claimed_address=hdrs["X-GenoChain-Address"],
    timestamp=int(hdrs["X-GenoChain-Timestamp"]),
    nonce=hdrs["X-GenoChain-Nonce"],
    signature=hdrs["X-GenoChain-Signature"],
    nonce_store=ns,
    claimed_domain=hdrs["X-GenoChain-Domain"],
    claimed_uri=hdrs["X-GenoChain-Uri"],
    expected_domain="ipfs.genochain.example.com",
    expected_path=f"/ipfs/{cid}",
    require_domain_binding=True,
)
assert ok_js and rec_js.lower() == buyer_addr.lower(), f"Cross-lang EIP-4361 failed: {ok_js} {reason_js}"

# B. Legacy domainless GENOCHAIN_IPFS_GATEWAY_AUTH_V1 string is 100% REJECTED
acct = Account.create()
ts = int(hdrs["X-GenoChain-Timestamp"])
legacy_v1 = "\\n".join([
    "GENOCHAIN_IPFS_GATEWAY_AUTH_V1",
    "chainId:31337",
    f"registry:{reg_addr.lower()}",
    "dataId:1",
    f"cid:{cid}",
    f"address:{acct.address.lower()}",
    f"timestamp:{ts}",
    "nonce:legacyv1nonce0001",
])
sig_v1 = acct.sign_message(encode_defunct(text=legacy_v1)).signature.hex()
ok_v1, _, _ = gw.verify_siwe_request(
    chain_id=31337,
    registry_address=reg_addr,
    data_id=1,
    cid=cid,
    claimed_address=acct.address,
    timestamp=ts,
    nonce="legacyv1nonce0001",
    signature=sig_v1,
    nonce_store=ns,
)
assert ok_v1 is False, "Legacy V1 domainless message MUST be rejected!"

# C. Non-dev chain without SIWE_DOMAIN and non-31337 open-dev BOTH fail closed at startup
class DummyReg:
    def is_connected(self): return True
    def get_all_datasets(self): return []
class DummyKubo:
    def health_check(self): return True

threw_no_dom = False
try:
    gw.create_gateway_server(host="127.0.0.1", port=0, chain_id=84532, registry_address=reg_addr, registry_adapter=DummyReg(), kubo_adapter=DummyKubo(), expected_siwe_domain="")
except ValueError:
    threw_no_dom = True
assert threw_no_dom, "Missing SIWE_DOMAIN on chainId=84532 must raise ValueError"

threw_open_dev = False
try:
    gw.create_gateway_server(host="127.0.0.1", port=0, chain_id=84532, registry_address=reg_addr, registry_adapter=DummyReg(), kubo_adapter=DummyKubo(), upload_policy="open-dev", expected_siwe_domain="ipfs.genochain.example.com")
except ValueError:
    threw_open_dev = True
assert threw_open_dev, "open-dev on chainId=84532 must raise ValueError"

# D. IPv6 /64 rate-limit bucketing blocks interface-ID rotation within the same /64
lim = gw.SlidingWindowRateLimiter(3, 60.0)
assert lim.allow("2001:db8:abcd:1234::1") is True
assert lim.allow("2001:db8:abcd:1234::2") is True
assert lim.allow("2001:db8:abcd:1234:dead:beef:cafe:9999") is True
assert lim.allow("2001:db8:abcd:1234::ffff") is False, "4th request from same IPv6 /64 must be rate-limited!"
assert lim.allow("2001:db8:abcd:5678::1") is True, "Different IPv6 /64 must remain unaffected!"

# E. Fallback RPC failover & block_identifier='safe' in Web3RegistryAdapter
from genochain_gateway.registry_adapter import Web3RegistryAdapter
observed_tags = []
class DeadEth:
    @property
    def block_number(self): raise ConnectionError("Primary RPC down")
    def contract(self, address=None, abi=None):
        class DeadContract:
            class functions:
                @staticmethod
                def hasActiveAccess(did, b):
                    class _C:
                        def call(self, **kw): raise ConnectionError("Primary RPC timeout")
                    return _C()
        return DeadContract()
class DeadW3:
    eth = DeadEth()
    def is_connected(self): return False

class LiveEth:
    block_number = 999
    def get_balance(self, addr, block_identifier="latest"):
        observed_tags.append(f"bal:{block_identifier}")
        return 10**18
    def get_block(self, tag):
        return {"number": 999}
    def contract(self, address=None, abi=None):
        class LiveContract:
            class functions:
                @staticmethod
                def hasActiveAccess(did, b):
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            observed_tags.append(block_identifier)
                            return True
                    return _C()
                @staticmethod
                def genomicNFT():
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            return owner_addr
                    return _C()
                @staticmethod
                def originalCreatorOf(tid):
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            observed_tags.append(f"creator:{block_identifier}")
                            return owner_addr
                    return _C()
                @staticmethod
                def capsuleDispatcher():
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            return disp_addr
                    return _C()
                @staticmethod
                def dispatcherDisabled(did):
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            return False
                    return _C()
                @staticmethod
                def activeEscrowCount(did):
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            return 0
                    return _C()
                @staticmethod
                def buyerCapsules(did, b):
                    class _C:
                        def call(self, tx=None, block_identifier="latest"):
                            return delivered_state["cap"]
                    return _C()
            class events:
                class DataStatusUpdated:
                    @staticmethod
                    def get_logs(from_block=0, to_block=0):
                        class _Ev:
                            class args:
                                dataId = 1
                                newStatus = 2
                            blockNumber = 995
                        return [_Ev()]
                class AccessGranted:
                    @staticmethod
                    def get_logs(from_block=0, to_block=0):
                        class _Ev:
                            class args:
                                dataId = 1
                                user = buyer_addr
                            blockNumber = 990
                        return [_Ev()]
        return LiveContract()
class LiveW3:
    eth = LiveEth()
    def is_connected(self): return True

delivered_state = {"cap": ""}
full_stub_abi = [
    {"type": "function", "name": "genomicNFT", "inputs": [], "outputs": [{"type": "address"}]},
    {"type": "function", "name": "capsuleDispatcher", "inputs": [], "outputs": [{"type": "address"}]},
    {"type": "function", "name": "dispatcherDisabled", "inputs": [{"type": "uint256"}], "outputs": [{"type": "bool"}]},
    {"type": "function", "name": "activeEscrowCount", "inputs": [{"type": "uint256"}], "outputs": [{"type": "uint256"}]},
    {"type": "function", "name": "hasActiveAccess", "inputs": [{"type": "uint256"}, {"type": "address"}], "outputs": [{"type": "bool"}]},
    {"type": "function", "name": "buyerCapsules", "inputs": [{"type": "uint256"}, {"type": "address"}], "outputs": [{"type": "string"}]},
    {"type": "event", "name": "DataStatusUpdated", "inputs": []},
    {"type": "event", "name": "AccessGranted", "inputs": []},
]
adapter = Web3RegistryAdapter(DeadW3(), reg_addr, full_stub_abi, fallback_w3_list=[LiveW3()], block_identifier="safe")
assert adapter.is_connected() is True
assert adapter.get_block_number() == 999
assert adapter.has_active_access(1, buyer_addr) is True
assert adapter.get_original_creator(1) == owner_addr.lower()
assert adapter.check_uploader_eligibility_with_status(buyer_addr) == (True, "native_balance", False)
assert len(adapter.get_status_updated_events(990, 999)) == 1
# F-04: Undelivered active direct-access order -> dispatcher authorized (True); once capsule delivered -> denied (False) despite accessCount=1!
assert adapter.is_authorized_dispatcher_for_delivery(1, disp_addr, {"accessCount": 1}) is True
delivered_state["cap"] = '{"version":2,"keyCipher":"delivered"}'
assert adapter.is_authorized_dispatcher_for_delivery(1, disp_addr, {"accessCount": 1}) is False
assert "safe" in observed_tags and "creator:safe" in observed_tags, f"Expected safe block tag, got {observed_tags}"

# F. Limited Dispatcher ACL in authorize_cid_access (401/403 vs 200 authorized_dispatcher)
class AclReg:
    def __init__(self, disp_disabled=False, pending_orders=1):
        self.disp_disabled = disp_disabled
        self.pending_orders = pending_orders
    def get_genomic_data(self, did):
        return {
            "dataId": 1, "tokenId": 1, "currentOwner": owner_addr,
            "rawDataHash": "0x" + "aa" * 32,
            "rawCid": cid, "summaryCid": cid, "metadataCid": "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH",
            "status": 0, "accessCount": self.pending_orders,
        }
    def get_all_datasets(self): return [self.get_genomic_data(1)]
    def has_active_access(self, did, addr): return addr.lower() == buyer_addr.lower()
    def is_authorized_dispatcher_for_delivery(self, did, caller, item=None):
        return (not self.disp_disabled) and self.pending_orders > 0 and caller.lower() == disp_addr.lower()

# Licensed buyer -> 200, Active dispatcher with pending order -> 200, Random EOA -> 403, Dispatcher when opted-out or 0 orders -> 403
assert gw.authorize_cid_access(AclReg(), 1, cid, buyer_addr) == (True, 200, "licensed_buyer")
assert gw.authorize_cid_access(AclReg(), 1, cid, disp_addr) == (True, 200, "authorized_dispatcher")
assert gw.authorize_cid_access(AclReg(), 1, cid, rand_addr)[0:2] == (False, 403)
assert gw.authorize_cid_access(AclReg(disp_disabled=True), 1, cid, disp_addr)[0:2] == (False, 403)
assert gw.authorize_cid_access(AclReg(pending_orders=0), 1, cid, disp_addr)[0:2] == (False, 403)
print("GW03_GW04_ACL_OK")
`;
    const run = spawnSync(
      PYTHON_BIN,
      ["-c", pyScript, JSON.stringify(hdrs), validCid, regAddr, owner.address, buyer.address, dispatcher.address, randomUser.address],
      { encoding: "utf8", timeout: 30000 }
    );
    expect(run.status, `GW-03/04 failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("GW03_GW04_ACL_OK");

    // F-05: Verify Caddy static IP 172.29.240.10, narrowed 172.29.240.10/32 trusted proxy CIDR, and 3-way SIWE_DOMAIN alignment
    const envExSrc = fs.readFileSync(path.resolve("deploy/.env.production.example"), "utf8");
    expect(composeSrc).to.include("ipv4_address: ${CADDY_EGRESS_IP:-172.29.240.10}");
    expect(composeSrc).to.include("${GATEWAY_TRUSTED_PROXY_CIDRS:-172.29.240.10/32}");
    expect(composeSrc).to.not.include("GATEWAY_TRUSTED_PROXY_CIDRS:-172.29.240.0/28");
    const siweDefaultMatches = composeSrc.match(/\$\{SIWE_DOMAIN:-\$\{GATEWAY_DOMAIN:-ipfs\.genochain\.example\.com\}\}/g) || [];
    expect(siweDefaultMatches.length).to.equal(3);
    expect(envExSrc).to.include("GATEWAY_TRUSTED_PROXY_CIDRS=172.29.240.10/32");
  });

  it("CP-3 / GW-03 & GW-04: enforces strict ERC-4361 alphanumeric nonces, unified Escrow/Direct/Access scan, replayed CapsuleDelivered key-rotation detection, same-block buyer #65 cursor resume, and mid-scan confirm_blk revocation (403)", async function () {
    const { ethers } = await hre.network.create();
    const [owner, donor, dispatcher, buyerDirect, buyerGrant, buyerEscrow, buyerRotated] = await ethers.getSigners();

    // 1. GW-03: Client JS buildSiweGatewayHeaders rejects non-alphanumeric ERC-4361 nonces
    const validCid = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    for (const badNonce of ["bad-dash-nonce-0001", "bad_under_nonce_01", "bad.dot.nonce.0001", "bad:colon:nonce:01", "short123"]) {
      let rejected = false;
      try {
        await buildSiweGatewayHeaders({
          signer: buyerDirect,
          cid: validCid,
          dataId: 1,
          chainId: 31337,
          registryAddress: owner.address,
          nonce: badNonce,
        });
      } catch (err) {
        rejected = /alphanumeric ASCII/i.test(err.message);
      }
      expect(rejected, `Expected JS SIWE builder to reject bad nonce '${badNonce}'`).to.equal(true);
    }

    // 2. Deploy live contracts on an ephemeral local JSON-RPC server so Python Web3RegistryAdapter talks to real Solidity!
    const TokenF = await ethers.getContractFactory("GenomicToken");
    const token = await TokenF.deploy(owner.address);
    await token.waitForDeployment();
    const NftF = await ethers.getContractFactory("GenomicNFT");
    const nft = await NftF.deploy(owner.address, 1000);
    await nft.waitForDeployment();
    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    const registry = await RegF.deploy(token.target, nft.target, owner.address);
    await registry.waitForDeployment();
    await (await nft.connect(owner).setRegistryContract(registry.target)).wait();
    await (await registry.connect(owner).setCapsuleDispatcher(dispatcher.address)).wait();

    const priceWei = ethers.parseEther("25");
    for (const b of [buyerDirect, buyerEscrow, buyerRotated]) {
      await (await token.connect(owner).transfer(b.address, ethers.parseEther("500"))).wait();
      await (await token.connect(b).approve(registry.target, ethers.MaxUint256)).wait();
    }
    const pubKey1 = JSON.stringify({ kty: "RSA", n: "A".repeat(342), e: "AQAB", ext: true });
    const pubKey2 = JSON.stringify({ kty: "RSA", n: "B".repeat(342), e: "AQAB", ext: true });
    for (const b of [buyerDirect, buyerGrant, buyerEscrow, buyerRotated]) {
      await (await registry.connect(b).registerResearcherPublicKey(pubKey1)).wait();
    }

    const cidRaw = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
    const cidSum = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
    const cidMeta = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    const makeCap = (recipient, tag) =>
      JSON.stringify({
        version: "GENO-CAPSULE-v2",
        owner: donor.address,
        recipient,
        timestamp: 1750000000,
        keyCipher: tag.repeat(256),
      });

    // Register 4 datasets to isolate each GW-04 case cleanly
    for (let i = 1; i <= 4; i += 1) {
      await (
        await registry
          .connect(donor)
          .registerGenomicData(ethers.keccak256(ethers.toUtf8Bytes(`gw04-ds-${i}`)), cidRaw, cidSum, cidMeta, `ipfs://${cidMeta}`, priceWei, 86400, 1000)
      ).wait();
    }

    // Dataset #1: Direct purchase (AccessGranted)
    await (await registry.connect(buyerDirect).grantAccess(1n, priceWei)).wait();
    // Dataset #2: Complimentary direct grant (DirectAccessGranted)
    await (await registry.connect(donor).grantDirectAccess(2n, buyerGrant.address)).wait();
    // Dataset #3: Escrow deposit (EscrowDeposited)
    await (await registry.connect(buyerEscrow).grantAccessWithEscrow(3n, 3600, priceWei)).wait();
    // Dataset #4: Direct purchase + delivery + key rotation + replayed emitTransformedCapsule with SAME capsuleHash
    await (await registry.connect(buyerRotated).grantAccess(4n, priceWei)).wait();

    // Bridge Hardhat provider over local HTTP JSON-RPC for Python Web3RegistryAdapter
    const rpcServer = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const handleOne = async (call) => {
        try {
          const result = await ethers.provider.send(call.method, call.params || []);
          return { jsonrpc: "2.0", id: call.id, result };
        } catch (err) {
          return { jsonrpc: "2.0", id: call.id, error: { code: -32000, message: err?.message || String(err) } };
        }
      };
      const out = Array.isArray(body) ? await Promise.all(body.map(handleOne)) : await handleOne(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(out));
    });
    await new Promise((r) => rpcServer.listen(0, "127.0.0.1", r));
    const rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;
    const regAbiPath = path.resolve("frontend/src/contracts/GenomicsRegistryABI.json");

    const runPy = (code, extraArgs = []) =>
      new Promise((resolve, reject) => {
        const child = spawn(PYTHON_BIN, ["-c", code, rpcUrl, registry.target, regAbiPath, cidRaw, dispatcher.address, ...extraArgs], {
          cwd: path.resolve("."),
          env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
        child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
        child.on("error", reject);
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });

    try {
      // Phase A: Live undelivered AccessGranted (#1), DirectAccessGranted (#2), EscrowDeposited (#3) -> ALL 200 OK!
      const phaseA = await runPy(`
import json, sys
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(sys.argv[1]))
abi = json.load(open(sys.argv[3], "r", encoding="utf-8"))
adapter = gw.Web3RegistryAdapter(w3, sys.argv[2], abi)
cid, disp = sys.argv[4], sys.argv[5]
# GW-03 strict NONCE_RE check in Python
for bad_n in ("bad-dash-nonce-0001", "bad_under_nonce_01", "bad.dot.nonce.0001", "bad:colon:nonce:01", "short123"):
    assert gw.NONCE_RE.match(bad_n) is None, f"NONCE_RE must reject {bad_n}"
assert gw.NONCE_RE.match("ValidAlnumNonce123456") is not None
for did in (1, 2, 3):
    assert gw.authorize_cid_access(adapter, did, cid, disp) == (True, 200, "authorized_dispatcher"), f"Expected 200 for dataset #{did}"
print("PHASE_A_OK")
`);
      expect(phaseA.status, phaseA.stderr).to.equal(0);
      expect(phaseA.stdout).to.include("PHASE_A_OK");

      // Deliver capsules for #1, #2, #3, and #4 (capV1 under pubKey1)
      await (await registry.connect(dispatcher).storeTransformedCapsule(1n, buyerDirect.address, makeCap(buyerDirect.address, "11"))).wait();
      await (await registry.connect(dispatcher).storeTransformedCapsule(2n, buyerGrant.address, makeCap(buyerGrant.address, "22"))).wait();
      await (await registry.connect(dispatcher).storeTransformedCapsule(3n, buyerEscrow.address, makeCap(buyerEscrow.address, "33"))).wait();
      const cap4V1 = makeCap(buyerRotated.address, "44");
      await (await registry.connect(dispatcher).storeTransformedCapsule(4n, buyerRotated.address, cap4V1)).wait();

      // Re-register IDENTICAL pubKey1 for buyerRotated -> MUST still be 403!
      await (await registry.connect(buyerRotated).registerResearcherPublicKey(pubKey1)).wait();

      const phaseB = await runPy(`
import json, sys
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(sys.argv[1]))
abi = json.load(open(sys.argv[3], "r", encoding="utf-8"))
adapter = gw.Web3RegistryAdapter(w3, sys.argv[2], abi)
cid, disp = sys.argv[4], sys.argv[5]
for did in (1, 2, 3, 4):
    ok, code, _ = gw.authorize_cid_access(adapter, did, cid, disp)
    assert (ok, code) == (False, 403), f"Expected 403 after delivery/same-key for dataset #{did}, got {(ok, code)}"
print("PHASE_B_OK")
`);
      expect(phaseB.status, phaseB.stderr).to.equal(0);
      expect(phaseB.stdout).to.include("PHASE_B_OK");

      // Rotate buyerRotated to pubKey2 -> MUST become 200 OK; THEN replay emitTransformedCapsule(4, buyerRotated, cap4V1) with SAME capsuleHash -> MUST STILL be 200 OK!
      await (await registry.connect(buyerRotated).registerResearcherPublicKey(pubKey2)).wait();
      await (await registry.connect(dispatcher).emitTransformedCapsule(4n, buyerRotated.address, cap4V1)).wait();

      const phaseC = await runPy(`
import json, sys
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(sys.argv[1]))
abi = json.load(open(sys.argv[3], "r", encoding="utf-8"))
adapter = gw.Web3RegistryAdapter(w3, sys.argv[2], abi)
cid, disp = sys.argv[4], sys.argv[5]
assert gw.authorize_cid_access(adapter, 4, cid, disp) == (True, 200, "authorized_dispatcher")
print("PHASE_C_ROTATION_REPLAY_OK")
`);
      expect(phaseC.status, phaseC.stderr).to.equal(0);
      expect(phaseC.stdout).to.include("PHASE_C_ROTATION_REPLAY_OK");

      // Phase D: Mid-scan revocation INSIDE a SINGLE scan via _pre_confirm_hook (triggers real on-chain tx -> confirm_blk > scan_head_blk -> 403!)
      // Use a tiny control endpoint on our local server so Python hook triggers real on-chain setDispatcherOptOut(4, true)!
      const ctrlServer = http.createServer(async (req, res) => {
        if (req.url === "/opt-out-4") {
          await (await registry.connect(donor).setDispatcherOptOut(4n, true)).wait();
          res.writeHead(200);
          res.end("opted-out");
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise((r) => ctrlServer.listen(0, "127.0.0.1", r));
      const ctrlUrl = `http://127.0.0.1:${ctrlServer.address().port}`;
      try {
        const phaseD = await runPy(
          `
import json, sys, urllib.request
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from web3 import Web3
w3 = Web3(Web3.HTTPProvider(sys.argv[1]))
abi = json.load(open(sys.argv[3], "r", encoding="utf-8"))
adapter = gw.Web3RegistryAdapter(w3, sys.argv[2], abi)
cid, disp, ctrl_url = sys.argv[4], sys.argv[5], sys.argv[6]
hook_blocks = []
def _hook(d_id, cs_caller, cs_buyer, scan_head_blk):
    hook_blocks.append(("before", scan_head_blk))
    urllib.request.urlopen(f"{ctrl_url}/opt-out-4", timeout=10).read()
    hook_blocks.append(("after", int(w3.eth.block_number)))
adapter._pre_confirm_hook = _hook
ok, code, _ = gw.authorize_cid_access(adapter, 4, cid, disp)
assert hook_blocks[1][1] > hook_blocks[0][1], f"Expected confirm_blk > scan_head_blk, got {hook_blocks}"
assert (ok, code) == (False, 403), f"Mid-scan dispatcher opt-out MUST return 403, got {(ok, code)}"
print("PHASE_D_MIDSCAN_CONFIRM_BLK_403_OK")
`,
          [ctrlUrl]
        );
        expect(phaseD.status, phaseD.stderr).to.equal(0);
        expect(phaseD.stdout).to.include("PHASE_D_MIDSCAN_CONFIRM_BLK_403_OK");
      } finally {
        await new Promise((r) => ctrlServer.close(r));
      }

      // Phase E: Buyer #65 in the SAME BLOCK B as Buyer #64 (503 saves exact (B, tx64, log64) -> Call 2 resumes < (B, tx64, log64) -> 200 OK; mid-retry revocation -> 403!)
      const phaseE = await runPy(`
import sys
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from web3 import Web3

DISP = Web3.to_checksum_address("0x" + "11" * 20)
OWNER = Web3.to_checksum_address("0x" + "22" * 20)
CID = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
BLOCK_B = 500
# 65 unique buyers ALL inside the SAME block BLOCK_B!
# Index 0 (oldest, txIndex=0, logIndex=0) is UNDELIVERED (#65 in descending scan); indices 1..64 are DELIVERED!
BUYERS = [Web3.to_checksum_address(f"0x{i+1:040x}") for i in range(65)]
STATE = {"blk": BLOCK_B, "disabled": False, "delivered": {b.lower() for b in BUYERS[1:]}}

class FakeLog:
    def __init__(self, blk, tx_idx, log_idx, buyer):
        self.blockNumber = blk
        self.transactionIndex = tx_idx
        self.logIndex = log_idx
        self.args = type("Args", (), {"dataId": 1, "researcher": buyer})()

LOGS = [FakeLog(BLOCK_B, idx, idx * 2, BUYERS[idx]) for idx in range(65)]

class FakeCall:
    def __init__(self, fn): self._fn = fn
    def call(self, tx=None, block_identifier="latest"): return self._fn(block_identifier)

class FakeEvent:
    def get_logs(self, from_block=0, to_block=0, argument_filters=None):
        return [l for l in LOGS if from_block <= l.blockNumber <= to_block]

class FakeContract:
    class functions:
        @staticmethod
        def getGenomicData(did):
            return FakeCall(lambda blk: (1, 1, OWNER, b"\\xaa"*32, CID, CID, CID, 10, 86400, 0, 65, 1))
        @staticmethod
        def capsuleDispatcher(): return FakeCall(lambda blk: DISP)
        @staticmethod
        def dispatcherDisabled(did): return FakeCall(lambda blk: STATE["disabled"])
        @staticmethod
        def isAuthorizedWorker(did, a): return FakeCall(lambda blk: False)
        @staticmethod
        def activeEscrowCount(did): return FakeCall(lambda blk: 0)
        @staticmethod
        def hasActiveAccess(did, b): return FakeCall(lambda blk: str(b).lower() != DISP.lower())
        @staticmethod
        def buyerCapsules(did, b):
            return FakeCall(lambda blk: '{"v":2}' if b.lower() in STATE["delivered"] else "")
        @staticmethod
        def researcherPublicKeys(b): return FakeCall(lambda blk: "")
    class events:
        AccessGranted = staticmethod(lambda: FakeEvent())
        DirectAccessGranted = staticmethod(lambda: type("E", (), {"get_logs": lambda self, **kw: []})())
        EscrowDeposited = staticmethod(lambda: type("E", (), {"get_logs": lambda self, **kw: []})())
        CapsuleDelivered = staticmethod(lambda: type("E", (), {"get_logs": lambda self, **kw: []})())

class FakeEth:
    @property
    def block_number(self): return STATE["blk"]
    def get_block(self, tag): return {"number": STATE["blk"]}
    def contract(self, address=None, abi=None): return FakeContract()

class FakeW3:
    eth = FakeEth()
    def is_connected(self): return True

adapter = gw.Web3RegistryAdapter(FakeW3(), OWNER, [])
# Call 1 hits 64-buyer cap on newest 64 buyers (indices 64..1) -> MUST return 503 and save cursor (BLOCK_B, 1, 2)!
ok1, code1, _ = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok1, code1) == (False, 503), f"Expected 503 on 64-buyer cap, got {(ok1, code1)}"
cur = adapter._load_dispatcher_cursor((1, DISP.lower()))
assert cur is not None and cur["last_pos"] == (BLOCK_B, 1, 2), f"Unexpected cursor: {cur}"

# Call 2 resumes strictly < (BLOCK_B, 1, 2) inside SAME block BLOCK_B -> finds Buyer #65 (index 0) at fresh confirm_blk -> 200 OK!
STATE["blk"] = BLOCK_B + 1
ok2, code2, role2 = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok2, code2, role2) == (True, 200, "authorized_dispatcher"), f"Expected 200 resuming buyer #65 in same block, got {(ok2, code2, role2)}"

# Repeat Call 1 (503), then revoke dispatcher between Call 1 and Call 2 -> Call 2 MUST return 403!
ok3, code3, _ = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok3, code3) == (False, 503)
STATE["disabled"] = True
ok4, code4, _ = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok4, code4) == (False, 403), f"Expected 403 when dispatcher revoked between 503 and retry, got {(ok4, code4)}"

# Fail-closed confirm_blk RPC error & lagging block_number guard (GW-04):
# NEVER fall back to stale pre-scan item(status=0) when getGenomicData fails or RPC lags at confirm_blk!
STATE["disabled"] = False
STATE["delivered"].clear()
STATE["blk"] = BLOCK_B + 5
orig_gd = FakeContract.functions.getGenomicData
def _fail_confirm_gd(did):
    def _f(blk):
        if blk == BLOCK_B + 6:
            raise ConnectionError("RPC timeout at confirm_blk")
        return (1, 1, OWNER, b"\\xaa"*32, CID, CID, CID, 10, 86400, 0, 65, 1)
    return FakeCall(_f)
FakeContract.functions.getGenomicData = staticmethod(_fail_confirm_gd)
def _bump_to_err_blk(d_id, cs_caller, cs_buyer, scan_head_blk):
    STATE["blk"] = BLOCK_B + 6
adapter._pre_confirm_hook = _bump_to_err_blk
ok5, code5, _ = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok5, code5) == (False, 502), f"Expected 502 fail-closed on confirm_blk RPC error, got {(ok5, code5)}"
FakeContract.functions.getGenomicData = orig_gd
STATE["blk"] = BLOCK_B + 10
def _lag_blk(d_id, cs_caller, cs_buyer, scan_head_blk):
    STATE["blk"] = BLOCK_B + 8
adapter._pre_confirm_hook = _lag_blk
ok6, code6, _ = gw.authorize_cid_access(adapter, 1, CID, DISP)
assert (ok6, code6) == (False, 502), f"Expected 502 fail-closed on lagging confirm_blk < scan_head_blk, got {(ok6, code6)}"
adapter._pre_confirm_hook = None
print("PHASE_E_SAME_BLOCK_BUYER65_OK")
`);
      expect(phaseE.status, phaseE.stderr).to.equal(0);
      expect(phaseE.stdout).to.include("PHASE_E_SAME_BLOCK_BUYER65_OK");
    } finally {
      await new Promise((r) => rpcServer.close(r));
    }
  });

  it("CP-3 / IPFS-06 (Private Gateway Scenarios A/B/C/D): enforces composite (mint_session_id, cid) table in provenance_store, finite max_commit_hold_sec, /api/v0/upload/mint-state resume, and atomic _MultihashPinLockPool Resume <-> GC synchronization", function () {
    const pyScript = `
import hashlib, json, os, sqlite3, sys, tempfile, threading, time, urllib.error, urllib.request
sys.path.insert(0, "deploy")
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

ALICE = Account.create()
BOB = Account.create()
CID1 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
MH1 = gw.extract_canonical_multihash(CID1)
CID2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
MH2 = gw.extract_canonical_multihash(CID2)
CID3 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
MH3 = gw.extract_canonical_multihash(CID3)

class ThreadSafeMockKubo:
    def __init__(self, initial_pins):
        self._lock = threading.Lock()
        self.pins = set(initial_pins)
        self.unpin_hook = None
        self.repin_calls = []
        self.list_pins_calls = 0
    def health_check(self): return True
    def list_recursive_pins(self):
        with self._lock:
            self.list_pins_calls += 1
            return list(self.pins)
    def list_dag_refs(self, cid, **kw): return []
    def pin_cid(self, cid):
        with self._lock:
            self.pins.add(cid)
            self.repin_calls.append(cid)
        return True
    def unpin_cid(self, cid):
        if callable(self.unpin_hook):
            self.unpin_hook(cid)
        with self._lock:
            if cid in self.pins:
                self.pins.remove(cid)
                return True
            return False

class EmptyReg:
    def is_connected(self): return True
    def get_all_datasets(self): return []
    def get_block_number(self): return 10
    def get_status_updated_events(self, a, b): return []

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "gw_ipfs06.sqlite3")
    kubo = ThreadSafeMockKubo({CID1, CID2, CID3})
    lim = gw.UploadRateLimiter(db_path=db_path, kubo_adapter=kubo)
    rec = gw.GdprErasureReconciler(EmptyReg(), kubo, start_block=0, db_path=db_path, orphan_pin_ttl_sec=60, upload_limiter=lim)
    t0 = 1_750_000_000

    try:
      # Seed pending_uploads for CID1, CID2, CID3 at t0
      for c, _mh in ((CID1, MH1), (CID2, MH2), (CID3, MH3)):
          lim.record_pending_upload(c, ALICE.address.lower(), 1024, t0)

      # Scenario A: Two concurrent sessions share CID1; cancelling sess2 deletes ONLY (sess2, CID1), leaving sess1 protected!
      lim.upsert_mint_session_state("sess1", [CID1], ALICE.address, "uploaded", hold_sec=300, max_commit_hold_sec=600, now_ts=t0)
      lim.upsert_mint_session_state("sess2", [CID1], ALICE.address, "uploaded", hold_sec=300, max_commit_hold_sec=600, now_ts=t0)
      lim.upsert_mint_session_state("sess2", [CID1], ALICE.address, "cancelled", now_ts=t0 + 10)
      unp_a = rec.reconcile_orphan_uploads(now_ts=t0 + 120)
      assert CID1 not in unp_a and CID1 in kubo.pins, f"Scenario A failed: sess1 pin was unpinned! {unp_a}"

      # Scenario B: Committed without reveal is held up to finite max_commit_hold_sec (600s), even after resume_check_and_hold,
      # and rotating mintSessionId NEVER bypasses max_commit_hold_sec; unauthorized BOB gets 403 with 0 Kubo oracle calls!
      lim.upsert_mint_session_state("sess1", [CID1], ALICE.address, "committed", hold_sec=300, max_commit_hold_sec=600, now_ts=t0 + 400)
      pins_calls_before = kubo.list_pins_calls
      st_bob_st, _ = lim.handle_mint_state_payload(BOB.address, {"mintSessionId": "bob_s1", "action": "state", "mintStage": "committed", "cids": [CID1]}, kubo_adapter=kubo, now_ts=t0 + 410)
      st_bob_res, _ = lim.handle_mint_state_payload(BOB.address, {"mintSessionId": "bob_s2", "action": "resume_check_and_hold", "cids": [CID1]}, kubo_adapter=kubo, now_ts=t0 + 415)
      assert st_bob_st == 403 and st_bob_res == 403, f"Unauthorized BOB must be 403, got {(st_bob_st, st_bob_res)}"
      assert kubo.list_pins_calls == pins_calls_before, "Unauthorized caller MUST NOT trigger Kubo list_recursive_pins oracle!"
      # Resume right before ceiling (t0+590 -> hold_until=t0+600) MUST NOT bump pending_uploads.uploaded_at past max_commit_hold_sec!
      res_pre_exp = lim.resume_check_and_hold("sess1", [CID1], ALICE.address, kubo_adapter=kubo, hold_sec=300, max_commit_hold_sec=600, now_ts=t0 + 590)
      assert res_pre_exp["pinsAlive"] is True and res_pre_exp["holdUntil"] == t0 + 600, f"Unexpected pre-expiry hold: {res_pre_exp}"
      unp_b1 = rec.reconcile_orphan_uploads(now_ts=t0 + 595)
      assert CID1 not in unp_b1 and CID1 in kubo.pins, "Scenario B failed: unpinned before max_commit_hold_sec!"
      # Rotating mintSessionId at t0+601 MUST fail 400 (expired) and NEVER reset orig_created!
      st_rot, _ = lim.handle_mint_state_payload(ALICE.address, {"mintSessionId": "sess1_rotated", "action": "state", "mintStage": "committed", "cids": [CID1]}, kubo_adapter=kubo, default_hold_sec=300, max_commit_hold_sec=600, now_ts=t0 + 601)
      assert st_rot == 400, f"mintSessionId rotation after max_commit_hold_sec MUST be rejected 400, got {st_rot}"
      unp_b2 = rec.reconcile_orphan_uploads(now_ts=t0 + 605)
      assert CID1 in unp_b2 and CID1 not in kubo.pins, f"Scenario B failed: not unpinned right after finite ceiling! {unp_b2}"

      # Scenario C: Resume after GC via POST /api/v0/upload/mint-state returns pinsAlive=False!
      st_c, body_c = lim.handle_mint_state_payload(
          ALICE.address,
          {"mintSessionId": "sess1", "action": "resume_check_and_hold", "cids": [CID1]},
          kubo_adapter=kubo,
          now_ts=t0 + 610,
      )
      assert st_c == 200 and body_c["pinsAlive"] is False and CID1 in body_c["missingCids"], f"Scenario C failed: {body_c}"

      # Scenario D: Concurrent Resume <-> GC threads at expiry boundary on CID2 under shared _MultihashPinLockPool!
      for trial in range(12):
          cid_t = CID2
          kubo.pins.add(cid_t)
          t_base = t0 + 2000 + trial * 1000
          lim.record_pending_upload(cid_t, ALICE.address.lower(), 1024, t_base)
          lim.upsert_mint_session_state(f"race_{trial}", [cid_t], ALICE.address, "committed", hold_sec=60, max_commit_hold_sec=600, now_ts=t_base)
          t_edge = t_base + 65
          barrier = threading.Barrier(2)
          res_box = {}

          def _run_resume():
              barrier.wait()
              res_box["resume"] = lim.resume_check_and_hold(
                  f"race_{trial}", [cid_t], ALICE.address, kubo_adapter=kubo, hold_sec=300, max_commit_hold_sec=600, now_ts=t_edge
              )

          def _run_gc():
              barrier.wait()
              res_box["gc"] = rec.reconcile_orphan_uploads(now_ts=t_edge)

          t1 = threading.Thread(target=_run_resume)
          t2 = threading.Thread(target=_run_gc)
          t1.start(); t2.start()
          t1.join(); t2.join()
          pins_alive = bool(res_box["resume"]["pinsAlive"])
          gc_unpinned = cid_t in res_box["gc"]
          pin_still_in_kubo = cid_t in kubo.pins
          # Strict atomic invariant: NEVER (pinsAlive=True and pin gone)!
          if pins_alive:
              assert (not gc_unpinned) and pin_still_in_kubo, f"Trial {trial}: RACE VIOLATION pinsAlive=True but GC unpinned!"
          else:
              assert gc_unpinned and (not pin_still_in_kubo), f"Trial {trial}: unexpected pinsAlive=False without GC unpin"

      # Cross-process post-unpin TOCTOU guard: separate SQLite connection inserts active pending_upload_sessions DURING unpin_cid -> reconciler re-pins immediately!
      kubo.pins.add(CID3)
      t_xp = t0 + 20000
      lim.record_pending_upload(CID3, ALICE.address.lower(), 1024, t_xp)
      other_conn = gw._open_sqlite_db(db_path)
      injected_once = {"done": False}
      def _inject_cross_proc_session(target_c):
          if target_c == CID3 and not injected_once["done"]:
              injected_once["done"] = True
              with gw._sqlite_write_tx(other_conn):
                  gw.ProvenanceStore.upsert_upload_session(
                      other_conn,
                      ("xproc_sess", CID3, MH3, ALICE.address.lower(), "committed", "", "", "", t_xp + 100, t_xp + 100, t_xp + 500),
                  )
      kubo.unpin_hook = _inject_cross_proc_session
      unp_xp = rec.reconcile_orphan_uploads(now_ts=t_xp + 120)
      kubo.unpin_hook = None
      other_conn.close()
      assert CID3 not in unp_xp and CID3 in kubo.pins and CID3 in kubo.repin_calls, f"Cross-process TOCTOU recovery failed: {unp_xp}, repins={kubo.repin_calls}"

      # Verify live HTTP POST /api/v0/upload/mint-state route on BoundedThreadingHTTPServer (owner 200, unauthorized BOB 403, Slowloris 408)
      now_http = int(time.time())
      kubo.pins.add(CID3)
      lim.record_pending_upload(CID3, ALICE.address.lower(), 1024, now_http - 10)
      srv = gw.create_gateway_server(
          host="127.0.0.1", port=0, chain_id=31337, registry_address="0x" + "aa" * 20,
          registry_adapter=EmptyReg(), kubo_adapter=kubo, upload_policy="open-dev",
          state_db_path=db_path, upload_body_deadline_sec=1.0, upload_idle_timeout_sec=0.4,
      )
      port = srv.server_address[1]
      t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
      t_srv.start()
      try:
          uri_http = f"http://127.0.0.1:{port}/api/v0/upload/mint-state"
          def _post_mint_state(acct, body_dict, nonce_val):
              bb = json.dumps(body_dict).encode("utf-8")
              sh = hashlib.sha256(bb).hexdigest()
              msg = gw.build_siwe_upload_message(31337, "0x" + "aa" * 20, sh, acct.address, now_http, nonce_val, domain=f"127.0.0.1:{port}", uri=uri_http)
              sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
              rq = urllib.request.Request(
                  uri_http, data=bb, method="POST",
                  headers={
                      "Content-Type": "application/json",
                      "X-GenoChain-Address": acct.address,
                      "X-GenoChain-Timestamp": str(now_http),
                      "X-GenoChain-Nonce": nonce_val,
                      "X-GenoChain-Signature": sig,
                      "X-GenoChain-Content-Sha256": sh,
                      "X-GenoChain-Domain": f"127.0.0.1:{port}",
                      "X-GenoChain-Uri": uri_http,
                  },
              )
              try:
                  with urllib.request.urlopen(rq, timeout=10) as resp:
                      return resp.status, json.loads(resp.read().decode("utf-8"))
              except urllib.error.HTTPError as he:
                  return he.code, json.loads(he.read().decode("utf-8"))

          st_ok, http_res = _post_mint_state(ALICE, {"mintSessionId": "httpSess01", "action": "resume_check_and_hold", "cids": [CID3]}, "MintStateHttpNonce0001")
          assert st_ok == 200 and http_res["pinsAlive"] is True, f"Owner HTTP mint-state failed: {(st_ok, http_res)}"
          st_bob_http, _ = _post_mint_state(BOB, {"mintSessionId": "httpBobEvil01", "action": "resume_check_and_hold", "cids": [CID3]}, "MintStateHttpNonce0002")
          assert st_bob_http == 403, f"Unauthorized BOB HTTP mint-state MUST be 403, got {st_bob_http}"

          # Slowloris body drip test: send headers with Content-Length=128 and 0 body bytes -> MUST abort with 408!
          import socket as _sock
          sh_sl = hashlib.sha256(b"x" * 128).hexdigest()
          n_sl = "MintStateSlowloris0003"
          msg_sl = gw.build_siwe_upload_message(31337, "0x" + "aa" * 20, sh_sl, ALICE.address, now_http, n_sl, domain=f"127.0.0.1:{port}", uri=uri_http)
          sig_sl = Account.sign_message(encode_defunct(text=msg_sl), ALICE.key).signature.hex()
          with _sock.create_connection(("127.0.0.1", port), timeout=5.0) as s_sl:
              raw_hdr = (
                  f"POST /api/v0/upload/mint-state HTTP/1.1\\r\\nHost: 127.0.0.1:{port}\\r\\n"
                  f"Content-Type: application/json\\r\\nContent-Length: 128\\r\\n"
                  f"X-GenoChain-Address: {ALICE.address}\\r\\nX-GenoChain-Timestamp: {now_http}\\r\\n"
                  f"X-GenoChain-Nonce: {n_sl}\\r\\nX-GenoChain-Signature: {sig_sl}\\r\\n"
                  f"X-GenoChain-Content-Sha256: {sh_sl}\\r\\n"
                  f"X-GenoChain-Domain: 127.0.0.1:{port}\\r\\nX-GenoChain-Uri: {uri_http}\\r\\n\\r\\n"
              ).encode("ascii")
              s_sl.sendall(raw_hdr)
              resp_raw = s_sl.recv(4096)
              assert b"408" in resp_raw.splitlines()[0], f"Expected 408 on stalled mint-state body, got {resp_raw[:80]!r}"
      finally:
          srv.shutdown(); srv.server_close()
    finally:
      lim.close(); rec.close()

print("GW_IPFS06_ALL_4_SCENARIOS_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyScript], {
      cwd: path.resolve("."),
      encoding: "utf8",
      timeout: 45000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    });
    expect(run.status, `STDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("GW_IPFS06_ALL_4_SCENARIOS_OK");
  });

  it("DEF-01A/B, DEF-02, DEF-03, Low #5 & Low #6: hardens /api/v0/upload/mint-state concurrency caps, nonce burn on aborts, Kubo 502 discrimination/nonce-preservation, per-(session,cid) 4096 row cap, Caddyfile route & UTF-8 BOM AST verifier", function () {
    // 1. DEF-02: Caddyfile.example exposes exact /api/v0/upload/mint-state route with 64KiB body cap & X-Real-IP forwarding
    const caddySrc = fs.readFileSync(path.resolve("deploy/Caddyfile.example"), "utf8");
    const mintBlockMatch = caddySrc.match(/handle\s+\/api\/v0\/upload\/mint-state\s*\{([\s\S]*?)\n\t\}/);
    expect(mintBlockMatch, "deploy/Caddyfile.example must define handle /api/v0/upload/mint-state").to.not.be.null;
    expect(mintBlockMatch[1]).to.match(/request_body\s*\{[\s\S]*?max_size\s+64KiB/);
    expect(mintBlockMatch[1]).to.include("reverse_proxy ipfs-access-gateway:8090");
    expect(mintBlockMatch[1]).to.include("header_up X-Real-IP {remote_host}");

    const runbookSrc = fs.readFileSync(path.resolve("deploy/DEPLOYMENT_RUNBOOK.md"), "utf8");
    expect(runbookSrc).to.include("162-line facade");
    expect(runbookSrc).to.include("/api/v0/upload/mint-state");
    expect(runbookSrc).to.include("eff_blk - 1");

    const masterRptSrc = fs.readFileSync(
      path.resolve("docs/reports/08_project_master_audit_and_architecture_report.md"),
      "utf8"
    );
    expect(masterRptSrc).to.include("162-line facade");
    expect(masterRptSrc).to.not.include("161-line facade");

    // 2. DEF-01A, DEF-01B, DEF-03, Low #5 & Low #6 live Python verification
    const pyScript = `
import hashlib, http.client, json, os, socket, struct, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

ALICE = Account.create()
BOB = Account.create()
CAROL = Account.create()
DAVE = Account.create()
REG = "0x" + "ab" * 20
CID1 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
MH1 = gw.extract_canonical_multihash(CID1)
MH2 = gw.extract_canonical_multihash(CID2)

class EmptyReg:
    def is_connected(self): return True
    def get_all_datasets(self): return []
    def get_block_number(self): return 10
    def get_status_updated_events(self, a, b): return []

class ControllableKubo:
    def __init__(self, pins):
        self.pins = set(pins)
        self.fail_exc = None
    def health_check(self): return True
    def list_recursive_pins(self):
        if self.fail_exc is not None:
            raise self.fail_exc
        return list(self.pins)

class HasPinOnlyKubo:
    def __init__(self):
        self.fail_exc = None
    def health_check(self): return True
    def has_pin(self, cid):
        if self.fail_exc is not None:
            raise self.fail_exc
        return True

def sign_mint_headers(acct, port, sha_hex, nonce_val, ts_val, xff=None):
    uri = f"http://127.0.0.1:{port}/api/v0/upload/mint-state"
    dom = f"127.0.0.1:{port}"
    msg = gw.build_siwe_upload_message(31337, REG, sha_hex, acct.address, ts_val, nonce_val, domain=dom, uri=uri)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    h = {
        "Content-Type": "application/json",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts_val),
        "X-GenoChain-Nonce": nonce_val,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha_hex,
        "X-GenoChain-Domain": dom,
        "X-GenoChain-Uri": uri,
    }
    if xff:
        h["X-Forwarded-For"] = xff
    return h, uri

def post_mint_http(acct, port, body_bytes, nonce_val, ts_val, sha_override=None, xff=None):
    sh = sha_override or hashlib.sha256(body_bytes).hexdigest()
    hdrs, uri = sign_mint_headers(acct, port, sh, nonce_val, ts_val, xff=xff)
    rq = urllib.request.Request(uri, data=body_bytes, method="POST", headers=hdrs)
    try:
        with urllib.request.urlopen(rq, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8")
        assert len(raw) > 0, f"Received 0-byte HTTP {he.code} response!"
        return he.code, json.loads(raw)

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "def01_03.sqlite3")
    kubo = ControllableKubo({CID1, CID2})
    now_t = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1",
        port=0,
        chain_id=31337,
        registry_address=REG,
        registry_adapter=EmptyReg(),
        kubo_adapter=kubo,
        upload_policy="open-dev",
        state_db_path=db_path,
        max_workers=12,
        max_concurrent_uploads_per_wallet=2,
        max_concurrent_uploads_per_ip=3,
        max_concurrent_uploads_global=4,
        trusted_proxy_cidrs="127.0.0.1/32",
        upload_body_deadline_sec=0.9,
        upload_idle_timeout_sec=0.45,
        bad_auth_rate_per_min=8,
    )
    port = srv.server_address[1]
    srv.gateway_upload_limiter.record_pending_upload(CID1, ALICE.address.lower(), 512, now_t - 5)
    srv.gateway_upload_limiter.record_pending_upload(CID2, ALICE.address.lower(), 512, now_t - 5)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()

    stalled_socks = []
    try:
        def open_stalled(acct, nonce_val, xff):
            sh = hashlib.sha256(b"s" * 128).hexdigest()
            hdrs, _ = sign_mint_headers(acct, port, sh, nonce_val, now_t, xff=xff)
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            lines = [f"POST /api/v0/upload/mint-state HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Length: 128"]
            for k, v in hdrs.items():
                lines.append(f"{k}: {v}")
            s.sendall(("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode("ascii"))
            return s

        # --- DEF-01A: Enforce per-wallet (2), per-IP (3), global (4) concurrency caps & keep /healthz 200 OK ---
        stalled_socks.append(open_stalled(ALICE, "Def01aAliceStall0001", "198.51.100.10"))
        stalled_socks.append(open_stalled(ALICE, "Def01aAliceStall0002", "198.51.100.10"))
        time.sleep(0.08)
        # 3rd concurrent mint-state from ALICE -> immediate 429 per-wallet cap!
        st_w, body_w = post_mint_http(ALICE, port, json.dumps({"mintSessionId": "capw", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode(), "Def01aAliceStall0003", now_t, xff="198.51.100.10")
        assert st_w == 429 and "wallet" in body_w.get("error", "").lower(), f"Expected per-wallet 429, got {(st_w, body_w)}"

        # 3rd concurrent on SAME IP 198.51.100.10 from BOB fills IP cap (3); 4th on same IP from CAROL -> 429 per-IP cap!
        stalled_socks.append(open_stalled(BOB, "Def01aBobStall000001", "198.51.100.10"))
        time.sleep(0.08)
        st_ip, body_ip = post_mint_http(CAROL, port, json.dumps({"mintSessionId": "capip", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode(), "Def01aCarolCapIp0001", now_t, xff="198.51.100.10")
        assert st_ip == 429 and "ip" in body_ip.get("error", "").lower(), f"Expected per-IP 429, got {(st_ip, body_ip)}"

        # 4th concurrent from CAROL on IP2 fills global cap (4); 5th from DAVE on IP3 -> 429 global cap!
        stalled_socks.append(open_stalled(CAROL, "Def01aCarolStall0001", "198.51.100.20"))
        time.sleep(0.08)
        st_gl, body_gl = post_mint_http(DAVE, port, json.dumps({"mintSessionId": "capgl", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode(), "Def01aDaveCapGl00001", now_t, xff="198.51.100.30")
        assert st_gl == 429 and "concurrency" in body_gl.get("error", "").lower(), f"Expected global 429, got {(st_gl, body_gl)}"

        # While all 4 upload slots are stalled, 10/10 /healthz probes MUST return 200 OK!
        for hi in range(10):
            hc = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            hc.request("GET", "/healthz")
            hr = hc.getresponse()
            hb = json.loads(hr.read().decode("utf-8"))
            hc.close()
            assert hr.status == 200 and hb.get("status") == "ok", f"/healthz failed under mint-state stall at {hi}: {(hr.status, hb)}"

        # Wait for the 4 stalled sockets to hit 408 timeout and verify ALL 4 release slots + burn nonces!
        for idx_s, s_st in enumerate(stalled_socks):
            s_st.settimeout(4.0)
            resp_408 = s_st.recv(4096)
            assert b" 408 " in resp_408.splitlines()[0], f"Stalled socket {idx_s} expected 408, got {resp_408[:80]!r}"
            s_st.close()
        stalled_socks.clear()

        # --- DEF-01B: Single (nonce, sig) burned on 408 timeout, truncated-EOF 400, wrong-SHA 400, and OSError abort ---
        # 1) Replay 408-burned nonce -> 401!
        st_r408, _ = post_mint_http(ALICE, port, b"s" * 128, "Def01aAliceStall0001", now_t, xff="198.51.100.10")
        assert st_r408 == 401, f"408-burned nonce replay MUST return 401, got {st_r408}"

        # 2) Truncated-EOF 400 -> nonce burned (replay returns 401)
        n_eof = "Def01bTruncEof000001"
        sh_eof = hashlib.sha256(b"e" * 100).hexdigest()
        hdrs_eof, _ = sign_mint_headers(ALICE, port, sh_eof, n_eof, now_t, xff="198.51.100.40")
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s_eof:
            req_eof = [f"POST /api/v0/upload/mint-state HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Length: 100"]
            for k, v in hdrs_eof.items():
                req_eof.append(f"{k}: {v}")
            s_eof.sendall(("\\r\\n".join(req_eof) + "\\r\\n\\r\\n" + "e" * 10).encode("ascii"))
            s_eof.shutdown(socket.SHUT_WR)
            resp_eof = s_eof.recv(4096)
            assert b" 400 " in resp_eof.splitlines()[0], f"Expected 400 on truncated EOF, got {resp_eof[:80]!r}"
        st_reof, _ = post_mint_http(ALICE, port, b"e" * 100, n_eof, now_t, xff="198.51.100.40")
        assert st_reof == 401, f"Truncated-EOF nonce replay MUST return 401, got {st_reof}"

        # 3) Wrong-SHA full-body 400 -> nonce burned (replay returns 401)
        n_sha = "Def01bWrongSha000001"
        good_payload = json.dumps({"mintSessionId": "s_sha", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode()
        bad_payload = b"X" * len(good_payload)
        sh_signed = hashlib.sha256(good_payload).hexdigest()
        st_sha, body_sha = post_mint_http(ALICE, port, bad_payload, n_sha, now_t, sha_override=sh_signed, xff="198.51.100.41")
        assert st_sha == 400 and "sha-256" in body_sha.get("error", "").lower(), f"Expected 400 SHA mismatch, got {(st_sha, body_sha)}"
        st_rsha, _ = post_mint_http(ALICE, port, good_payload, n_sha, now_t, xff="198.51.100.41")
        assert st_rsha == 401, f"Wrong-SHA nonce replay MUST return 401, got {st_rsha}"

        # 4) OSError abort mid-body (TCP RST via SO_LINGER) -> nonce burned (replay returns 401) & worker stays healthy
        n_os = "Def01bOsErrorRst0001"
        sh_os = hashlib.sha256(b"o" * 120).hexdigest()
        hdrs_os, _ = sign_mint_headers(ALICE, port, sh_os, n_os, now_t, xff="198.51.100.42")
        s_os = socket.create_connection(("127.0.0.1", port), timeout=5)
        s_os.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        req_os = [f"POST /api/v0/upload/mint-state HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Length: 120"]
        for k, v in hdrs_os.items():
            req_os.append(f"{k}: {v}")
        s_os.sendall(("\\r\\n".join(req_os) + "\\r\\n\\r\\n" + "o" * 4).encode("ascii"))
        time.sleep(0.08)
        s_os.close()
        time.sleep(0.15)
        st_ros, _ = post_mint_http(ALICE, port, b"o" * 120, n_os, now_t, xff="198.51.100.42")
        assert st_ros == 401, f"OSError-aborted nonce replay MUST return 401, got {st_ros}"

        # 5) Verify bad_auth_ip_limiter records malformed/SHA-mismatch bodies and rate-limits repeat abuse with 429
        abuse_ip = "198.51.100.49"
        saw_bad_auth_429 = False
        for bi in range(10):
            n_bi = f"Def01bBadAuthAbuse{bi:02d}"
            st_bi, _ = post_mint_http(ALICE, port, b"Y" * 32, n_bi, now_t, sha_override=hashlib.sha256(b"Z" * 32).hexdigest(), xff=abuse_ip)
            if st_bi == 429:
                saw_bad_auth_429 = True
                break
        assert saw_bad_auth_429, "Repeated SHA-mismatch bodies on /api/v0/upload/mint-state MUST trip bad_auth_ip_limiter 429!"

        # --- DEF-03: Kubo URLError & Kubo RuntimeError -> HTTP 502 JSON, requestsDenied++, preserve nonce for retry ---
        def get_requests_denied():
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as mr:
                txt = mr.read().decode("utf-8")
            for line in txt.splitlines():
                if line.startswith("genochain_ipfs_gateway_requests_denied_total "):
                    return int(float(line.split()[-1]))
            raise AssertionError("requests_denied_total metric missing")

        resume_body = json.dumps({"mintSessionId": "def03_sess", "action": "resume_check_and_hold", "cids": [CID1]}).encode()

        # 3a) URLError -> 502, requestsDenied++, nonce preserved -> retry succeeds 200!
        kubo.fail_exc = urllib.error.URLError("Kubo daemon unreachable")
        den_before = get_requests_denied()
        n_url = "Def03KuboUrlErr00001"
        st_u502, b_u502 = post_mint_http(ALICE, port, resume_body, n_url, now_t, xff="198.51.100.51")
        assert st_u502 == 502 and "unavailable" in b_u502.get("error", "").lower(), f"Expected 502 on Kubo URLError, got {(st_u502, b_u502)}"
        assert get_requests_denied() == den_before + 1, "requestsDenied did not increment on 502 URLError"
        kubo.fail_exc = None
        st_u200, b_u200 = post_mint_http(ALICE, port, resume_body, n_url, now_t, xff="198.51.100.51")
        assert st_u200 == 200 and b_u200.get("pinsAlive") is True, f"Nonce was NOT preserved after 502 URLError: {(st_u200, b_u200)}"
        # Replaying AFTER the 200 OK MUST now return 401!
        st_u401, _ = post_mint_http(ALICE, port, resume_body, n_url, now_t, xff="198.51.100.51")
        assert st_u401 == 401, f"Nonce was NOT burned after successful 200 retry: {st_u401}"

        # 3b) Kubo RuntimeError (kubo_adapter.py:318) -> MUST be 502 (NOT 429!), requestsDenied++, nonce preserved!
        kubo.fail_exc = RuntimeError("Unexpected non-object JSON payload from Kubo /api/v0/pin/ls.")
        den_before2 = get_requests_denied()
        n_rt = "Def03KuboRtErr000001"
        st_r502, b_r502 = post_mint_http(ALICE, port, resume_body, n_rt, now_t, xff="198.51.100.52")
        assert st_r502 == 502 and "unavailable" in b_r502.get("error", "").lower(), f"Expected 502 (not 429) on Kubo RuntimeError, got {(st_r502, b_r502)}"
        assert get_requests_denied() == den_before2 + 1, "requestsDenied did not increment on 502 RuntimeError"
        kubo.fail_exc = None
        st_r200, b_r200 = post_mint_http(ALICE, port, resume_body, n_rt, now_t, xff="198.51.100.52")
        assert st_r200 == 200 and b_r200.get("pinsAlive") is True, f"Nonce was NOT preserved after 502 RuntimeError: {(st_r200, b_r200)}"

        # 3c) Direct has_pin() OSError -> 502 (never crash), and malformed non-string list_recursive_pins() -> _UpstreamStorageError / 502
        hp_kubo = HasPinOnlyKubo()
        hp_kubo.fail_exc = OSError("Kubo socket broken")
        st_hp, b_hp = srv.gateway_upload_limiter.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "resume_check_and_hold", "cids": [CID1]}, kubo_adapter=hp_kubo, now_ts=now_t
        )
        assert st_hp == 502 and "unavailable" in b_hp.get("error", "").lower(), f"Expected 502 on has_pin OSError, got {(st_hp, b_hp)}"

        class NonStringPinKubo:
            def list_recursive_pins(self): return [{"corrupt": 1}]
        try:
            srv.gateway_upload_limiter.resume_check_and_hold("def03_sess", [CID1], ALICE.address, kubo_adapter=NonStringPinKubo(), now_ts=now_t)
            raise AssertionError("Non-string Kubo pin entry MUST raise _UpstreamStorageError")
        except srv.gateway_upload_limiter._UpstreamStorageError:
            pass
        st_ns, _ = srv.gateway_upload_limiter.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "resume_check_and_hold", "cids": [CID1]}, kubo_adapter=NonStringPinKubo(), now_ts=now_t
        )
        assert st_ns == 502, f"Expected 502 on malformed Kubo pin entry, got {st_ns}"

        # 3d) Validation & deduplication edge cases: duplicate CIDs -> heldCount=1, boolean holdSec -> 400, falsy non-list cids:"" -> 400 (no delete!)
        st_dup, b_dup = srv.gateway_upload_limiter.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "state", "mintStage": "uploaded", "cids": [CID1, CID1]}, now_ts=now_t
        )
        assert st_dup == 200 and b_dup.get("heldCount") == 1, f"Duplicate CIDs MUST deduplicate heldCount to 1, got {(st_dup, b_dup)}"
        st_bh, _ = srv.gateway_upload_limiter.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "state", "mintStage": "uploaded", "cids": [CID1], "holdSec": True}, now_ts=now_t
        )
        assert st_bh == 400, f"Boolean holdSec MUST return 400, got {st_bh}"
        st_fc, _ = srv.gateway_upload_limiter.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "state", "mintStage": "cancelled", "cids": ""}, now_ts=now_t
        )
        assert st_fc == 400, f"Falsy non-list cids='' MUST return 400 (never delete all rows), got {st_fc}"
        assert gw.ProvenanceStore.has_active_session_id_for_uploader(srv.gateway_upload_limiter._conn, "def03_sess", ALICE.address.lower(), now_t) is True

        # --- Low #5: Global 4096 row cap enforced when adding a NEW CID to an existing active mint_session_id, while renewing existing (session, cid) remains exempt ---
        lim = srv.gateway_upload_limiter
        with lim._lock, gw._sqlite_write_tx(lim._conn):
            # Ensure def03_sess + CID1 is active; fill remaining rows up to exact 4096 total active rows!
            cur_rows = gw.ProvenanceStore.count_active_upload_sessions_total(lim._conn, now_t)
            need = max(0, 4096 - cur_rows)
            for ri in range(need):
                gw.ProvenanceStore.upsert_upload_session(
                    lim._conn,
                    (f"fill_sess_{ri}", CID1, MH1, BOB.address.lower(), "uploaded", "", "", "", now_t, now_t, now_t + 3600),
                )
            assert gw.ProvenanceStore.count_active_upload_sessions_total(lim._conn, now_t) == 4096

        # Unauthorized caller probing ALICE's CID at 4096 rows -> MUST return 403 PermissionError (NOT 429 capacity!)
        st_u403, _ = lim.handle_mint_state_payload(
            BOB.address, {"mintSessionId": "bob_probe_4096", "action": "state", "mintStage": "uploaded", "cids": [CID1]}, now_ts=now_t
        )
        assert st_u403 == 403, f"Unauthorized caller at 4096 rows MUST receive 403 before 429, got {st_u403}"

        # Reusing active def03_sess with a NEW CID (CID2) or mixed [CID1, CID2] -> MUST return HTTP 429 (NOT bypass 4096 cap!) and burn nonce!
        add_new_cid_body = json.dumps({"mintSessionId": "def03_sess", "action": "state", "mintStage": "uploaded", "cids": [CID2]}).encode()
        n_cap = "Low5CapOverflow00001"
        st_c429, b_c429 = post_mint_http(ALICE, port, add_new_cid_body, n_cap, now_t, xff="198.51.100.53")
        assert st_c429 == 429 and "global active mint session cap" in b_c429.get("error", "").lower(), f"Expected 429 adding new CID at 4096 rows, got {(st_c429, b_c429)}"
        st_c429_replay, _ = post_mint_http(ALICE, port, add_new_cid_body, n_cap, now_t, xff="198.51.100.53")
        assert st_c429_replay == 401, f"429 capacity-overflow abuse nonce MUST be burned, got {st_c429_replay}"
        st_mix429, _ = lim.handle_mint_state_payload(
            ALICE.address, {"mintSessionId": "def03_sess", "action": "state", "mintStage": "uploaded", "cids": [CID1, CID2]}, now_ts=now_t
        )
        assert st_mix429 == 429, f"Mixed [existing, new] batch at 4096 rows MUST return 429, got {st_mix429}"

        # Renewing the EXISTING (def03_sess, CID1) row (even duplicated [CID1, CID1]) at 4096 rows -> MUST remain exempt and return 200 OK with heldCount=1!
        renew_body = json.dumps({"mintSessionId": "def03_sess", "action": "state", "mintStage": "committed", "cids": [CID1, CID1]}).encode()
        st_ren, b_ren = post_mint_http(ALICE, port, renew_body, "Low5RenewExempt00001", now_t, xff="198.51.100.53")
        assert st_ren == 200 and b_ren.get("heldCount") == 1, f"Renewing existing (session, cid) row MUST succeed at 4096 rows with heldCount=1, got {(st_ren, b_ren)}"
    finally:
        for s in stalled_socks:
            try: s.close()
            except Exception: pass
        srv.shutdown()
        srv.server_close()

    # --- DEF-01A TOCTOU guard: pre-read AND mid-body-read upload nonce saturation rejects /api/v0/upload/mint-state with 429 WITHOUT mutating SQLite ---
    ns_tiny = gw.NonceStore(upload_max_entries=10, upload_max_entries_per_address=2, db_path=os.path.join(td, "tiny_nonce.sqlite3"))
    assert ns_tiny.consume_checked(ALICE.address, "TinyNoncePreFilled01", now_ts=now_t, namespace="upload", client_ip="198.51.100.60") == "ok"
    srv_sat = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=31337, registry_address=REG,
        registry_adapter=EmptyReg(), kubo_adapter=kubo, upload_policy="open-dev",
        state_db_path=os.path.join(td, "tiny_state.sqlite3"),
        nonce_store=ns_tiny, trusted_proxy_cidrs="127.0.0.1/32",
    )
    port_sat = srv_sat.server_address[1]
    srv_sat.gateway_upload_limiter.record_pending_upload(CID1, ALICE.address.lower(), 512, now_t - 5)
    srv_sat.gateway_upload_limiter.record_pending_upload(CID2, ALICE.address.lower(), 512, now_t - 5)
    threading.Thread(target=srv_sat.serve_forever, daemon=True).start()
    try:
        # 1) Mid-body-read TOCTOU: slow request passes pre-ecrecover & precheck while 1/2 full; concurrent request fills 2/2; slow request MUST get 429 with ZERO SQLite mutation!
        slow_body = json.dumps({"mintSessionId": "s_toctou_nomut", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode()
        h_slow, _ = sign_mint_headers(ALICE, port_sat, hashlib.sha256(slow_body).hexdigest(), "TinySlowToctou000001", now_t, xff="198.51.100.60")
        s_slow = socket.create_connection(("127.0.0.1", port_sat), timeout=5)
        req_lines = [f"POST /api/v0/upload/mint-state HTTP/1.1", f"Host: 127.0.0.1:{port_sat}", f"Content-Length: {len(slow_body)}"]
        for k, v in h_slow.items():
            req_lines.append(f"{k}: {v}")
        s_slow.sendall(("\\r\\n".join(req_lines) + "\\r\\n\\r\\n").encode("ascii"))
        time.sleep(0.1)
        st_fill, _ = post_mint_http(ALICE, port_sat, json.dumps({"mintSessionId": "s_fill_ok", "action": "state", "mintStage": "uploaded", "cids": [CID2]}).encode(), "TinyFillSlot00000002", now_t, xff="198.51.100.60")
        assert st_fill == 200, f"Expected 200 filling last nonce slot, got {st_fill}"
        s_slow.sendall(slow_body)
        resp_slow = s_slow.recv(4096).decode("utf-8", errors="replace")
        s_slow.close()
        assert " 429 " in resp_slow.splitlines()[0], f"Mid-body saturated request MUST return 429, got {resp_slow[:120]!r}"
        assert gw.ProvenanceStore.has_active_session_id_for_uploader(srv_sat.gateway_upload_limiter._conn, "s_toctou_nomut", ALICE.address.lower(), now_t) is False, "Mid-body 429 MUST NOT mutate pending_upload_sessions!"

        # 2) Pre-body-read saturation (bucket already 2/2 full) -> immediate 429
        st_sat, b_sat = post_mint_http(ALICE, port_sat, json.dumps({"mintSessionId": "s_sat", "action": "state", "mintStage": "uploaded", "cids": [CID1]}).encode(), "TinyNonceOverflow003", now_t, xff="198.51.100.60")
        assert st_sat == 429 and "ceiling" in b_sat.get("error", "").lower(), f"Expected 429 upload nonce saturation, got {(st_sat, b_sat)}"
    finally:
        srv_sat.shutdown()
        srv_sat.server_close()
        ns_tiny.close()

    # --- Low #6: verify_gateway_split_ast.py handles UTF-8 BOM snapshots cleanly ---
    snap_raw = subprocess.check_output(["git", "show", "859d1da:deploy/ipfs_access_gateway.py"])
    bom_snap = os.path.join(td, "bom_snapshot.py")
    with open(bom_snap, "wb") as bf:
        bf.write(b"\\xef\\xbb\\xbf" + snap_raw)
    ast_res = subprocess.run(
        [sys.executable, "scripts/audit/verify_gateway_split_ast.py", "--before", bom_snap, "--allow-delta"],
        capture_output=True, text=True,
    )
    assert ast_res.returncode == 0 and "GATEWAY_SPLIT_AST PASS" in ast_res.stdout, f"BOM AST check failed: {ast_res.stdout}\\n{ast_res.stderr}"

print("DEF01_02_03_LOW5_LOW6_ALL_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyScript], {
      cwd: path.resolve("."),
      encoding: "utf8",
      timeout: 60000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    });
    expect(run.status, `STDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("DEF01_02_03_LOW5_LOW6_ALL_OK");
  });

  it("IPFS-06 (Plan v7): check_registered_pins verifies on-chain owner/originalCreator + CID membership read-only (0 session mutations, 403/400/502 guards, live HTTP route)", function () {
    const pyScript = `
import hashlib, json, os, sys, tempfile, threading, time, urllib.error, urllib.request
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

ALICE = Account.create()
BOB = Account.create()
CAROL = Account.create()
REG = "0x" + "cd" * 20
CID1 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
CID3 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_FOREIGN = "QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH"

class MockReg:
    def __init__(self):
        self.fail_rpc = False
        self.dataset_owner = BOB.address   # Secondary owner after ERC-721 transfer
        self.original_creator = ALICE.address
    def is_connected(self): return True
    def get_all_datasets(self): return []
    def get_block_number(self): return 10
    def get_status_updated_events(self, a, b): return []
    def get_genomic_data(self, data_id):
        if self.fail_rpc:
            raise ConnectionError("RPC offline")
        if int(data_id) != 1:
            raise RuntimeError("execution reverted: DataNotFound")
        return {
            "dataId": 1,
            "tokenId": 101,
            "currentOwner": self.dataset_owner,
            "rawCid": CID1,
            "summaryCid": CID2,
            "metadataCid": CID3,
        }
    def get_original_creator(self, token_id):
        if self.fail_rpc:
            raise ConnectionError("RPC offline")
        return self.original_creator if int(token_id) == 101 else None

class MockKubo:
    def __init__(self, pins):
        self.pins = set(pins)
        self.list_calls = 0
        self.fail_kubo = False
    def health_check(self): return True
    def list_recursive_pins(self):
        self.list_calls += 1
        if self.fail_kubo:
            raise RuntimeError("Kubo pin/ls down")
        return list(self.pins)

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "chk_reg.sqlite3")
    reg = MockReg()
    kubo = MockKubo({CID1, CID2, CID3})
    now_t = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=31337, registry_address=REG,
        registry_adapter=reg, kubo_adapter=kubo, upload_policy="open-dev",
        state_db_path=db_path, trusted_proxy_cidrs="127.0.0.1/32",
    )
    port = srv.server_address[1]
    lim = srv.gateway_upload_limiter
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Note: ZERO pending_uploads or pending_upload_sessions seeded (proves no provenance/hold dependency!)
        # 1. Both currentOwner (BOB) and originalCreator (ALICE) succeed read-only -> "available", 0 upload_sessions created!
        st_b, b_b = lim.handle_mint_state_payload(
            BOB.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1, CID2, CID3]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        assert st_b == 200 and b_b == {"dataId": 1, "ipfsStatus": "available", "pinsAlive": True, "missingCids": []}, f"BOB failed: {(st_b, b_b)}"
        st_a, b_a = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1, CID2, CID3]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        assert st_a == 200 and b_a["ipfsStatus"] == "available" and b_a["pinsAlive"] is True, f"ALICE failed: {(st_a, b_a)}"
        sess_cnt = lim._conn.execute("SELECT COUNT(*) FROM pending_upload_sessions").fetchone()[0]
        assert sess_cnt == 0, f"check_registered_pins MUST NOT mutate pending_upload_sessions, got {sess_cnt}"

        # 2. Missing pin on Kubo -> 200 {"ipfsStatus": "missing", "pinsAlive": False, "missingCids": [CID3]}
        # Even if client submits only [CID1], Gateway MUST check all 3 on-chain dataset CIDs and report CID3 missing!
        kubo.pins.remove(CID3)
        st_m, b_m = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1, CID2, CID3]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        assert st_m == 200 and b_m["ipfsStatus"] == "missing" and b_m["pinsAlive"] is False and b_m["missingCids"] == [CID3], f"Missing failed: {(st_m, b_m)}"
        st_sub, b_sub = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        assert st_sub == 200 and b_sub["ipfsStatus"] == "missing" and b_sub["pinsAlive"] is False and b_sub["missingCids"] == [CID3], f"Subset CID check masked missing CID3: {(st_sub, b_sub)}"
        kubo.pins.add(CID3)

        # 3. Unauthorized CAROL & foreign CID MUST fail 403 BEFORE touching Kubo (0 Kubo oracle calls!)
        calls_before = kubo.list_calls
        st_u, _ = lim.handle_mint_state_payload(
            CAROL.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        st_f, _ = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID_FOREIGN]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        st_nf, _ = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 999, "cids": [CID1]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        assert st_u == 403 and st_f == 403 and st_nf == 403, f"Expected 403 for unauth/foreign/notfound, got {(st_u, st_f, st_nf)}"
        assert kubo.list_calls == calls_before, "403 rejection MUST NOT query Kubo!"

        # 4. Invalid dataId (bool/0/negative/non-int) or empty cids -> 400
        for bad_payload in (
            {"action": "check_registered_pins", "dataId": True, "cids": [CID1]},
            {"action": "check_registered_pins", "dataId": 0, "cids": [CID1]},
            {"action": "check_registered_pins", "dataId": "abc", "cids": [CID1]},
            {"action": "check_registered_pins", "dataId": 1, "cids": []},
        ):
            st_bad, _ = lim.handle_mint_state_payload(ALICE.address, bad_payload, kubo_adapter=kubo, registry_adapter=reg)
            assert st_bad == 400, f"Expected 400 for {bad_payload}, got {st_bad}"

        # 5. Duck-typed get_dataset(data_id) support
        class DuckDatasetReg:
            def get_dataset(self, did):
                return {"dataId": did, "currentOwner": ALICE.address, "rawCiphertextCid": CID1, "summaryCiphertextCid": CID2, "metadataCid": CID3}
        st_duck, b_duck = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 5, "cids": [CID1, CID2, CID3]},
            kubo_adapter=kubo,
            registry_adapter=DuckDatasetReg(),
        )
        assert st_duck == 200 and b_duck["ipfsStatus"] == "available", f"Duck get_dataset failed: {(st_duck, b_duck)}"

        # 6. RPC failure -> 502; Kubo failure -> 502 (and HTTP nonce preserved for retry!)
        reg.fail_rpc = True
        st_rpc502, _ = lim.handle_mint_state_payload(
            ALICE.address,
            {"action": "check_registered_pins", "dataId": 1, "cids": [CID1]},
            kubo_adapter=kubo,
            registry_adapter=reg,
        )
        reg.fail_rpc = False
        assert st_rpc502 == 502, f"Expected 502 on RPC outage, got {st_rpc502}"

        def post_http(acct, body_obj, nonce_val):
            bb = json.dumps(body_obj).encode("utf-8")
            sh = hashlib.sha256(bb).hexdigest()
            uri = f"http://127.0.0.1:{port}/api/v0/upload/mint-state"
            dom = f"127.0.0.1:{port}"
            msg = gw.build_siwe_upload_message(31337, REG, sh, acct.address, now_t, nonce_val, domain=dom, uri=uri)
            sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
            rq = urllib.request.Request(
                uri, data=bb, method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-GenoChain-Address": acct.address,
                    "X-GenoChain-Timestamp": str(now_t),
                    "X-GenoChain-Nonce": nonce_val,
                    "X-GenoChain-Signature": sig,
                    "X-GenoChain-Content-Sha256": sh,
                    "X-GenoChain-Domain": dom,
                    "X-GenoChain-Uri": uri,
                },
            )
            try:
                with urllib.request.urlopen(rq, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as he:
                return he.code, json.loads(he.read().decode("utf-8"))

        kubo.fail_kubo = True
        st_k502, _ = post_http(ALICE, {"action": "check_registered_pins", "dataId": 1, "cids": [CID1, CID2, CID3]}, "ChkRegPinsNonce0001")
        assert st_k502 == 502, f"Expected HTTP 502 on Kubo failure, got {st_k502}"
        kubo.fail_kubo = False
        st_k200, b_k200 = post_http(ALICE, {"action": "check_registered_pins", "dataId": 1, "cids": [CID1, CID2, CID3]}, "ChkRegPinsNonce0001")
        assert st_k200 == 200 and b_k200["ipfsStatus"] == "available" and b_k200["pinsAlive"] is True, f"Retry after 502 failed: {(st_k200, b_k200)}"
    finally:
        srv.shutdown()
        srv.server_close()

print("GW_CHECK_REGISTERED_PINS_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyScript], {
      cwd: path.resolve("."),
      encoding: "utf8",
      timeout: 60000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    });
    expect(run.status, `STDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("GW_CHECK_REGISTERED_PINS_OK");
  });
});
