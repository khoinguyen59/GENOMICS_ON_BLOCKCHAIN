import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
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
            nonce = f"gw02-sybil-nonce-{i:04d}"
            ip = f"203.0.113.{10 + i}"
            st = ns.consume_checked(sybil.address, nonce, now_ts=T0, namespace="download", client_ip=ip)
            if i < 5:
                assert st == "ok", f"Expected ok at {i}, got {st}"
                used_records.append((sybil, nonce))
            else:
                assert st == "subnet_saturated", f"Expected subnet_saturated at {i}, got {st}"

        # Honest user on clean IPv4 198.51.100.77 succeeds immediately!
        honest = Account.create()
        assert ns.consume_checked(honest.address, "gw02-honest-clean-0001", now_ts=T0, namespace="download", client_ip="198.51.100.77") == "ok"
        used_records.append((honest, "gw02-honest-clean-0001"))

        # Fill remaining 6 slots across distinct clean /24 subnets until NonceStore hits 12/12 (100% full)
        for j in range(6):
            acct = Account.create()
            n_j = f"gw02-fill-subnet-{j:04d}"
            st_j = ns.consume_checked(acct.address, n_j, now_ts=T0, namespace="download", client_ip=f"192.0.{50 + j}.9")
            assert st_j == "ok", f"Expected ok filling slot {j}, got {st_j}"
            used_records.append((acct, n_j))

        assert ns.count("download") == 12
        # Store is now 100% full: a brand-new nonce gets 'saturated' (NOT evicting any unexpired nonce!)
        fresh_acct = Account.create()
        assert ns.consume_checked(fresh_acct.address, "gw02-overflow-new-0001", now_ts=T0 + 10, namespace="download", client_ip="198.18.99.1") == "saturated"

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
        assert ns.consume_checked(fresh_acct.address, "gw02-after-expiry-0001", now_ts=T0 + 421, namespace="download", client_ip="198.18.99.1") == "ok"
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
    "nonce:legacy-v1-nonce-0001",
])
sig_v1 = acct.sign_message(encode_defunct(text=legacy_v1)).signature.hex()
ok_v1, _, _ = gw.verify_siwe_request(
    chain_id=31337,
    registry_address=reg_addr,
    data_id=1,
    cid=cid,
    claimed_address=acct.address,
    timestamp=ts,
    nonce="legacy-v1-nonce-0001",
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
});
