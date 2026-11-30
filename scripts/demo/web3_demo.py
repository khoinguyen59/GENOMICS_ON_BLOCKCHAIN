#!/usr/bin/env python3
"""
GenoChain - Hệ thống Quản lý và Chia sẻ Dữ liệu Di truyền trên Blockchain
Môn học: IS355 - Công nghệ Blockchain
Giảng viên hướng dẫn: ThS. Hà Lê Hoài Trung
Sinh viên thực hiện: Nguyễn Trọng Khôi - MSSV: 23520783
Khoa Hệ thống Thông tin - Trường ĐH Công nghệ Thông tin, ĐHQG-HCM

Thực hiện 100% giao dịch ký số raw transaction thật (eth-account) trên EVM kết hợp Mật mã học Client-Side:
1. Sinh khóa đối xứng AES-256-GCM & mã hóa Client-Side dữ liệu VCF + báo cáo PDF tóm tắt đa dòng cấu trúc chuẩn ISO 32000.
2. Tính toán 3 mã băm SHA-256 trên gói bản mã / metadata và ghim trực tiếp lên Private IPFS Kubo PNET (fail-closed).
3. Đăng ký bộ dữ liệu trên Blockchain (hỗ trợ cả Commit-Reveal Bundle lẫn luồng chuẩn Rubric registerGenomicData + grantAccess).
4. Chuyển nhượng GNFT từ Owner 1 sang Owner 2 để minh họa thị trường thứ cấp và chia tự động EIP-2981 Royalty về tác giả gốc.
5. Hybrid Asymmetric Key Wrapping (AES-256-GCM + RSA-OAEP-2048): đọc trực tiếp PEM từ researcherPublicKeys(researcher) on-chain để bọc khóa.
6. Đọc CID & 3 mã băm từ getGenomicData / getArtifactHashes on-chain, đối chiếu SHA-256 TRƯỚC khi giải mã cho cả VCF và PDF.
7. Sinh & xác minh bằng chứng không tiết lộ tri thức Groth16 BN254 thật qua CLI prover zk_prover_cli.mjs (hợp lệ PASS, giả mạo REVERT).
"""

import copy
import json
import os
import re
import sys
import hmac
import time
import shutil
import hashlib
import tempfile
import subprocess
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_defunct

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

try:
    from web3 import Web3
    from web3.exceptions import ContractLogicError
    from web3.logs import DISCARD
except ImportError:
    print("\n[!] Cần cài đặt thư viện web3: cmd /c python -m pip install web3\n", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
except ImportError:
    print("\n[!] Cần cài đặt thư viện cryptography: cmd /c python -m pip install cryptography\n", file=sys.stderr)
    sys.exit(1)

# Standard Hardhat localhost deterministic dev private keys (permitted ONLY when chainId == 31337)
LOCAL_HARDHAT_DEV_KEYS = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",  # #0 Deployer / Lab Attestor
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",  # #1 Data Owner 1 (Original Creator)
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",  # #2 Researcher (Buyer)
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",  # #3 Data Owner 2 (Secondary NFT Owner)
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",  # #4 Distinct Third-Party Recipient
)


def b58encode(raw: bytes) -> str:
    """Mã hóa nhị phân sang chuỗi Base58 tiêu chuẩn Bitcoin/IPFS"""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(raw, "big")
    res = ""
    while num > 0:
        num, rem = divmod(num, 58)
        res = alphabet[rem] + res
    for b in raw:
        if b == 0:
            res = "1" + res
        else:
            break
    return res


def encode_varint(val: int) -> bytes:
    """Encode an integer into protobuf varint format"""
    res = bytearray()
    n = val
    while n >= 0x80:
        res.append((n & 0x7F) | 0x80)
        n >>= 7
    res.append(n)
    return bytes(res)


def encode_unixfs_file_node(file_bytes: bytes) -> bytes:
    """Encode raw file bytes into authentic IPFS UnixFS DAG-PB Protobuf framing (RFC / ipfs/multihash.js match)"""
    if not file_bytes:
        return b"\x0a\x04\x08\x02\x18\x00"
    len_varint = encode_varint(len(file_bytes))
    unixfs = b"\x08\x02\x12" + len_varint + file_bytes + b"\x18" + len_varint
    return b"\x0a" + encode_varint(len(unixfs)) + unixfs


UNIXFS_CHUNK_SIZE = 262144  # 256 KiB standard IPFS chunk size
UNIXFS_MAX_LINKS = 174      # Standard Kubo balanced DAG-PB max links per internal node


def _encode_pb_link(multihash_bytes: bytes, tsize: int) -> bytes:
    body = (
        b"\x0a"
        + encode_varint(len(multihash_bytes))
        + multihash_bytes
        + b"\x12\x00\x18"
        + encode_varint(tsize)
    )
    return b"\x12" + encode_varint(len(body)) + body


def _build_unixfs_internal_node(children: list[tuple[bytes, int, int]]) -> tuple[bytes, int, int]:
    pb_links = bytearray()
    block_sizes = bytearray()
    total_file_size = 0
    children_tsize_sum = 0
    for mh, tsize, fsize in children:
        pb_links.extend(_encode_pb_link(mh, tsize))
        block_sizes.extend(b"\x20" + encode_varint(fsize))
        total_file_size += fsize
        children_tsize_sum += tsize
    unixfs_parent = b"\x08\x02\x18" + encode_varint(total_file_size) + bytes(block_sizes)
    data_field = b"\x0a" + encode_varint(len(unixfs_parent)) + unixfs_parent
    dag_pb = bytes(pb_links) + data_field
    mh = b"\x12\x20" + hashlib.sha256(dag_pb).digest()
    return (mh, len(dag_pb) + children_tsize_sum, total_file_size)


def compute_ipfs_cidv0(data: bytes) -> str:
    """Tạo IPFS Multihash CIDv0 thực tế: balanced 174-link UnixFS DAG-PB + SHA-256 (khớp Kubo mọi kích thước)"""
    if len(data) <= UNIXFS_CHUNK_SIZE:
        dag_pb = encode_unixfs_file_node(data)
        multihash = b"\x12\x20" + hashlib.sha256(dag_pb).digest()
        return b58encode(multihash)

    level: list[tuple[bytes, int, int]] = []
    for offset in range(0, len(data), UNIXFS_CHUNK_SIZE):
        chunk = data[offset : offset + UNIXFS_CHUNK_SIZE]
        leaf_block = encode_unixfs_file_node(chunk)
        leaf_mh = b"\x12\x20" + hashlib.sha256(leaf_block).digest()
        level.append((leaf_mh, len(leaf_block), len(chunk)))

    while len(level) > 1:
        next_level: list[tuple[bytes, int, int]] = []
        for i in range(0, len(level), UNIXFS_MAX_LINKS):
            next_level.append(_build_unixfs_internal_node(level[i : i + UNIXFS_MAX_LINKS]))
        level = next_level

    return b58encode(level[0][0])


def unpack_abi_outputs(abi: list, fn_name: str, values) -> dict:
    """Map positional return tuple from web3.py call() to ABI output parameter names."""
    for entry in abi:
        if entry.get("type") == "function" and entry.get("name") == fn_name:
            outputs = entry.get("outputs", [])
            if len(outputs) == 1 and outputs[0].get("type") == "tuple" and isinstance(values, (list, tuple)):
                comps = outputs[0].get("components", [])
                return {comp.get("name", str(idx)): values[idx] for idx, comp in enumerate(comps) if idx < len(values)}
            return {out.get("name", str(idx)): values[idx] for idx, out in enumerate(outputs) if idx < len(values)}
    return {}


def compute_raw_hash(content_bytes: bytes) -> bytes:
    """Tính mã băm SHA-256 dạng 32 bytes khớp với bytes32 trên Solidity"""
    return hashlib.sha256(content_bytes).digest()


def verify_kubo_cid(label: str, kubo_cid: Optional[str], data: bytes) -> None:
    """Đối chiếu CID do Kubo trả về với CIDv0 tính cục bộ (fail-closed nếu sai lệch)."""
    if not kubo_cid:
        return
    local_cid = compute_ipfs_cidv0(data)
    if kubo_cid != local_cid:
        raise RuntimeError(f"CID {label} KHÔNG khớp: Kubo={kubo_cid} != tính cục bộ={local_cid}")
    print(f"[OK] CID {label} khớp 100%: Kubo == tính cục bộ ({kubo_cid})")


def fetch_from_kubo(cid: str, kubo_rpc: str = "http://127.0.0.1:5001", *, allow_offline: bool = False) -> Optional[bytes]:
    """DEMO-06: Tải dữ liệu từ IPFS Kubo RPC API (/api/v0/cat) fail-closed khi không bật --offline-demo."""
    query = urllib.parse.urlencode({"arg": str(cid or "").strip(), "offline": "true"})
    url = f"{kubo_rpc.rstrip('/')}/api/v0/cat?{query}"
    req = urllib.request.Request(url, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read()
    except Exception as exc:
        if allow_offline:
            return None
        raise RuntimeError(f"Không thể tải CID={cid} từ IPFS Kubo ({kubo_rpc}): {exc}") from exc


def _sanitize_kubo_filename(filename: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(str(filename or "payload.enc")))
    return cleaned[:128] or "payload.enc"


def verify_kubo_pnet_isolation(
    kubo_rpc: str = "http://127.0.0.1:5001",
    *,
    allow_offline: bool = False,
) -> dict:
    """IPFS-03 / F-03: Enforce Private Kubo Network isolation (Bootstrap == [], Routing.Type == 'none', Peers == 0)."""
    base = kubo_rpc.rstrip("/")
    try:
        cfg_req = urllib.request.Request(f"{base}/api/v0/config/show", method="POST")
        with urllib.request.urlopen(cfg_req, timeout=10) as resp:
            cfg = json.loads(resp.read().decode("utf-8"))
        peers_req = urllib.request.Request(f"{base}/api/v0/swarm/peers", method="POST")
        with urllib.request.urlopen(peers_req, timeout=10) as resp:
            peers_obj = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        if allow_offline:
            return {"isolated": False, "offline": True}
        raise RuntimeError(
            f"[IPFS-03] Không thể xác minh cấu hình Kubo Private Network tại {base}: {exc}"
        ) from exc

    bootstrap = cfg.get("Bootstrap") or []
    routing_type = str((cfg.get("Routing") or {}).get("Type", "") or "").strip().lower()
    peers_list = peers_obj.get("Peers") or []
    if bootstrap or routing_type != "none" or len(peers_list) > 0:
        raise RuntimeError(
            f"[IPFS-03] Phát hiện Kubo không cô lập PNET (Bootstrap={len(bootstrap)}, Routing.Type={routing_type!r}, Peers={len(peers_list)}). "
            "Yêu cầu LIBP2P_FORCE_PNET=1, Bootstrap=[], Routing.Type='none', Peers=0!"
        )
    return {
        "isolated": True,
        "bootstrapCount": 0,
        "routingType": routing_type,
        "peersCount": 0,
    }


def upload_to_kubo(
    data_bytes: bytes,
    filename: str = "payload.enc",
    kubo_rpc: str = "http://127.0.0.1:5001",
    *,
    allow_offline: bool = False,
) -> Optional[str]:
    """DEMO-06: Tải dữ liệu lên IPFS Kubo RPC API (/api/v0/add) fail-closed khi không bật --offline-demo."""
    safe_filename = _sanitize_kubo_filename(filename)
    boundary = "----GenoChainBoundary" + os.urandom(8).hex()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + data_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        f"{kubo_rpc.rstrip('/')}/api/v0/add",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            res_json = json.loads(resp.read().decode("utf-8"))
            cid = res_json.get("Hash")
            if not cid:
                raise ValueError(f"Kubo response missing Hash: {res_json}")
            return str(cid)
    except Exception as exc:
        if allow_offline:
            return None
        raise RuntimeError(f"Không thể ghim {safe_filename} lên IPFS Kubo ({kubo_rpc}): {exc}") from exc


def _escape_pdf_ascii(text: str) -> str:
    clean = (
        str(text or "")
        .replace("\r", " ")
        .replace("\n", " ")
        .encode("ascii", errors="replace")
        .decode("ascii")
    )
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_iso32000_pdf_summary(lines_or_text) -> bytes:
    """
    DEMO-05: Build a structured multi-line ISO 32000-1 PDF-1.4 summary report with exact dynamic /Length,
    xref byte offsets, MediaBox [0 0 612 792], real metadata fields, and zero fabricated Phred Q30 claims.
    """
    if isinstance(lines_or_text, (list, tuple)):
        raw_lines = [str(line) for line in lines_or_text if str(line).strip()]
    else:
        raw_lines = [str(lines_or_text)]
    if not raw_lines:
        raw_lines = ["GenoChain Encrypted Genomic Summary Report"]

    ops = ["BT", "/F1 13 Tf", "54 736 Td", f"({_escape_pdf_ascii(raw_lines[0])}) Tj", "/F1 10 Tf", "16 TL"]
    for line in raw_lines[1:]:
        ops.append(f"T* ({_escape_pdf_ascii(line[:92])}) Tj")
    ops.append("ET")
    stream_bytes = "\n".join(ops).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n"
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> "
            b"/Contents 4 0 R >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def compute_capsule_envelope_mac(
    raw_key_bytes: bytes,
    *,
    version: str,
    algorithm: str,
    owner: str,
    recipient: str,
    timestamp_ms: int,
    key_cipher_hex: str,
    summary_key_cipher_hex: str = "",
) -> str:
    mac_key = hashlib.sha256(b"GENOCHAIN-CAPSULE-MAC-KEY-V1:" + raw_key_bytes).digest()
    canonical = json.dumps(
        [
            "GENOCHAIN-CAPSULE-V2",
            version,
            algorithm,
            owner.lower(),
            recipient.lower(),
            str(timestamp_ms),
            key_cipher_hex.lower(),
            summary_key_cipher_hex.lower(),
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()


def send_signed_tx(w3: Web3, private_key_hex: str, fn_call, *, gas_multiplier: float = 1.30):
    """DEMO-03: Sign every EVM transaction client-side using eth-account (build_transaction -> sign_transaction -> send_raw_transaction)."""
    acct = Account.from_key(private_key_hex)
    sender = Web3.to_checksum_address(acct.address)
    chain_id = int(w3.eth.chain_id)
    nonce = w3.eth.get_transaction_count(sender, "pending")
    est_gas = int(fn_call.estimate_gas({"from": sender}))
    gas_limit = max(est_gas + 25_000, int(est_gas * gas_multiplier))

    latest_blk = w3.eth.get_block("latest")
    base_fee = latest_blk.get("baseFeePerGas")
    tx_params: dict = {
        "from": sender,
        "nonce": nonce,
        "gas": gas_limit,
        "chainId": chain_id,
    }
    if base_fee is not None:
        prio = Web3.to_wei(1.5, "gwei")
        tx_params["maxPriorityFeePerGas"] = prio
        tx_params["maxFeePerGas"] = int(base_fee) * 2 + prio
    else:
        tx_params["gasPrice"] = int(w3.eth.gas_price)

    tx_dict = fn_call.build_transaction(tx_params)
    signed = Account.sign_transaction(tx_dict, private_key=private_key_hex)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
    if int(receipt.status) != 1:
        raise RuntimeError(f"Signed transaction reverted on-chain (tx={Web3.to_hex(tx_hash)})")
    return receipt


def _read_optional_key_file(file_path: Optional[str], env_name: str) -> Optional[str]:
    if file_path and os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as kf:
            val = kf.read().strip()
            if val:
                return val
    env_val = str(os.environ.get(env_name) or "").strip()
    return env_val or None


def resolve_demo_role_keys(chain_id: int, args) -> dict[str, tuple[str, str]]:
    """Resolve >= 5 distinct role private keys (Deployer/Lab, Owner1, Researcher, Owner2, ThirdParty)."""
    overrides = {
        "deployer": _read_optional_key_file(args.deployer_key_file, "DEMO_DEPLOYER_PRIVATE_KEY"),
        "owner1": _read_optional_key_file(args.owner_key_file, "DEMO_OWNER_PRIVATE_KEY"),
        "researcher": _read_optional_key_file(args.researcher_key_file, "DEMO_RESEARCHER_PRIVATE_KEY"),
        "owner2": _read_optional_key_file(args.owner2_key_file, "DEMO_OWNER2_PRIVATE_KEY"),
        "third_party": _read_optional_key_file(args.third_party_key_file, "DEMO_THIRD_PARTY_PRIVATE_KEY"),
    }
    role_names = ("deployer", "owner1", "researcher", "owner2", "third_party")
    resolved: dict[str, tuple[str, str]] = {}
    for idx, role in enumerate(role_names):
        pk = overrides[role]
        if not pk:
            if chain_id != 31337:
                raise RuntimeError(
                    f"Missing explicit private key for role '{role}' on non-local chainId={chain_id}. "
                    "Refusing Hardhat default keys outside chainId 31337."
                )
            pk = LOCAL_HARDHAT_DEV_KEYS[idx]
        addr = Web3.to_checksum_address(Account.from_key(pk).address)
        resolved[role] = (addr, pk)

    distinct_addrs = {pair[0].lower() for pair in resolved.values()}
    if len(distinct_addrs) < 5:
        raise RuntimeError(
            f"DEMO-07 requires >= 5 distinct role accounts (Deployer, Owner1, Owner2, Researcher, ThirdParty); got {len(distinct_addrs)}."
        )
    return resolved


def load_json(filepath: str):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_node_binary() -> str:
    env_node = str(os.environ.get("NODE_BIN") or "").strip()
    if env_node and os.path.isfile(env_node):
        return env_node
    found = shutil.which("node")
    if found:
        return found
    if os.name == "nt":
        for nvm_base in (
            str(os.environ.get("NVM_SYMLINK") or "").strip(),
            str(os.environ.get("NVM_HOME") or "").strip(),
            os.path.join(str(os.environ.get("LOCALAPPDATA") or ""), "nvm"),
        ):
            if not nvm_base or not os.path.isdir(nvm_base):
                continue
            direct_exe = os.path.join(nvm_base, "node.exe")
            if os.path.isfile(direct_exe):
                return direct_exe
            try:
                v22_dirs = sorted(
                    (d for d in os.listdir(nvm_base) if d.lower().startswith("v22.")),
                    reverse=True,
                )
                for vd in v22_dirs:
                    cand = os.path.join(nvm_base, vd, "node.exe")
                    if os.path.isfile(cand):
                        return cand
            except OSError:
                continue
    raise RuntimeError("Node.js binary not found via NODE_BIN, PATH, or NVM_HOME/NVM_SYMLINK for zk_prover_cli.mjs execution.")


VALID_GA4GH_SEX_ENUMS = {"UNKNOWN_SEX", "FEMALE", "MALE", "OTHER_SEX"}
VALID_GA4GH_KARYOTYPE_ENUMS = {
    "UNKNOWN_KARYOTYPE",
    "XX",
    "XY",
    "XO",
    "XXY",
    "XXX",
    "XXYY",
    "XXXY",
    "XXXX",
    "XYY",
    "OTHER_KARYOTYPE",
}
VALID_GA4GH_PROGRESS_STATUS_ENUMS = {
    "UNKNOWN_PROGRESS",
    "IN_PROGRESS",
    "COMPLETED",
    "SOLVED",
    "UNSOLVED",
}
GA4GH_CURIE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*:[A-Za-z0-9_.:-]+$")
GA4GH_ISO8601_CREATED_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
ALLOWED_GENOCHAIN_SCHEMA_VERSIONS = {"2.0", "2.0.0"}
LAYER1_FORBIDDEN_FILE_ATTR_KEYS = {
    "geneSymbol",
    "hgncId",
    "variantId",
    "chromosome",
    "position",
    "zygosity",
    "allelicStateId",
    "cohortTraitLabel",
    "acmgClassification",
    "genomeAssembly",
}
LAYER1_FORBIDDEN_PLAINTEXT_MARKERS = (
    "ALDH2",
    "rs671",
    "111803962",
    "Heterozygous",
    "Vietnamese",
    "Acetaldehyde",
    "HANCESTRO:0755",
    "MRN_",
)
INV11_PATHOLOGICAL_RE = re.compile(r"\b(?:PATHOGENIC|LIKELY_PATHOGENIC|CAUSATIVE|BRCA1|BRCA2)\b", re.IGNORECASE)


def build_demo_phenopacket_pair(
    *,
    pseudonym_subj: str,
    now_iso: str,
    pinned_raw_cid: str,
    pinned_summary_cid: str,
    raw_data_hash: bytes,
    summary_artifact_hash: bytes,
    summary_key: bytes,
    pheno_iv: Optional[bytes] = None,
) -> tuple[dict, dict]:
    """Build the canonical 2-layer GA4GH Phenopackets v2 pair (clinical Layer-2 + encrypted public Layer-1)."""
    ncbitaxon_res = {
        "id": "ncbitaxon",
        "name": "NCBI Organismal Classification",
        "url": "http://purl.obolibrary.org/obo/ncbitaxon.owl",
        "version": "2024-04",
        "namespacePrefix": "NCBITaxon",
        "iriPrefix": "http://purl.obolibrary.org/obo/NCBITaxon_",
    }
    hancestro_res = {
        "id": "hancestro",
        "name": "Human Ancestry Ontology",
        "url": "http://purl.obolibrary.org/obo/hancestro.owl",
        "version": "2025-04-01",
        "namespacePrefix": "HANCESTRO",
        "iriPrefix": "http://purl.obolibrary.org/obo/HANCESTRO_",
    }
    hp_res = {
        "id": "hp",
        "name": "Human Phenotype Ontology",
        "url": "http://purl.obolibrary.org/obo/hp.owl",
        "version": "2024-04-26",
        "namespacePrefix": "HP",
        "iriPrefix": "http://purl.obolibrary.org/obo/HP_",
    }
    hgnc_res = {
        "id": "hgnc",
        "name": "HUGO Gene Nomenclature Committee",
        "url": "https://www.genenames.org",
        "version": "2024-04",
        "namespacePrefix": "HGNC",
        "iriPrefix": "https://www.genenames.org/data/gene-symbol-report/#!/hgnc_id/HGNC:",
    }
    geno_res = {
        "id": "geno",
        "name": "Genotype Ontology",
        "url": "http://purl.obolibrary.org/obo/geno.owl",
        "version": "2023-10-08",
        "namespacePrefix": "GENO",
        "iriPrefix": "http://purl.obolibrary.org/obo/GENO_",
    }
    clinical_meta_obj = {
        "id": f"clinical-{pseudonym_subj}",
        "files": [
            {
                "uri": f"ipfs://{pinned_raw_cid}",
                "individualToFileIdentifiers": {pseudonym_subj: f"{pseudonym_subj}.vcf"},
                "fileAttributes": {
                    "fileFormat": "VCF v4.2",
                    "genomeAssembly": "GRCh38",
                    "isEncrypted": "true",
                    "encryptionAlgorithm": "AES-256-GCM",
                    "rawDataHash": f"0x{raw_data_hash.hex()}",
                    "cohortTraitLabel": "Acetaldehyde Metabolism Polymorphism",
                    "geneSymbol": "ALDH2",
                    "hgncId": "HGNC:404",
                    "variantId": "rs671",
                    "chromosome": "chr12",
                    "position": "111803962",
                    "zygosity": "0/1 Heterozygous",
                    "allelicStateId": "GENO:0000135",
                    "acmgClassification": "BENIGN",
                },
            }
        ],
        "subject": {
            "id": pseudonym_subj,
            "sex": "UNKNOWN_SEX",
            "karyotypicSex": "UNKNOWN_KARYOTYPE",
            "taxonomy": {"id": "NCBITaxon:9606", "label": "Homo sapiens"},
        },
        "phenotypicFeatures": [
            {"type": {"id": "HP:0001939", "label": "Acetaldehyde Metabolism Polymorphism"}, "excluded": False},
            {"type": {"id": "HANCESTRO:0755", "label": "Vietnamese Kinh"}, "excluded": False},
        ],
        "diseases": [],
        "interpretations": [],
        "metaData": {
            "created": now_iso,
            "createdBy": "GenomicsBlockchainRegistry_v2",
            "resources": [ncbitaxon_res, hancestro_res, hp_res, hgnc_res, geno_res],
            "phenopacketSchemaVersion": "2.0.0",
        },
    }
    clinical_meta_bytes = json.dumps(clinical_meta_obj, separators=(",", ":")).encode("utf-8")
    iv = pheno_iv if pheno_iv is not None else os.urandom(12)
    enc_clinical_hex = (
        iv + AESGCM(summary_key).encrypt(iv, clinical_meta_bytes, b"GENOCHAIN-AES256GCM-SINGLE-V1")
    ).hex()
    public_meta_obj = {
        "id": f"public-cohort-{pseudonym_subj[:16]}",
        "files": [
            {
                "uri": f"ipfs://{pinned_raw_cid}",
                "fileAttributes": {
                    "fileFormat": "VCF v4.2",
                    "isEncrypted": "true",
                    "encryptionAlgorithm": "AES-256-GCM",
                    "rawDataHash": f"0x{raw_data_hash.hex()}",
                },
            },
            {
                "uri": f"ipfs://{pinned_summary_cid}",
                "fileAttributes": {
                    "fileFormat": "application/pdf",
                    "isEncrypted": "true",
                    "encryptionAlgorithm": "AES-256-GCM",
                    "summaryDataHash": f"0x{summary_artifact_hash.hex()}",
                },
            },
        ],
        "subject": {
            "id": pseudonym_subj,
            "sex": "UNKNOWN_SEX",
            "karyotypicSex": "UNKNOWN_KARYOTYPE",
            "taxonomy": {"id": "NCBITaxon:9606", "label": "Homo sapiens"},
        },
        "phenotypicFeatures": [],
        "metaData": {
            "created": now_iso,
            "createdBy": "GenoChain Two-Layer GA4GH Pipeline",
            "resources": [ncbitaxon_res],
            "phenopacketSchemaVersion": "2.0.0",
            "externalReferences": [
                {"id": "GENOMICS_BLOCKCHAIN_INTEGRITY", "description": f"SHA-256 rawDataHash: 0x{raw_data_hash.hex()}"},
                {"id": "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2", "description": f"AES-256-GCM:{enc_clinical_hex}"},
            ],
        },
    }
    return clinical_meta_obj, public_meta_obj


def resolve_ga4gh_interpretation_progress_status(interp: dict) -> tuple[bool, str]:
    """Resolve proto3 Interpretation.progressStatus without mutating caller input (omitted -> UNKNOWN_PROGRESS)."""
    if not isinstance(interp, dict):
        return False, "Interpretation must be an object"
    if "progressStatus" not in interp or interp["progressStatus"] is None:
        return True, "UNKNOWN_PROGRESS"
    raw = interp["progressStatus"]
    if not isinstance(raw, str) or raw not in VALID_GA4GH_PROGRESS_STATUS_ENUMS:
        return False, f"Invalid GA4GH interpretations[].progressStatus enum: {raw!r}"
    return True, raw


def normalize_ga4gh_phenopacket_v2(phenopacket: dict) -> dict:
    """Return a deep copy with GA4GH proto3 Interpretation.progressStatus defaults materialized as UNKNOWN_PROGRESS."""
    normalized = copy.deepcopy(phenopacket)
    if isinstance(normalized, dict) and isinstance(normalized.get("interpretations"), list):
        for interp in normalized["interpretations"]:
            if isinstance(interp, dict) and ("progressStatus" not in interp or interp["progressStatus"] is None):
                interp["progressStatus"] = "UNKNOWN_PROGRESS"
    return normalized


def _validate_ga4gh_ontology_class(obj, field_path: str, errors: list[str], curies_out: list[str]) -> None:
    if not isinstance(obj, dict):
        errors.append(f"{field_path} must be an OntologyClass object")
        return
    oid = obj.get("id")
    if not isinstance(oid, str) or not GA4GH_CURIE_RE.match(oid):
        errors.append(f"{field_path}.id must be a valid non-empty CURIE (prefix:localId), got {oid!r}")
    else:
        curies_out.append(oid)
    lbl = obj.get("label")
    if not isinstance(lbl, str) or not lbl.strip():
        errors.append(f"{field_path}.label must be a non-empty string")


def validate_ga4gh_phenopacket_v2_schema(phenopacket: dict) -> tuple[bool, list[str]]:
    """Pure, non-mutating GA4GH Phenopackets v2 protobuf schema validator."""
    errors: list[str] = []
    if not isinstance(phenopacket, dict):
        return False, ["Phenopacket must be a JSON object"]
    if "schemaVersion" in phenopacket:
        errors.append("Top-level 'schemaVersion' is invalid in GA4GH v2 (use metaData.phenopacketSchemaVersion)")
    if "diagnosis" in phenopacket:
        errors.append("Top-level 'diagnosis' is invalid in GA4GH v2 (use interpretations[].diagnosis)")
    if not isinstance(phenopacket.get("id"), str) or not phenopacket["id"].strip():
        errors.append("Missing required non-empty string field: id")

    curies_to_check: list[str] = []

    # subject and subject.taxonomy are OPTIONAL in the GA4GH Phenopackets v2 proto
    subj = phenopacket.get("subject")
    if subj is not None:
        if not isinstance(subj, dict):
            errors.append("subject must be an object when provided")
        else:
            if not isinstance(subj.get("id"), str) or not subj["id"].strip():
                errors.append("subject.id must be a non-empty string when subject is present")
            if "sex" in subj and subj["sex"] is not None:
                if not isinstance(subj["sex"], str) or subj["sex"] not in VALID_GA4GH_SEX_ENUMS:
                    errors.append(f"Invalid GA4GH subject.sex enum: {subj['sex']!r}")
            if "karyotypicSex" in subj and subj["karyotypicSex"] is not None:
                if not isinstance(subj["karyotypicSex"], str) or subj["karyotypicSex"] not in VALID_GA4GH_KARYOTYPE_ENUMS:
                    errors.append(f"Invalid GA4GH subject.karyotypicSex enum: {subj['karyotypicSex']!r}")
            if "ancestry" in subj:
                errors.append("subject must not contain non-standard 'ancestry' field")
            if "bloodGroup" in subj:
                errors.append("subject must not contain non-standard 'bloodGroup' field")
            tax = subj.get("taxonomy")
            if tax is not None:
                _validate_ga4gh_ontology_class(tax, "subject.taxonomy", errors, curies_to_check)

    # phenotypicFeatures is OPTIONAL (0..*) in GA4GH Phenopackets v2; validate list & elements ONLY when present
    if "phenotypicFeatures" in phenopacket and phenopacket["phenotypicFeatures"] is not None:
        pheno_features = phenopacket["phenotypicFeatures"]
        if not isinstance(pheno_features, list):
            errors.append("phenotypicFeatures must be a list when provided")
        else:
            for idx, feat in enumerate(pheno_features):
                if not isinstance(feat, dict):
                    errors.append(f"phenotypicFeatures[{idx}] must be an object")
                    continue
                _validate_ga4gh_ontology_class(feat.get("type"), f"phenotypicFeatures[{idx}].type", errors, curies_to_check)
                if "excluded" in feat and not isinstance(feat["excluded"], bool):
                    errors.append(f"phenotypicFeatures[{idx}].excluded must be a boolean")

    if "files" in phenopacket and phenopacket["files"] is not None:
        files = phenopacket["files"]
        if not isinstance(files, list):
            errors.append("files must be a list when provided")
        else:
            for idx, fentry in enumerate(files):
                if not isinstance(fentry, dict) or not isinstance(fentry.get("uri"), str) or not fentry["uri"].strip():
                    errors.append(f"files[{idx}].uri must be a non-empty string")
                elif "fileAttributes" in fentry:
                    attrs = fentry["fileAttributes"]
                    if not isinstance(attrs, dict) or any(
                        not isinstance(k, str) or not isinstance(v, str) for k, v in attrs.items()
                    ):
                        errors.append(f"files[{idx}].fileAttributes must be map<string, string>")

    if "diseases" in phenopacket and phenopacket["diseases"] is not None:
        diseases = phenopacket["diseases"]
        if not isinstance(diseases, list):
            errors.append("diseases must be a list when provided")
        else:
            for idx, dentry in enumerate(diseases):
                if not isinstance(dentry, dict):
                    errors.append(f"diseases[{idx}] must be an object")
                    continue
                _validate_ga4gh_ontology_class(dentry.get("term"), f"diseases[{idx}].term", errors, curies_to_check)

    if "interpretations" in phenopacket and phenopacket["interpretations"] is not None:
        interps = phenopacket["interpretations"]
        if not isinstance(interps, list):
            errors.append("interpretations must be a list when provided")
        else:
            for idx, interp in enumerate(interps):
                if not isinstance(interp, dict):
                    errors.append(f"interpretations[{idx}] must be an object")
                    continue
                if not isinstance(interp.get("id"), str) or not interp["id"].strip():
                    errors.append(f"interpretations[{idx}].id must be a non-empty string")
                ok_prog, prog_or_err = resolve_ga4gh_interpretation_progress_status(interp)
                if not ok_prog:
                    errors.append(f"interpretations[{idx}]: {prog_or_err}")
                if "diagnosis" in interp and interp["diagnosis"] is not None:
                    diag = interp["diagnosis"]
                    if not isinstance(diag, dict):
                        errors.append(f"interpretations[{idx}].diagnosis must be an object")
                    else:
                        _validate_ga4gh_ontology_class(
                            diag.get("disease"),
                            f"interpretations[{idx}].diagnosis.disease",
                            errors,
                            curies_to_check,
                        )

    meta = phenopacket.get("metaData")
    if not isinstance(meta, dict):
        errors.append("metaData object is required")
    else:
        created_val = meta.get("created")
        created_ok = False
        if isinstance(created_val, str):
            trimmed_created = created_val.strip()
            if GA4GH_ISO8601_CREATED_RE.match(trimmed_created):
                try:
                    iso_candidate = trimmed_created[:-1] + "+00:00" if trimmed_created.endswith("Z") else trimmed_created
                    datetime.fromisoformat(iso_candidate)
                    created_ok = True
                except ValueError:
                    created_ok = False
        if not created_ok:
            errors.append("Missing or invalid calendar ISO-8601 metaData.created timestamp")
        created_by_val = meta.get("createdBy")
        if not isinstance(created_by_val, str) or not created_by_val.strip():
            errors.append("Missing required non-empty metaData.createdBy string")
        schema_ver = meta.get("phenopacketSchemaVersion")
        if not isinstance(schema_ver, str) or schema_ver not in ALLOWED_GENOCHAIN_SCHEMA_VERSIONS:
            errors.append(f"Invalid metaData.phenopacketSchemaVersion: {schema_ver!r}")
        resources = meta.get("resources")
        if not isinstance(resources, list) or len(resources) == 0:
            errors.append("metaData.resources must be a non-empty list")
        else:
            declared_prefixes: set[str] = set()
            for idx, res in enumerate(resources):
                if not isinstance(res, dict):
                    errors.append(f"metaData.resources[{idx}] must be an object")
                    continue
                for req_k in ("id", "name", "url", "version", "namespacePrefix", "iriPrefix"):
                    if not isinstance(res.get(req_k), str) or not res[req_k].strip():
                        errors.append(f"metaData.resources[{idx}].{req_k} must be a non-empty string")
                if isinstance(res.get("namespacePrefix"), str) and res["namespacePrefix"].strip():
                    declared_prefixes.add(res["namespacePrefix"].strip())

            for curie in curies_to_check:
                if ":" in curie:
                    ns = curie.split(":", 1)[0]
                    if ns not in declared_prefixes:
                        errors.append(f"Undeclared CURIE namespace prefix '{ns}' for '{curie}' in metaData.resources")

    return (len(errors) == 0), errors


def _redact_encrypted_refs_for_text(value):
    """Deep-copy arbitrary JSON/Python objects safely while redacting encrypted Phenopacket envelopes."""
    def _norm(node):
        if isinstance(node, dict):
            return {str(k): _norm(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [_norm(v) for v in node]
        if isinstance(node, (str, int, float, bool)) or node is None:
            return node
        return repr(node)

    sanitized = _norm(value)
    if isinstance(sanitized, dict):
        meta = sanitized.get("metaData")
        if isinstance(meta, dict):
            ext_refs = meta.get("externalReferences")
            if isinstance(ext_refs, list):
                for ref in ext_refs:
                    if isinstance(ref, dict) and ref.get("id") == "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2":
                        ref["description"] = "AES-256-GCM:<CIPHERTEXT_REDACTED>"
    return sanitized


def validate_genochain_demo_policy(phenopacket: dict, *, layer: Optional[str] = None) -> tuple[bool, list[str]]:
    """GenoChain project policy validator (2.0/2.0.0 compat, HANCESTRO:0755 clinical, benign omits diagnosis, Layer-1 0 PII, INV-11)."""
    errors: list[str] = []
    if not isinstance(phenopacket, dict):
        return False, ["Phenopacket must be a JSON object"]

    raw_meta = phenopacket.get("metaData")
    if not isinstance(raw_meta, dict):
        errors.append("GenoChain policy requires metaData object")
        meta = {}
    else:
        meta = raw_meta

    schema_ver = meta.get("phenopacketSchemaVersion")
    if not isinstance(schema_ver, str) or schema_ver not in ALLOWED_GENOCHAIN_SCHEMA_VERSIONS:
        errors.append(f"GenoChain policy requires metaData.phenopacketSchemaVersion in {sorted(ALLOWED_GENOCHAIN_SCHEMA_VERSIONS)}, got {schema_ver!r}")

    raw_ext_refs = meta.get("externalReferences")
    if raw_ext_refs is not None and not isinstance(raw_ext_refs, list):
        errors.append("metaData.externalReferences must be a list when provided")
        ext_refs = []
    else:
        ext_refs = raw_ext_refs or []

    has_enc_ref = any(isinstance(r, dict) and r.get("id") == "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2" for r in ext_refs)
    raw_id = phenopacket.get("id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        errors.append("GenoChain policy requires non-empty string id")
        pkt_id = ""
    else:
        pkt_id = raw_id
    resolved_layer = layer if (isinstance(layer, str) and layer in ("clinical", "public")) else (
        "public" if (pkt_id.startswith("public-cohort-") or has_enc_ref) else "clinical"
    )

    # Benign sample policy: omit diagnosis & diseases
    diseases_raw = phenopacket.get("diseases")
    if diseases_raw is not None and (not isinstance(diseases_raw, list) or len(diseases_raw) > 0):
        errors.append("Benign GenoChain demo Phenopacket must omit non-empty diseases[]")
    if "diagnosis" in phenopacket:
        errors.append("Benign GenoChain demo Phenopacket must omit diagnosis")
    interps_raw = phenopacket.get("interpretations")
    if interps_raw is not None:
        if not isinstance(interps_raw, list):
            errors.append("interpretations must be a list when provided")
        else:
            for idx, interp in enumerate(interps_raw):
                if not isinstance(interp, dict):
                    errors.append(f"interpretations[{idx}] must be an object")
                    continue
                if "diagnosis" in interp:
                    errors.append(f"Benign GenoChain demo Phenopacket interpretations[{idx}] must omit diagnosis")

    # INV-11: zero pathological / causative disease claims
    sanitized_for_text = _redact_encrypted_refs_for_text(phenopacket)
    plaintext_dump = json.dumps(sanitized_for_text, allow_nan=True)
    if INV11_PATHOLOGICAL_RE.search(plaintext_dump):
        errors.append("INV-11 violation: pathological or clinical-cancer term detected in Phenopacket")

    raw_files = phenopacket.get("files")
    if raw_files is not None and not isinstance(raw_files, list):
        errors.append("files must be a list when provided")
        files = []
    else:
        files = raw_files or []
    for fidx, fentry in enumerate(files):
        if not isinstance(fentry, dict):
            errors.append(f"files[{fidx}] must be an object")
            continue
        raw_attrs = fentry.get("fileAttributes")
        if "fileAttributes" in fentry and raw_attrs is not None and not isinstance(raw_attrs, dict):
            errors.append(f"files[{fidx}].fileAttributes must be an object")
            attrs = {}
        else:
            attrs = raw_attrs if isinstance(raw_attrs, dict) else {}
        raw_acmg = attrs.get("acmgClassification")
        if raw_acmg is not None and not isinstance(raw_acmg, str):
            errors.append(f"files[{fidx}].fileAttributes.acmgClassification must be a string")
        elif isinstance(raw_acmg, str) and raw_acmg.strip().upper() in {"PATHOGENIC", "LIKELY_PATHOGENIC"}:
            errors.append(f"INV-11 violation: files[{fidx}].fileAttributes.acmgClassification={raw_acmg.strip().upper()!r} is forbidden")

    raw_pf = phenopacket.get("phenotypicFeatures")
    if raw_pf is not None and not isinstance(raw_pf, list):
        errors.append("phenotypicFeatures must be a list when provided")
        pheno_features = []
    else:
        pheno_features = raw_pf or []

    if resolved_layer == "clinical":
        if not any(
            isinstance(f, dict) and isinstance(f.get("type"), dict) and f["type"].get("id") == "HANCESTRO:0755"
            for f in pheno_features
        ):
            errors.append("Clinical Layer-2 Phenopacket must include HANCESTRO:0755 ancestry feature")
        if any(
            isinstance(f, dict) and isinstance(f.get("type"), dict) and str(f["type"].get("id") or "").startswith("SO:")
            for f in pheno_features
        ):
            errors.append("Clinical Layer-2 phenotypicFeatures must not place Sequence Ontology SO:* codes as phenotypes")
        if not files or not isinstance(files[0], dict):
            errors.append("Clinical Layer-2 Phenopacket requires at least one file entry")
        else:
            attrs = files[0].get("fileAttributes") if isinstance(files[0].get("fileAttributes"), dict) else {}
            if attrs.get("isEncrypted") != "true" or attrs.get("encryptionAlgorithm") != "AES-256-GCM":
                errors.append("Clinical Layer-2 fileAttributes must declare AES-256-GCM encrypted payload")
    else:
        # Layer-1 public shell: 0 PII / 0 sensitive clinical traits
        if len(pheno_features) > 0:
            errors.append("Layer-1 public Phenopacket must have empty phenotypicFeatures[]")
        if "subject" in phenopacket and phenopacket["subject"] is not None:
            subj = phenopacket["subject"]
            if not isinstance(subj, dict):
                errors.append("Layer-1 subject must be an object when provided")
            else:
                raw_sid = subj.get("id")
                sid = raw_sid if isinstance(raw_sid, str) else ""
                if not isinstance(raw_sid, str) or not (sid.startswith("ANON_") or sid.startswith("COHORT_")):
                    errors.append(f"Layer-1 subject.id must be pseudonymous (ANON_*/COHORT_*), got {raw_sid!r}")
        for fidx, fentry in enumerate(files):
            if not isinstance(fentry, dict):
                continue
            if "individualToFileIdentifiers" in fentry:
                errors.append(f"Layer-1 files[{fidx}] must omit individualToFileIdentifiers")
            attrs = fentry.get("fileAttributes") if isinstance(fentry.get("fileAttributes"), dict) else {}
            leaked_keys = sorted(k for k in attrs.keys() if isinstance(k, str) and k in LAYER1_FORBIDDEN_FILE_ATTR_KEYS)
            if leaked_keys:
                errors.append(f"Layer-1 files[{fidx}].fileAttributes leaked sensitive keys: {leaked_keys}")
        for marker in LAYER1_FORBIDDEN_PLAINTEXT_MARKERS:
            if marker in plaintext_dump:
                errors.append(f"Layer-1 public Phenopacket leaked sensitive plaintext marker {marker!r}")
        enc_desc = next(
            (
                r.get("description")
                for r in ext_refs
                if isinstance(r, dict) and r.get("id") == "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2" and isinstance(r.get("description"), str)
            ),
            "",
        )
        if not enc_desc.startswith("AES-256-GCM:") or len(enc_desc) <= len("AES-256-GCM:") + 24:
            errors.append("Layer-1 public Phenopacket missing valid GENOCHAIN_ENCRYPTED_PHENOPACKET_V2 AES-256-GCM envelope")

    return (len(errors) == 0), errors


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="GenoChain - Kịch bản Demo End-to-End Web3.py Ký số Raw TX, IPFS Kubo PNET & Groth16 ZK Proof"
    )
    parser.add_argument(
        "--offline-demo",
        action="store_true",
        help="Cho phép kiểm tra ngoại tuyến ABI & Mật mã học khi chưa khởi động RPC/IPFS node",
    )
    parser.add_argument(
        "--rpc-url",
        default=os.getenv("RPC_URL", "http://127.0.0.1:8545"),
        help="EVM RPC endpoint URL (mặc định: http://127.0.0.1:8545)",
    )
    parser.add_argument(
        "--kubo-rpc",
        default=os.getenv("KUBO_RPC_URL", "http://127.0.0.1:5001"),
        help="Local Private IPFS Kubo RPC endpoint URL (mặc định: http://127.0.0.1:5001)",
    )
    parser.add_argument("--price-geno", type=float, default=float(os.getenv("DEMO_PRICE_GENO", "100")))
    parser.add_argument("--burn-geno", type=float, default=float(os.getenv("DEMO_BURN_GENO", "50")))
    parser.add_argument("--dispute-window-sec", type=int, default=int(os.getenv("DEMO_DISPUTE_WINDOW_SEC", "86400")))
    parser.add_argument("--access-duration-days", type=int, default=int(os.getenv("DEMO_ACCESS_DURATION_DAYS", "30")))
    parser.add_argument("--royalty-bps", type=int, default=int(os.getenv("DEMO_ROYALTY_BPS", "1000")))
    parser.add_argument("--zk-reward-geno", type=float, default=float(os.getenv("DEMO_ZK_REWARD_GENO", "15")))
    parser.add_argument("--deployer-key-file", default=None)
    parser.add_argument("--owner-key-file", default=None)
    parser.add_argument("--owner2-key-file", default=None)
    parser.add_argument("--researcher-key-file", default=None)
    parser.add_argument("--third-party-key-file", default=None)
    args = parser.parse_args()

    print("=" * 80)
    print("  GENOCHAIN PROTOCOL - DECENTRALIZED GENOMIC DATA INFRASTRUCTURE")
    print("  WEB3.PY PRODUCTION INTERACTION SCRIPT & VERIFICATION ENGINE")
    print("  CRYPTOGRAPHY: HYBRID ASYMMETRIC KEY WRAPPING (AES-256-GCM + RSA-OAEP-2048)")
    print("  STANDARDS: GA4GH PHENOPACKETS v2 • EIP-2981 SECONDARY ROYALTY • GROTH16 BN254")
    print("  CORE INVARIANT: ZERO PLAINTEXT SENSITIVE DATA ON IPFS / BLOCKCHAIN")
    print("=" * 80)

    offline_allowed = bool(args.offline_demo)
    rpc_url = args.rpc_url
    kubo_rpc = args.kubo_rpc.rstrip("/")
    if offline_allowed:
        print("=" * 80)
        print("[WARNING: --offline-demo MODE — NO LIVE EVM TRANSACTIONS OR LIVE IPFS PINS EXECUTED]")
        print("=" * 80)
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    contracts_dir = os.path.join(base_dir, "frontend", "src", "contracts")

    addr_path = os.path.join(contracts_dir, "contractAddresses.json")
    token_abi_path = os.path.join(contracts_dir, "GenomicTokenABI.json")
    nft_abi_path = os.path.join(contracts_dir, "GenomicNFTABI.json")
    registry_abi_path = os.path.join(contracts_dir, "GenomicsRegistryABI.json")
    zk_abi_path = os.path.join(contracts_dir, "GenomicZkVerifierABI.json")

    if not all(os.path.exists(p) for p in [addr_path, token_abi_path, nft_abi_path, registry_abi_path, zk_abi_path]):
        print("[-] Thiếu file ABI hoặc địa chỉ contract. Hãy chạy deploy script trước!", file=sys.stderr)
        sys.exit(1)

    addresses = load_json(addr_path)
    token_abi = load_json(token_abi_path)
    nft_abi = load_json(nft_abi_path)
    registry_abi = load_json(registry_abi_path)
    zk_abi = load_json(zk_abi_path)

    token_addr = Web3.to_checksum_address(addresses["GenomicToken"])
    nft_addr = Web3.to_checksum_address(addresses["GenomicNFT"])
    registry_addr = Web3.to_checksum_address(addresses["GenomicsRegistry"])

    print(f"\n[+] Địa chỉ GenomicToken     : {token_addr}")
    print(f"[+] Địa chỉ GenomicNFT       : {nft_addr}")
    print(f"[+] Địa chỉ GenomicsRegistry : {registry_addr}")

    token_contract = w3.eth.contract(address=token_addr, abi=token_abi)
    nft_contract = w3.eth.contract(address=nft_addr, abi=nft_abi)
    registry_contract = w3.eth.contract(address=registry_addr, abi=registry_abi)

    print("\n[+] Kiểm tra tính hợp lệ của ABI và các hàm nghiệp vụ trên Web3.py:")
    for req_fn in (
        "registerGenomicData",
        "registerGenomicDataBundle",
        "commitGenomicData",
        "revealAndRegisterGenomicDataBundle",
        "grantAccess",
        "grantAccessWithEscrow",
        "confirmCapsuleAndReleaseEscrow",
        "claimEscrowRefund",
        "escrowDeposits",
        "storeTransformedCapsule",
        "getTransformedCapsule",
        "updateDataStatus",
        "updateDataPrice",
        "grantDirectAccess",
        "getGenomicData",
        "getArtifactHashes",
        "getDataItemsPaginated",
        "registerResearcherPublicKey",
        "researcherPublicKeys",
        "verifyDatasetTraitPossession",
        "verifyDatasetBoundTrait",
        "hasDonorClaimedZkBounty",
    ):
        assert hasattr(registry_contract.functions, req_fn), f"Missing {req_fn}"
    assert hasattr(token_contract.functions, "faucet"), "Missing faucet"
    assert hasattr(token_contract.functions, "burn"), "Missing burn"
    print("    [OK] registerGenomicData(...) & registerGenomicDataBundle(...) [Canonical & Atomic Bundle]")
    print("    [OK] grantAccess(uint256,uint256) & grantAccessWithEscrow(uint256,uint256,uint256)")
    print("    [OK] storeTransformedCapsule(uint256,address,string) [Hybrid Asymmetric Key Wrapping AES-256-GCM + RSA-OAEP-2048]")
    print("    [OK] getGenomicData(uint256), getArtifactHashes(uint256) & researcherPublicKeys(address)")
    print("    [OK] verifyDatasetBoundTrait(uint256,bytes32) & claimDatasetAttestedZkBounty(...) [Groth16 BN254]")

    if offline_allowed:
        # DEMO-06: Run full offline cryptographic, shared Phenopacket pair, split schema/policy validators & negative self-tests
        test_pdf = build_iso32000_pdf_summary(["GenoChain Offline Self-Test", "Line 2: Structured ISO 32000 PDF"])
        assert test_pdf.startswith(b"%PDF-1.4") and b"T* (Line 2:" in test_pdf
        off_aes_key = AESGCM.generate_key(bit_length=256)
        off_iv = os.urandom(12)
        off_plain = b"GENOCHAIN_OFFLINE_AES256GCM_SELF_TEST"
        off_ct = AESGCM(off_aes_key).encrypt(off_iv, off_plain, b"GENOCHAIN-AES256GCM-SINGLE-V1")
        assert AESGCM(off_aes_key).decrypt(off_iv, off_ct, b"GENOCHAIN-AES256GCM-SINGLE-V1") == off_plain
        off_rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        off_oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        off_wrapped = off_rsa_priv.public_key().encrypt(off_aes_key, off_oaep)
        assert off_rsa_priv.decrypt(off_wrapped, off_oaep) == off_aes_key
        off_private_salt = os.urandom(32)
        off_tag = Web3.keccak(
            abi_encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", off_private_salt])
        )
        assert len(off_tag) == 32

        off_raw_hash = compute_raw_hash(off_ct)
        off_sum_hash = compute_raw_hash(test_pdf)
        off_raw_cid = compute_ipfs_cidv0(off_ct)
        off_sum_cid = compute_ipfs_cidv0(test_pdf)
        off_subj = f"ANON_{hashlib.sha256(b'OFFLINE_DEMO:' + off_raw_hash).hexdigest()[:32]}"
        off_sum_key = AESGCM.generate_key(bit_length=256)
        off_clinical, off_public = build_demo_phenopacket_pair(
            pseudonym_subj=off_subj,
            now_iso=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            pinned_raw_cid=off_raw_cid,
            pinned_summary_cid=off_sum_cid,
            raw_data_hash=off_raw_hash,
            summary_artifact_hash=off_sum_hash,
            summary_key=off_sum_key,
        )

        # Positive validation: both clinical & public layers pass GA4GH v2 schema + GenoChain policy
        ok_clin_schema, errs_clin_schema = validate_ga4gh_phenopacket_v2_schema(off_clinical)
        assert ok_clin_schema, f"Clinical GA4GH v2 schema failed: {errs_clin_schema}"
        ok_pub_schema, errs_pub_schema = validate_ga4gh_phenopacket_v2_schema(off_public)
        assert ok_pub_schema, f"Public GA4GH v2 schema failed: {errs_pub_schema}"
        ok_clin_pol, errs_clin_pol = validate_genochain_demo_policy(off_clinical, layer="clinical")
        assert ok_clin_pol, f"Clinical GenoChain policy failed: {errs_clin_pol}"
        ok_pub_pol, errs_pub_pol = validate_genochain_demo_policy(off_public, layer="public")
        assert ok_pub_pol, f"Public GenoChain policy failed: {errs_pub_pol}"

        # Pure GA4GH v2 proto allows omitting optional `subject` & `taxonomy` while requiring created, createdBy & non-empty resources
        minimal_ga4gh = {
            "id": "ga4gh-minimal-no-subject",
            "phenotypicFeatures": [],
            "metaData": {
                "created": "2026-11-30T00:00:00Z",
                "createdBy": "GenoChain-Offline-Demo",
                "phenopacketSchemaVersion": "2.0",
                "resources": [off_clinical["metaData"]["resources"][0]],
            },
        }
        ok_min, errs_min = validate_ga4gh_phenopacket_v2_schema(minimal_ga4gh)
        assert ok_min, f"Minimal GA4GH v2 packet without optional subject/taxonomy should pass schema: {errs_min}"

        # Negative test 1: Layer-1 public leak (geneSymbol + phenotypicFeatures) MUST fail GenoChain policy
        leaked_public = json.loads(json.dumps(off_public))
        leaked_public["files"][0]["fileAttributes"]["geneSymbol"] = "ALDH2"
        leaked_public["phenotypicFeatures"] = [{"type": {"id": "NCBITaxon:9606", "label": "Homo sapiens"}, "excluded": False}]
        neg1_ok, neg1_errs = validate_genochain_demo_policy(leaked_public, layer="public")
        assert not neg1_ok and neg1_errs, "Negative test 1 failed: Layer-1 PII/trait leak was not rejected"

        # Negative test 2: INV-11 pathological claim + diagnosis MUST fail GenoChain policy
        bad_clinical = json.loads(json.dumps(off_clinical))
        bad_clinical["files"][0]["fileAttributes"]["acmgClassification"] = "PATHOGENIC"
        bad_clinical["diseases"] = [{"term": {"id": "MONDO:0000001", "label": "Pathological"}}]
        neg2_ok, neg2_errs = validate_genochain_demo_policy(bad_clinical, layer="clinical")
        assert not neg2_ok and neg2_errs, "Negative test 2 failed: INV-11 PATHOGENIC / diseases was not rejected"

        # Negative test 3: Invalid GA4GH v2 schema (missing id/created/createdBy, empty resources, or diagnosis without disease) MUST fail
        for bad_schema_case in (
            {"phenotypicFeatures": [], "metaData": {"phenopacketSchemaVersion": "1.0", "resources": []}},
            {**minimal_ga4gh, "metaData": {**minimal_ga4gh["metaData"], "created": ""}},
            {**minimal_ga4gh, "metaData": {k: v for k, v in minimal_ga4gh["metaData"].items() if k != "createdBy"}},
            {**minimal_ga4gh, "metaData": {**minimal_ga4gh["metaData"], "resources": []}},
            {**minimal_ga4gh, "interpretations": [{"id": "interp-1", "diagnosis": {"genomicInterpretations": []}}]},
        ):
            neg3_ok, neg3_errs = validate_ga4gh_phenopacket_v2_schema(bad_schema_case)
            assert not neg3_ok and neg3_errs, f"Negative schema case unexpectedly passed: {bad_schema_case}"

        print(
            "[*] Chế độ --offline-demo: Xác nhận ABI binding, PDF-1.4 đa dòng, AES-256-GCM, RSA-OAEP-2048, "
            "CSPRNG blind tag, Phenopacket v2 cặp 2 lớp & 3 ca phủ định đạt chuẩn 100% (0 giao dịch EVM)."
        )
        return

    if not w3.is_connected():
        print(
            f"\n[FAIL] Không thể kết nối RPC Node tại {rpc_url} (fail-closed; truyền --offline-demo nếu chỉ kiểm tra ngoại tuyến).",
            file=sys.stderr,
        )
        sys.exit(1)

    chain_id = int(w3.eth.chain_id)
    pnet_status = verify_kubo_pnet_isolation(kubo_rpc, allow_offline=offline_allowed)
    if pnet_status.get("isolated"):
        print(
            f"[+] Đã xác minh Kubo Private Network cô lập 100% (Bootstrap=0, Routing.Type={pnet_status['routingType']!r}, Peers={pnet_status['peersCount']})"
        )
    roles = resolve_demo_role_keys(chain_id, args)
    deployer, deployer_pk = roles["deployer"]
    data_owner, owner1_pk = roles["owner1"]
    researcher, researcher_pk = roles["researcher"]
    secondary_owner, owner2_pk = roles["owner2"]
    third_party, third_party_pk = roles["third_party"]

    if len(w3.eth.accounts) > 0 and len(w3.eth.accounts) < 4:
        print(f"[-] DEMO-07 yêu cầu tối thiểu >= 4 tài khoản phân biệt (hiện có {len(w3.eth.accounts)}).", file=sys.stderr)
        sys.exit(1)

    print(f"\n[+] Đang chạy giao dịch ký số raw transaction (eth-account) trên EVM ChainId={chain_id}, Block #{w3.eth.block_number}")
    print(f"    - Deployer / Lab : {deployer}")
    print(f"    - Owner 1 (Gốc)  : {data_owner}")
    print(f"    - Owner 2 (Thứ cấp): {secondary_owner}")
    print(f"    - Researcher     : {researcher}")
    print(f"    - Third Party    : {third_party}")

    price_wei = int(w3.to_wei(args.price_geno, "ether"))
    burn_wei = int(w3.to_wei(args.burn_geno, "ether"))
    zk_reward_wei = int(w3.to_wei(args.zk_reward_geno, "ether"))
    zk_max_claims = 2
    zk_pool_wei = zk_reward_wei * zk_max_claims
    dispute_window_sec = int(args.dispute_window_sec)
    duration_sec = int(args.access_duration_days) * 86400
    royalty_bps = int(args.royalty_bps)

    # 1. Fail-Closed Faucet & Deflationary Burn (DEMO-06 & DEMO-03)
    print("\n--- Step 1: Fail-Closed Token Faucet & Deflationary Burn (Signed Raw TX) ---")
    faucet_enabled = bool(token_contract.functions.faucetEnabled().call())
    faucet_voucher_req = bool(token_contract.functions.faucetVoucherRequired().call())
    if not faucet_enabled or faucet_voucher_req:
        raise RuntimeError(
            f"Faucet đang khóa trên chain (faucetEnabled={faucet_enabled}, voucherRequired={faucet_voucher_req})."
        )

    # Claim faucet from an account not currently in 1h anti-Sybil cooldown (fail-closed if transaction reverts!)
    latest_ts = int(w3.eth.get_block("latest")["timestamp"])
    faucet_target, faucet_pk = researcher, researcher_pk
    if hasattr(token_contract.functions, "lastFaucetTime"):
        last_claim_res = int(token_contract.functions.lastFaucetTime(researcher).call())
        if last_claim_res > 0 and (latest_ts - last_claim_res) < 3600:
            faucet_target, faucet_pk = third_party, third_party_pk
            last_claim_tp = int(token_contract.functions.lastFaucetTime(third_party).call())
            if last_claim_tp > 0 and (latest_ts - last_claim_tp) < 3600 and chain_id in (31337, 1337):
                w3.provider.make_request("evm_increaseTime", [3605])
                w3.provider.make_request("evm_mine", [])
                faucet_target, faucet_pk = researcher, researcher_pk

    faucet_rec = send_signed_tx(w3, faucet_pk, token_contract.functions.faucet(faucet_target))
    faucet_bal = int(token_contract.functions.balanceOf(faucet_target).call())
    print(f"[OK] Faucet thành công cho {faucet_target} (Tx={Web3.to_hex(faucet_rec.transactionHash)}): {w3.from_wei(faucet_bal, 'ether')} $GENO")

    # Ensure Researcher holds enough $GENO for burn + primary/secondary purchases + ZK bounty pool + study reuse
    needed_researcher_wei = burn_wei + (price_wei * 3) + zk_pool_wei
    cur_res_bal = int(token_contract.functions.balanceOf(researcher).call())
    if cur_res_bal < needed_researcher_wei:
        topup_wei = needed_researcher_wei - cur_res_bal
        send_signed_tx(w3, deployer_pk, token_contract.functions.transfer(researcher, topup_wei))
        cur_res_bal = int(token_contract.functions.balanceOf(researcher).call())

    burn_rec = send_signed_tx(w3, researcher_pk, token_contract.functions.burn(burn_wei))
    bal_after_burn = int(token_contract.functions.balanceOf(researcher).call())
    assert bal_after_burn == cur_res_bal - burn_wei, "Burn balance delta mismatch!"
    print(f"[OK] Researcher đốt (burn) {args.burn_geno} $GENO thành công (Tx={Web3.to_hex(burn_rec.transactionHash)}): Còn {w3.from_wei(bal_after_burn, 'ether')} $GENO")

    # 2. Client-Side AES-256-GCM Encryption, Structured ISO 32000 PDF & Live Private Kubo Pinning
    print("\n--- Step 2: Client-Side AES-256-GCM Encryption, Structured Multi-Line PDF & Kubo Pinning ---")
    vcf_path = os.path.join(base_dir, "data", "diverse_real_datasets", "KHV_chr12_1000genomes.vcf")
    if not os.path.exists(vcf_path):
        raise FileNotFoundError(f"Missing authentic VCF dataset file: {vcf_path}")
    with open(vcf_path, "r", encoding="utf-8") as vf:
        raw_vcf_base = vf.read()
    # Embed unique run nonce comment so repeated live runs on the same chain never collide on registeredRawDataHashes
    run_nonce_tag = f"##demoRunNonce={int(time.time() * 1000)}-{os.urandom(4).hex()}\n"
    raw_vcf_content = run_nonce_tag + raw_vcf_base
    raw_vcf_bytes = raw_vcf_content.encode("utf-8")

    aes_session_key = AESGCM.generate_key(bit_length=256)
    aes_iv = os.urandom(12)
    encrypted_payload = aes_iv + AESGCM(aes_session_key).encrypt(aes_iv, raw_vcf_bytes, None)
    raw_data_hash = compute_raw_hash(encrypted_payload)
    local_raw_cid = compute_ipfs_cidv0(encrypted_payload)

    kubo_raw_cid = upload_to_kubo(encrypted_payload, "khv_encrypted.enc", kubo_rpc=kubo_rpc, allow_offline=offline_allowed)
    verify_kubo_cid("VCF mã hóa", kubo_raw_cid, encrypted_payload)
    pinned_raw_cid = kubo_raw_cid or local_raw_cid

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pseudonym_subj = f"ANON_{hashlib.sha256(b'DEMO_KHV:' + raw_data_hash).hexdigest()[:32]}"
    sample_summary = build_iso32000_pdf_summary(
        [
            "GENOCHAIN ENCRYPTED GENOMIC COHORT SUMMARY REPORT (ISO 32000-1 / PDF-1.4)",
            f"Generated UTC Timestamp : {now_iso}",
            f"Pseudonymous Subject ID : {pseudonym_subj}",
            "Target Gene / Variant   : ALDH2 / ADH1B (chr12:111803962 rs671, GRCh38)",
            "Population & HANCESTRO  : Vietnamese Kinh Cohort (HANCESTRO:0755)",
            f"Ciphertext SHA-256 Hash : 0x{raw_data_hash.hex()}",
            f"Encrypted Raw Size      : {len(encrypted_payload)} bytes (12B IV + AES-256-GCM + 16B GMAC)",
            "Integrity Verification  : Mandatory On-Chain SHA-256 Pre-Decrypt Verification",
        ]
    )
    summary_iv = os.urandom(12)
    summary_key = os.urandom(32)
    encrypted_summary_payload = summary_iv + AESGCM(summary_key).encrypt(summary_iv, sample_summary, None)
    summary_artifact_hash = compute_raw_hash(encrypted_summary_payload)
    kubo_sum_cid = upload_to_kubo(
        encrypted_summary_payload, "khv_summary_encrypted.enc", kubo_rpc=kubo_rpc, allow_offline=offline_allowed
    )
    verify_kubo_cid("báo cáo PDF đa dòng mã hóa", kubo_sum_cid, encrypted_summary_payload)
    pinned_summary_cid = kubo_sum_cid or compute_ipfs_cidv0(encrypted_summary_payload)

    # 2-Layer Privacy GA4GH Phenopacket v2 (public cohort shell + AES-256-GCM encrypted clinical payload)
    clinical_meta_obj, public_meta_obj = build_demo_phenopacket_pair(
        pseudonym_subj=pseudonym_subj,
        now_iso=now_iso,
        pinned_raw_cid=pinned_raw_cid,
        pinned_summary_cid=pinned_summary_cid,
        raw_data_hash=raw_data_hash,
        summary_artifact_hash=summary_artifact_hash,
        summary_key=summary_key,
    )
    ok_clin_schema, errs_clin_schema = validate_ga4gh_phenopacket_v2_schema(clinical_meta_obj)
    assert ok_clin_schema, f"Clinical GA4GH v2 schema failed: {errs_clin_schema}"
    ok_pub_schema, errs_pub_schema = validate_ga4gh_phenopacket_v2_schema(public_meta_obj)
    assert ok_pub_schema, f"Public GA4GH v2 schema failed: {errs_pub_schema}"
    ok_clin_pol, errs_clin_pol = validate_genochain_demo_policy(clinical_meta_obj, layer="clinical")
    assert ok_clin_pol, f"Clinical GenoChain policy failed: {errs_clin_pol}"
    ok_pub_pol, errs_pub_pol = validate_genochain_demo_policy(public_meta_obj, layer="public")
    assert ok_pub_pol, f"Public GenoChain policy failed: {errs_pub_pol}"
    public_meta_bytes = json.dumps(public_meta_obj, indent=2).encode("utf-8")
    metadata_artifact_hash = compute_raw_hash(public_meta_bytes)
    kubo_meta_cid = upload_to_kubo(
        public_meta_bytes, "phenopacket_metadata.json", kubo_rpc=kubo_rpc, allow_offline=offline_allowed
    )
    verify_kubo_cid("GA4GH Phenopacket JSON", kubo_meta_cid, public_meta_bytes)
    pinned_meta_cid = kubo_meta_cid or compute_ipfs_cidv0(public_meta_bytes)

    # 3. Register Dataset #A (Bundle / Commit-Reveal) AND Dataset #B (Canonical Rubric registerGenomicData + grantAccess)
    print("\n--- Step 3: On-Chain Dataset Registration (Bundle + Rubric registerGenomicData & grantAccess) ---")
    # PRIV-03: Use high-entropy CSPRNG 256-bit salt for sensitive gene attributes; reserve public salt strictly for format/platform
    private_blind_salt = os.urandom(32)
    public_format_salt = w3.keccak(text="GENOCHAIN_COHORT_SALT_V1")
    blind_tag_pos = Web3.keccak(
        abi_encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", private_blind_salt])
    )
    blind_tag_neg = Web3.keccak(
        abi_encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "gene", "UNKNOWN_GENE", private_blind_salt])
    )
    blind_tag_format = Web3.keccak(
        abi_encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "format", "VCF", public_format_salt])
    )
    blind_tag_public_gene_dict = Web3.keccak(
        abi_encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", public_format_salt])
    )
    commit_req = bool(registry_contract.functions.commitRevealRequired().call())
    token_uri = f"ipfs://{pinned_meta_cid}"
    if commit_req:
        cr_salt = os.urandom(32)
        commit_hash = Web3.solidity_keccak(["bytes32", "bytes32", "address"], [raw_data_hash, cr_salt, data_owner])
        send_signed_tx(w3, owner1_pk, registry_contract.functions.commitGenomicData(commit_hash))
        if chain_id == 31337:
            w3.provider.make_request("evm_mine", [])
        reg_rec = send_signed_tx(
            w3,
            owner1_pk,
            registry_contract.functions.revealAndRegisterGenomicDataBundle(
                [raw_data_hash, summary_artifact_hash, metadata_artifact_hash],
                cr_salt,
                [pinned_raw_cid, pinned_summary_cid, pinned_meta_cid, token_uri],
                price_wei,
                duration_sec,
                royalty_bps,
                [blind_tag_pos, blind_tag_format],
            ),
        )
    else:
        reg_rec = send_signed_tx(
            w3,
            owner1_pk,
            registry_contract.functions.registerGenomicDataBundle(
                [raw_data_hash, summary_artifact_hash, metadata_artifact_hash],
                [pinned_raw_cid, pinned_summary_cid, pinned_meta_cid, token_uri],
                price_wei,
                duration_sec,
                royalty_bps,
                [blind_tag_pos, blind_tag_format],
            ),
        )
    target_data_id = int(registry_contract.functions.dataCount().call())
    print(f"[OK] Owner 1 ({data_owner}) đã đúc Dataset #{target_data_id} (Tx={Web3.to_hex(reg_rec.transactionHash)})")

    # 4. Researcher RSA-2048 Key Registration On-Chain
    print("\n--- Step 4: Researcher RSA-OAEP-2048 Public Key Registration ---")
    researcher_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = (
        researcher_private_key.public_key()
        .public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    send_signed_tx(w3, researcher_pk, registry_contract.functions.registerResearcherPublicKey(pub_pem))
    print(f"[OK] Researcher ({researcher}) đã đăng ký khóa công khai SPKI PEM on-chain.")

    # 4b. DEMO-04: Canonical Rubric Direct Flow (registerGenomicData + grantAccess)
    reg_owner_onchain = Web3.to_checksum_address(registry_contract.functions.owner().call())
    if reg_owner_onchain.lower() == deployer.lower():
        orig_cr = bool(registry_contract.functions.commitRevealRequired().call())
        orig_leg = bool(registry_contract.functions.legacyRegistrationDisabled().call())
        try:
            if orig_cr:
                send_signed_tx(w3, deployer_pk, registry_contract.functions.setCommitRevealRequired(False))
            if orig_leg:
                send_signed_tx(w3, deployer_pk, registry_contract.functions.setLegacyRegistrationDisabled(False))
            direct_iv = os.urandom(12)
            direct_plain = raw_vcf_bytes + b"\n#direct"
            direct_enc = direct_iv + AESGCM(aes_session_key).encrypt(direct_iv, direct_plain, None)
            assert AESGCM(aes_session_key).decrypt(direct_enc[:12], direct_enc[12:], None) == direct_plain
            direct_hash = compute_raw_hash(direct_enc)
            direct_cid = upload_to_kubo(direct_enc, "direct_rubric.enc", kubo_rpc=kubo_rpc, allow_offline=offline_allowed) or compute_ipfs_cidv0(direct_enc)
            send_signed_tx(
                w3,
                owner1_pk,
                registry_contract.functions.registerGenomicData(
                    direct_hash,
                    direct_cid,
                    pinned_summary_cid,
                    pinned_meta_cid,
                    token_uri,
                    price_wei,
                    duration_sec,
                    royalty_bps,
                ),
            )
            direct_data_id = int(registry_contract.functions.dataCount().call())
            send_signed_tx(w3, researcher_pk, token_contract.functions.approve(registry_addr, price_wei))
            send_signed_tx(w3, researcher_pk, registry_contract.functions.grantAccess(direct_data_id, price_wei))
            assert registry_contract.functions.hasActiveAccess(direct_data_id, researcher).call() is True
            print(f"[OK] Luồng chuẩn Rubric registerGenomicData + grantAccess(#{direct_data_id}) xác nhận thành công!")
        finally:
            if orig_leg:
                send_signed_tx(w3, deployer_pk, registry_contract.functions.setLegacyRegistrationDisabled(True))
            if orig_cr:
                send_signed_tx(w3, deployer_pk, registry_contract.functions.setCommitRevealRequired(True))

    # 5. DEMO-04: Secondary Market GNFT Transfer (Owner 1 -> Owner 2) BEFORE Escrow Purchase!
    print("\n--- Step 5: Secondary GNFT Transfer (Owner 1 -> Owner 2) & Timelocked Escrow Purchase ---")
    initial_rec = registry_contract.functions.getGenomicData(target_data_id).call()
    target_token_id = int(initial_rec[1])
    send_signed_tx(
        w3,
        owner1_pk,
        nft_contract.get_function_by_signature("safeTransferFrom(address,address,uint256)")(
            data_owner, secondary_owner, target_token_id
        ),
    )
    after_transfer_rec = registry_contract.functions.getGenomicData(target_data_id).call()
    assert Web3.to_checksum_address(after_transfer_rec[2]) == secondary_owner, "GNFT secondary owner sync failed!"
    royalty_receiver, expected_royalty_wei = nft_contract.functions.royaltyInfo(target_token_id, price_wei).call()
    assert Web3.to_checksum_address(royalty_receiver) == data_owner, "EIP-2981 royaltyReceiver must remain Original Creator Owner 1!"
    print(f"[OK] Đã chuyển nhượng GNFT #{target_token_id}: Owner 1 ({data_owner}) -> Owner 2 ({secondary_owner})")
    print(f"     EIP-2981 Royalty vẫn định tuyến vĩnh viễn về Tác giả gốc Owner 1 ({royalty_receiver})")

    send_signed_tx(w3, researcher_pk, token_contract.functions.approve(registry_addr, price_wei))
    escrow_rec = send_signed_tx(
        w3,
        researcher_pk,
        registry_contract.functions.grantAccessWithEscrow(target_data_id, dispute_window_sec, price_wei),
    )
    print(f"[OK] Researcher ký quỹ mua từ Owner 2 thành công! Tx={Web3.to_hex(escrow_rec.transactionHash)}")

    # 6. DEMO-02: Parse PEM Directly From On-Chain researcherPublicKeys(researcher) to Wrap DEKs
    print("\n--- Step 6: Hybrid Asymmetric Key Wrapping Using On-Chain researcherPublicKeys(researcher) ---")
    onchain_pem_str = str(registry_contract.functions.researcherPublicKeys(researcher).call() or "").strip()
    parsed_onchain_pub = serialization.load_pem_public_key(onchain_pem_str.encode("utf-8"))
    if not isinstance(parsed_onchain_pub, rsa.RSAPublicKey) or parsed_onchain_pub.key_size < 2048:
        raise ValueError("Invalid RSA public key read from researcherPublicKeys(researcher) on-chain!")

    oaep_pad = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    wrapped_raw_hex = parsed_onchain_pub.encrypt(aes_session_key, oaep_pad).hex()
    wrapped_sum_hex = parsed_onchain_pub.encrypt(summary_key, oaep_pad).hex()
    ts_ms = int(time.time() * 1000)
    cap_version = "GENO-ASYM-RSA-OAEP-v2"
    cap_alg = f"RSA-OAEP-{parsed_onchain_pub.key_size}/SHA-256"
    env_mac = compute_capsule_envelope_mac(
        aes_session_key,
        version=cap_version,
        algorithm=cap_alg,
        owner=secondary_owner,
        recipient=researcher,
        timestamp_ms=ts_ms,
        key_cipher_hex=wrapped_raw_hex,
        summary_key_cipher_hex=wrapped_sum_hex,
    )
    capsule_payload = json.dumps(
        {
            "version": cap_version,
            "algorithm": cap_alg,
            "authMode": "hmac-v1",
            "owner": secondary_owner,
            "recipient": researcher,
            "keyCipher": wrapped_raw_hex,
            "summaryKeyCipher": wrapped_sum_hex,
            "envelopeMac": env_mac,
            "timestamp": ts_ms,
        },
        separators=(",", ":"),
    )
    deliver_rec = send_signed_tx(
        w3,
        owner2_pk,
        registry_contract.functions.storeTransformedCapsule(target_data_id, researcher, capsule_payload),
    )
    print(f"[OK] Owner 2 ({secondary_owner}) bọc khóa từ PEM on-chain & giao Capsule thành công! Tx={Web3.to_hex(deliver_rec.transactionHash)}")

    # 7. DEMO-01: Read CIDs & Hashes From On-Chain & Verify SHA-256 BEFORE Decrypting Both Raw VCF & Summary PDF!
    print("\n--- Step 7: On-Chain CID/Hash Fetch & Pre-Decryption SHA-256 Verification (Raw VCF + Summary PDF) ---")
    chain_data = unpack_abi_outputs(
        registry_abi, "getGenomicData", registry_contract.functions.getGenomicData(target_data_id).call()
    )
    chain_raw_cid = str(chain_data["rawCiphertextCid"])
    chain_sum_cid = str(chain_data["summaryCiphertextCid"])
    chain_meta_cid = str(chain_data["metadataCid"])
    chain_hashes = registry_contract.functions.getArtifactHashes(target_data_id).call()
    onchain_raw_hash_bytes = bytes(chain_hashes[0])
    onchain_sum_hash_bytes = bytes(chain_hashes[1])
    onchain_meta_hash_bytes = bytes(chain_hashes[2])

    onchain_capsule_str = registry_contract.functions.getTransformedCapsule(target_data_id).call({"from": researcher})
    parsed_capsule = json.loads(onchain_capsule_str)
    unwrapped_raw_key = researcher_private_key.decrypt(bytes.fromhex(parsed_capsule["keyCipher"]), oaep_pad)
    unwrapped_sum_key = researcher_private_key.decrypt(bytes.fromhex(parsed_capsule["summaryKeyCipher"]), oaep_pad)

    # 7a. Summary PDF: Download by on-chain CID -> Verify SHA-256 against getArtifactHashes()[1] BEFORE decrypting!
    dl_summary_ct = fetch_from_kubo(chain_sum_cid, kubo_rpc=kubo_rpc, allow_offline=offline_allowed)
    if dl_summary_ct is None:
        dl_summary_ct = encrypted_summary_payload
    dl_summary_sha = compute_raw_hash(dl_summary_ct)
    assert dl_summary_sha == onchain_sum_hash_bytes, "Summary PDF ciphertext SHA-256 mismatch against getArtifactHashes!"
    print(f"[VERIFIED] Summary PDF SHA-256 khớp on-chain TRƯỚC khi giải mã: 0x{dl_summary_sha.hex()}")
    decrypted_pdf = AESGCM(unwrapped_sum_key).decrypt(dl_summary_ct[:12], dl_summary_ct[12:], None)
    assert decrypted_pdf == sample_summary and b"Phred Q30" not in decrypted_pdf

    # 7b. Raw VCF: Download by on-chain CID -> Verify SHA-256 against getArtifactHashes()[0] BEFORE decrypting!
    dl_raw_ct = fetch_from_kubo(chain_raw_cid, kubo_rpc=kubo_rpc, allow_offline=offline_allowed)
    if dl_raw_ct is None:
        dl_raw_ct = encrypted_payload
    dl_raw_sha = compute_raw_hash(dl_raw_ct)
    assert dl_raw_sha == onchain_raw_hash_bytes, "Raw VCF ciphertext SHA-256 mismatch against getArtifactHashes!"
    print(f"[VERIFIED] Raw VCF SHA-256 khớp on-chain TRƯỚC khi giải mã: 0x{dl_raw_sha.hex()}")
    decrypted_vcf_text = AESGCM(unwrapped_raw_key).decrypt(dl_raw_ct[:12], dl_raw_ct[12:], None).decode("utf-8")
    assert decrypted_vcf_text == raw_vcf_content

    # 7b-meta. 2-Layer GA4GH Phenopacket v2: Verify metadataCid SHA-256 against getArtifactHashes()[2] BEFORE decrypting!
    dl_meta_bytes = fetch_from_kubo(chain_meta_cid, kubo_rpc=kubo_rpc, allow_offline=offline_allowed)
    if dl_meta_bytes is None:
        dl_meta_bytes = public_meta_bytes
    dl_meta_sha = compute_raw_hash(dl_meta_bytes)
    assert dl_meta_sha == onchain_meta_hash_bytes, "GA4GH Phenopacket metadataHash mismatch against getArtifactHashes!"
    print(f"[VERIFIED] GA4GH Phenopacket JSON SHA-256 khớp on-chain TRƯỚC khi đọc: 0x{dl_meta_sha.hex()}")
    parsed_public_meta = json.loads(dl_meta_bytes.decode("utf-8"))
    enc_pheno_ref = next(
        (
            r["description"].split("AES-256-GCM:", 1)[1]
            for r in parsed_public_meta.get("metaData", {}).get("externalReferences", [])
            if r.get("id") == "GENOCHAIN_ENCRYPTED_PHENOPACKET_V2"
        ),
        "",
    )
    assert enc_pheno_ref, "Missing GENOCHAIN_ENCRYPTED_PHENOPACKET_V2 envelope in public cohort Phenopacket!"
    enc_pheno_bytes = bytes.fromhex(enc_pheno_ref)
    decrypted_clinical_meta = json.loads(
        AESGCM(unwrapped_sum_key)
        .decrypt(enc_pheno_bytes[:12], enc_pheno_bytes[12:], b"GENOCHAIN-AES256GCM-SINGLE-V1")
        .decode("utf-8")
    )
    assert decrypted_clinical_meta == clinical_meta_obj
    print("[VERIFIED] Giải mã trọn bộ 3 artifact (Raw VCF + Báo cáo PDF đa dòng + Clinical Phenopacket v2) khớp 100%!")

    # 7c. DEMO-04: Secondary Market Escrow Settlement (90% -> Owner 2, 10% EIP-2981 Royalty -> Original Creator Owner 1!)
    print("\n--- Step 7c: Secondary Escrow Settlement & EIP-2981 Royalty Conservation ---")
    owner1_before = int(token_contract.functions.balanceOf(data_owner).call())
    owner2_before = int(token_contract.functions.balanceOf(secondary_owner).call())
    confirm_rec = send_signed_tx(
        w3, researcher_pk, registry_contract.functions.confirmCapsuleAndReleaseEscrow(target_data_id)
    )
    owner1_delta = int(token_contract.functions.balanceOf(data_owner).call()) - owner1_before
    owner2_delta = int(token_contract.functions.balanceOf(secondary_owner).call()) - owner2_before
    assert owner1_delta == expected_royalty_wei, f"Creator Owner 1 royalty mismatch: {owner1_delta} != {expected_royalty_wei}"
    assert owner2_delta == (price_wei - expected_royalty_wei), f"Secondary Owner 2 proceeds mismatch: {owner2_delta}"
    assert owner1_delta + owner2_delta == price_wei, "Royalty conservation invariant violated!"
    print(
        f"[OK] Giải ngân thứ cấp chính xác 100%: Owner 2 nhận {w3.from_wei(owner2_delta, 'ether')} $GENO (90%), "
        f"Tác giả gốc Owner 1 nhận {w3.from_wei(owner1_delta, 'ether')} $GENO (10% EIP-2981 Royalty)!"
    )

    # 8. Lifecycle Management & Distinct Third-Party Direct Access
    print("\n--- Step 8: Lifecycle Management & Distinct Third-Party Direct Grant ---")
    send_signed_tx(w3, owner2_pk, registry_contract.functions.updateDataStatus(target_data_id, 1))
    send_signed_tx(w3, owner2_pk, registry_contract.functions.updateDataStatus(target_data_id, 0))
    new_price_wei = int(w3.to_wei(args.price_geno * 1.2, "ether"))
    send_signed_tx(w3, owner2_pk, registry_contract.functions.updateDataPrice(target_data_id, new_price_wei))
    assert third_party.lower() not in {data_owner.lower(), secondary_owner.lower(), researcher.lower()}
    send_signed_tx(w3, owner2_pk, registry_contract.functions.grantDirectAccess(target_data_id, third_party))
    assert registry_contract.functions.hasActiveAccess(target_data_id, third_party).call() is True
    print(f"[OK] Cấp quyền trực tiếp cho Third-Party phân biệt ({third_party}): hasActiveAccess=True")

    # 9. DEMO-07: Authentic Groth16 BN254 ZK Proof Generation via zk_prover_cli.mjs & On-Chain Verification
    print("\n--- Step 9: Real Groth16 BN254 Proof via zk_prover_cli.mjs (Valid PASS + Tampered REVERT) ---")
    zk_verifier_addr = Web3.to_checksum_address(registry_contract.functions.zkVerifier().call())
    zk_contract = w3.eth.contract(address=zk_verifier_addr, abi=zk_abi)
    if not bool(zk_contract.functions.approvedLabAttestors(deployer).call()):
        send_signed_tx(w3, deployer_pk, zk_contract.functions.setApprovedLabAttestor(deployer, True))

    trait_label = "ALDH2_rs671"
    target_trait_id = w3.keccak(text=trait_label)
    send_signed_tx(w3, researcher_pk, token_contract.functions.approve(zk_verifier_addr, zk_pool_wei))
    send_signed_tx(
        w3,
        researcher_pk,
        zk_contract.functions.createAttestedZkBounty(
            target_trait_id,
            "ALDH2 rs671 Metabolizer Cohort Verification",
            zk_reward_wei,
            zk_max_claims,
            86400,
            deployer,
        ),
    )
    bounty_id = int(zk_contract.functions.bountyCount().call())

    tmp_fd, tmp_secret_path = tempfile.mkstemp(prefix="genochain_demo_zk_", suffix=".secret")
    try:
        os.write(tmp_fd, f"GENO_DEMO_SECRET_{os.urandom(16).hex()}\n".encode("utf-8"))
    finally:
        os.close(tmp_fd)
    try:
        os.chmod(tmp_secret_path, 0o600)
    except OSError:
        pass

    try:
        node_bin = resolve_node_binary()
        prover_cli = os.path.join(base_dir, "scripts", "demo", "zk_prover_cli.mjs")
        prover_proc = subprocess.run(
            [
                node_bin,
                prover_cli,
                "--donor",
                data_owner,
                "--bounty",
                str(bounty_id),
                "--trait",
                trait_label,
                "--secret-file",
                tmp_secret_path,
                "--verifier",
                zk_verifier_addr,
                "--rpc-url",
                rpc_url,
            ],
            cwd=base_dir,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        proof_json = json.loads(prover_proc.stdout)
    finally:
        try:
            os.unlink(tmp_secret_path)
        except OSError:
            pass

    sol_proof = proof_json.get("proof") or proof_json.get("solidityProof") or proof_json
    a_pt = [int(x) for x in sol_proof["a"]]
    b_pt = [[int(x) for x in row] for row in sol_proof["b"]]
    c_pt = [int(x) for x in sol_proof["c"]]
    commitment_hex = str(proof_json["variantCommitment"])
    commitment_bytes32 = bytes.fromhex(commitment_hex.removeprefix("0x"))

    att_deadline = int(w3.eth.get_block("latest")["timestamp"]) + 3600
    att_inner = Web3.keccak(
        abi_encode(
            ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
            [
                "GENOCHAIN_LAB_DATASET_ATTESTATION_V1",
                chain_id,
                zk_verifier_addr,
                bounty_id,
                target_trait_id,
                data_owner,
                commitment_bytes32,
                raw_data_hash,
                att_deadline,
            ],
        )
    )
    lab_sig = Account.from_key(deployer_pk).sign_message(encode_defunct(primitive=att_inner)).signature

    # 9a. Tampered Proof Check -> MUST revert on-chain!
    tampered_c = [c_pt[1], c_pt[0]]  # swap G1 coordinates -> invalid pairing / curve check
    tampered_reverted = False
    try:
        zk_contract.functions.claimDatasetAttestedZkBounty(
            bounty_id, a_pt, b_pt, tampered_c, commitment_bytes32, raw_data_hash, att_deadline, bytes(lab_sig)
        ).call({"from": data_owner})
    except Exception:
        tampered_reverted = True
    assert tampered_reverted, "Tampered Groth16 proof MUST be rejected by GenomicZkVerifier!"
    print("[VERIFIED] Bằng chứng Groth16 giả mạo bị GenomicZkVerifier từ chối (REVERT) chính xác!")

    # 9b. Valid Proof On-Chain Claim -> MUST succeed & bind dataset trait!
    zk_rec = send_signed_tx(
        w3,
        owner1_pk,
        zk_contract.functions.claimDatasetAttestedZkBounty(
            bounty_id, a_pt, b_pt, c_pt, commitment_bytes32, raw_data_hash, att_deadline, bytes(lab_sig)
        ),
    )
    assert registry_contract.functions.hasDonorClaimedZkBounty(bounty_id, data_owner).call() is True
    # While secondary_owner holds GNFT, originalCreator biological badge cannot be impersonated by secondary holder
    assert registry_contract.functions.verifyDatasetBoundTrait(target_data_id, target_trait_id).call() is False
    print(
        f"[VERIFIED] Bằng chứng Groth16 BN254 thật xác minh thành công on-chain! "
        f"(Bounty #{bounty_id}, Tx={Web3.to_hex(zk_rec.transactionHash)})"
    )

    # 9c. Blinded Trait Search & 5% Study Reuse Fee Settlement
    assert onchain_meta_hash_bytes == metadata_artifact_hash
    assert registry_contract.functions.matchesBlindTag(target_data_id, blind_tag_pos).call() is True
    assert registry_contract.functions.matchesBlindTag(target_data_id, blind_tag_neg).call() is False
    assert registry_contract.functions.matchesBlindTag(target_data_id, blind_tag_format).call() is True
    assert registry_contract.functions.matchesBlindTag(target_data_id, blind_tag_public_gene_dict).call() is False
    reuse_fee_wei = int(registry_contract.functions.quoteReuseFee(target_data_id).call())
    send_signed_tx(w3, researcher_pk, token_contract.functions.approve(registry_addr, reuse_fee_wei))
    study_id = w3.keccak(text=f"{researcher.lower()}:GENOCHAIN_REUSE_STUDY_{target_data_id}")
    reuse_rec = send_signed_tx(
        w3,
        researcher_pk,
        registry_contract.get_function_by_signature("recordStudyReuse(uint256,bytes32,uint256)")(
            target_data_id, study_id, reuse_fee_wei
        ),
    )
    assert registry_contract.functions.studyReuseReceipts(target_data_id, study_id).call() is True
    print(f"[OK] 5% Study Reuse Fee ghi nhận thành công ({w3.from_wei(reuse_fee_wei, 'ether')} $GENO, Tx={Web3.to_hex(reuse_rec.transactionHash)})")

    # 9d. Return GNFT custody to Original Creator Owner 1 & confirm Registry ZK Bridge Badge Activation
    send_signed_tx(
        w3,
        owner2_pk,
        nft_contract.get_function_by_signature("safeTransferFrom(address,address,uint256)")(
            secondary_owner, data_owner, target_token_id
        ),
    )
    assert registry_contract.functions.verifyDatasetBoundTrait(target_data_id, target_trait_id).call() is True
    assert registry_contract.functions.verifyDatasetTraitPossession(target_data_id, commitment_bytes32).call() is True
    print("[VERIFIED] Khôi phục GNFT về Tác giả gốc Owner 1 -> verifyDatasetBoundTrait & verifyDatasetTraitPossession == True!")

    print("\n" + "=" * 80)
    print("[SUCCESS] ALL GENOCHAIN WORKFLOWS, SIGNED RAW TXS, SECONDARY ROYALTY & REAL GROTH16 PROOFS PASSED 100%!")
    print("=" * 80)


if __name__ == "__main__":
    main()
