"""
===========================================================================
Genomics on Blockchain - Automated Capsule Dispatcher Service
===========================================================================
Scans on-chain 'AccessGranted', 'EscrowDeposited', 'DirectAccessGranted',
and 'ResearcherKeyRegistered' events in bounded 5,000-block chunks and
automatically wraps & delivers RSA-OAEP (>= 2048-bit) Key Capsules via
storeTransformedCapsule().

Resilience & Safety Guarantees:
1. Strict RSA >= 2048-bit public key validation (both JWK and SPKI PEM)
   plus read-only GenomicNFT.validateCapsule() and estimate_gas() preflight
   BEFORE signing/sending any transaction (0 reverting-tx gas burn).
2. Persistent JSON checkpoint (.local/dispatcher_checkpoint.json) tracking
   lastBlock, pendingOrders (late public key registration), dispatchedKeys
   (key-rotation redelivery), and quarantined poison-pill orders (auto-
   unquarantined if the buyer registers a new on-chain public key).
3. Respects per-dataset global dispatcher opt-out (dispatcherDisabled) and
   delegated worker authorization (isAuthorizedWorker).
4. Pending-nonce transaction sequencing and fail-fast --private-key check.
===========================================================================
"""

import os
import re
import sys
import math
import json
import struct
import base64
import time
import signal
import atexit
import hmac
import hashlib
import subprocess
import threading
import urllib.request
import urllib.parse
import urllib.error
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3
try:
    from web3.exceptions import BadFunctionCallOutput, ContractCustomError, ContractLogicError
except Exception:
    BadFunctionCallOutput = None
    ContractCustomError = tuple()
    ContractLogicError = tuple()
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Fix Windows console encoding
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

MIN_RSA_KEY_BITS = 2048
MAX_RSA_KEY_BITS = 4096
MIN_RSA_PUBLIC_EXPONENT = 65537
MAX_RSA_PUBLIC_EXPONENT = 65537
MAX_PEM_PUBKEY_BYTES = 4096
MAX_JWK_PUBKEY_CHARS = 16384
MAX_RSA_MODULUS_BYTES = 520
# Real 2048-bit dual-key (raw + summary) storeTransformedCapsule uses ~1.23M gas (1.25x = ~1.54M),
# and 4096-bit dual-key capsules use ~2.15M gas (1.25x = ~2.69M); 3.0M ceiling caps gas griefing
# 10x below the 30M block limit while permitting every legitimate 2048..4096-bit capsule delivery.
DEFAULT_MAX_GAS_LIMIT = 3_000_000
DEFAULT_MAX_FEE_GWEI = 100.0
DEFAULT_RECEIPT_TIMEOUT_SEC = 120.0
DEFAULT_MAX_KEY_REG_EXPANSIONS = 256
DEFAULT_RPC_TIMEOUT_SEC = 15
DEFAULT_LOG_CHUNK_SIZE = 5000
SHALLOW_REORG_THRESHOLD = 128
VAULT_KDF_DOMAIN = "GENOCHAIN_SEED_VAULT_KDF_V2"
VAULT_KDF_MIN_ITERATIONS = 210000
VAULT_AAD_DOMAIN = "GENOCHAIN_SEED_VAULT_AAD_V3"
KMS_ENVELOPE_MODE_V2 = "aws-kms-envelope-v2"
KMS_ENVELOPE_MODE_V1 = "aws-kms-envelope-v1"
DEFAULT_MAX_ROTATIONS_PER_HOUR = 20
DEFAULT_RPC_CONNECT_RETRIES_WATCH = 5
DEFAULT_RPC_CONNECT_BACKOFF_SEC = 0.5
DEFAULT_MAX_CUMULATIVE_GAS_ETH = 0.5
MAX_MONOLITHIC_VERIFY_BYTES = 32 * 1024 * 1024

# Canonical 20 default Hardhat / Anvil mnemonic ("test test ... junk") accounts — forbidden when chainId != 31337 (DISP-02)
KNOWN_HARDHAT_DEV_ADDRESSES = frozenset(
    addr.lower()
    for addr in (
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
        "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
        "0x976EA74026E726554dB657fA54763abd0C3a0aa9",
        "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955",
        "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f",
        "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
        "0xBcd4042DE499D14e55001CcbB24a551F3b954096",
        "0x71bE63f3384f5fb98995898A86B02Fb2426c5788",
        "0xFABB0ac9d68B0B445fB7357272Ff202C5651694a",
        "0x1CBd3b2770909D4e10f157cABC84C7264073C9Ec",
        "0xdF3e18d64BC6A983f673Ab319CCaE4f1a57C7097",
        "0xcd3B766CCDd6AE721141F452C550Ca635964ce71",
        "0x2546BcD3c84621e976D8185a91A922aE77ECEc30",
        "0xbDA5747bFD65F08deb54cb465eB87D40e51B197E",
        "0xdD2FD4581271e230360230F9337D5c0430Bf44C0",
        "0x8626f6940E2eb28930eFb4CeF49B2d1F2C9C1199",
    )
)


def is_known_hardhat_dev_account(address: str | None) -> bool:
    return str(address or "").strip().lower() in KNOWN_HARDHAT_DEV_ADDRESSES


def wipe_bytearray(buf: bytearray | None) -> None:
    if isinstance(buf, bytearray) and len(buf) > 0:
        for idx in range(len(buf)):
            buf[idx] = 0


def enforce_restrictive_file_acl(target_path: str, *, is_directory: bool = False) -> None:
    """DISP-01: Apply POSIX 0600/0700 AND Windows icacls user-only inheritance-stripped ACL."""
    clean = str(target_path or "").strip()
    if not clean or not os.path.exists(clean):
        return
    try:
        os.chmod(clean, 0o700 if is_directory else 0o600)
    except OSError:
        pass
    if sys.platform == "win32":
        try:
            domain = os.environ.get("USERDOMAIN", "").strip()
            username = os.environ.get("USERNAME", "").strip()
            ident = f"{domain}\\{username}" if (domain and username) else username
            if ident:
                perm = f"{ident}:(OI)(CI)F" if is_directory else f"{ident}:F"
                subprocess.run(
                    ["icacls", os.path.abspath(clean), "/inheritance:r", "/grant:r", perm],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
        except Exception:
            pass


def acquire_single_instance_lock(lock_path: str):
    """DISP-02: Acquire a non-blocking cross-platform OS file lock to prevent duplicate dispatcher instances."""
    abs_lock = os.path.abspath(lock_path)
    parent = os.path.dirname(abs_lock)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fh = open(abs_lock, "a+b")
    try:
        fh.seek(0)
        if os.path.getsize(abs_lock) == 0:
            fh.write(b"0")
            fh.flush()
        fh.seek(0)
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception as exc:
        try:
            fh.close()
        except Exception:
            pass
        raise RuntimeError(
            f"Another capsule_dispatcher instance already holds lock {abs_lock}; refusing concurrent nonce race."
        ) from exc
    return fh

# F52 / V4-S2-L2 / BOOST-V5-L02: Redaction patterns for RPC URL credentials (http/https/ws/wss), provider API keys (/v2/<key>, 2-seg & 3-seg hex tokens, root tokens), query tokens & Bearer headers
_URL_BASIC_AUTH_RE = re.compile(r"((?:https?|wss?)://)([^/\s:@]+):([^/\s@]+)@", re.I)
_URL_PATH_APIKEY_RE = re.compile(r"(/(?:v[1-9]|api[_-]?key|apikey|rpc|eth|token|ws|wss)/)([A-Za-z0-9._~-]{8,})", re.I)
_URL_THREE_SEG_HEX_RE = re.compile(
    r"((?:https?|wss?)://[^/\s'\"]+/(?!ipfs/|v1/ipfs/)[A-Za-z0-9._~-]{1,64}/(?!ipfs/)[A-Za-z0-9._~-]{1,64}/)(?!Qm[1-9A-HJ-NP-Za-km-z]{44}\b|b[a-z2-7]{32,}\b)[0-9a-fA-F]{32,}(?=[/?#\s'\"\)\],;]|$)"
)
_URL_TWO_SEG_TOKEN_RE = re.compile(
    r"((?:https?|wss?)://[^/\s'\"]+/(?!ipfs/|v1/ipfs/)[A-Za-z0-9._~-]{2,64}/)(?!Qm[1-9A-HJ-NP-Za-km-z]{44}\b|b[a-z2-7]{32,}\b)(?:[0-9a-fA-F]{16,}|(?=[A-Za-z0-9._~-]*\d)(?=[A-Za-z0-9._~-]*[A-Za-z])[A-Za-z0-9._~-]{20,})(?=[/?#\s'\"\)\],;]|$)"
)
_URL_ROOT_TOKEN_RE = re.compile(
    r"((?:https?|wss?)://[^/\s'\"]+/(?!ipfs/|v1/|api/|healthz|metrics|Qm[1-9A-HJ-NP-Za-km-z]{44}\b|b[a-z2-7]{32,}\b))(?:[0-9a-fA-F]{16,}|[A-Za-z0-9._~-]{20,})(?=[/?#\s'\"\)\],;]|$)"
)
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|password|passwd|pass|jwt|sig|signature|x-api-key)=)([^&\s'\"\)\],;]+)",
    re.I,
)
_AUTH_HEADER_SECRET_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{8,}", re.I)


def redact_sensitive_url_text(text) -> str:
    """Redact URL credentials, API keys (/v2/<key>, 2-seg/3-seg provider tokens, wss:// tokens, root tokens, ?api_key=...), and auth tokens before logging/checkpointing (F52 / V4-S2-L2 / BOOST-V5-L02)."""
    s = str(text or "")
    if not s:
        return ""
    s = _URL_BASIC_AUTH_RE.sub(r"\1***:***@", s)
    s = _URL_PATH_APIKEY_RE.sub(r"\1[REDACTED]", s)
    s = _URL_THREE_SEG_HEX_RE.sub(r"\1[REDACTED]", s)
    s = _URL_TWO_SEG_TOKEN_RE.sub(r"\1[REDACTED]", s)
    s = _URL_ROOT_TOKEN_RE.sub(r"\1[REDACTED]", s)
    s = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", s)
    s = _AUTH_HEADER_SECRET_RE.sub(r"\1 [REDACTED]", s)
    return s


def build_vault_envelope_aad(
    data_id: int,
    key_role: str = "raw",
    vault_version: int = 3,
    *,
    domain: str = VAULT_AAD_DOMAIN,
) -> bytes:
    """Build canonical UTF-8 AES-256-GCM AAD binding a seed vault envelope strictly to (dataId, keyRole, vaultVersion) (F59)."""
    d_id = int(data_id)
    if d_id <= 0:
        raise ValueError(f"Invalid dataId for vault envelope AAD binding: {data_id!r}")
    role = str(key_role or "raw").strip().lower()
    if role not in ("raw", "summary", "cohort_salt"):
        raise ValueError(f"Invalid keyRole for vault envelope AAD binding: {key_role!r}")
    ver = int(vault_version)
    return f"{domain}|dataId={d_id}|role={role}|vaultVersion={ver}".encode("utf-8")

INFLIGHT_FIELDS = (
    "inFlightTxHash",
    "inFlightNonce",
    "inFlightMaxFeePerGas",
    "inFlightMaxPriorityFeePerGas",
    "inFlightGasPrice",
    "inFlightGasLimit",
    "inFlightPubkeyHash",
    "inFlightIsKeyRotation",
    "inFlightCancelAction",
    "inFlightCancelReason",
    "inFlightCancelPubkeyHash",
    "rbfAttempts",
)


def read_secret_file(file_path: str | None, *, required: bool = False) -> str | None:
    """Read a UTF-8 secret file (e.g. Docker /run/secrets/*), stripping whitespace/newlines. Ignores empty optional files."""
    clean_path = str(file_path or "").strip()
    if not clean_path:
        return None
    if not os.path.exists(clean_path):
        if required:
            raise FileNotFoundError(f"Required secret file not found: {clean_path}")
        return None
    with open(clean_path, "r", encoding="utf-8") as sf:
        val = sf.read().strip()
    if not val:
        if required:
            raise ValueError(f"Required secret file is empty: {clean_path}")
        return None
    return val

_NON_RANGE_RPC_PATTERNS = (
    re.compile(r"\b429\b"),
    re.compile(r"rate\s*limit", re.I),
    re.compile(r"too many requests", re.I),
    re.compile(r"requests?\s+per\s+second", re.I),
    re.compile(r"compute\s+units", re.I),
    re.compile(r"quota\s+exceeded", re.I),
    re.compile(r"max(?:imum)?\s+connections?", re.I),
    re.compile(r"\bblock\s+not\s+found\b", re.I),
    re.compile(r"\bheader\s+not\s+found\b", re.I),
    re.compile(r"\bmissing\s+trie\s+node\b", re.I),
    re.compile(r"\bpruned\b", re.I),
)

_BLOCK_RANGE_ERROR_PATTERNS = (
    re.compile(r"query returned more than", re.I),
    re.compile(r"log response size exceeded", re.I),
    re.compile(r"more than \d+ results", re.I),
    re.compile(r"exceed(?:s|ed)?\s+(?:max(?:imum)?\s+)?(?:block|log|query|result|response)\s+(?:range|size|limit|span)", re.I),
    re.compile(r"(?:block|eth_getlogs)\s+range\s+(?:is\s+too\s+large|too\s+wide|limit|exceed)", re.I),
    re.compile(r"max(?:imum)?\s+block\s+range", re.I),
    re.compile(r"limited\s+to\s+a\s+\d+\s+(?:block|range)", re.I),
    re.compile(r"up\s+to\s+a\s+\d+\s+block\s+range", re.I),
    re.compile(r"too many (?:logs|results|events)", re.I),
    re.compile(r"eth_getlogs.*(?:range|limit|exceed)", re.I),
    re.compile(r"response\s+size.*exceed", re.I),
    re.compile(r"suggested\s+block\s+range", re.I),
)


def is_block_range_limit_error(err) -> bool:
    """Return True ONLY for genuine RPC block-range / log-result-size errors (never 429/rate-limit/block-not-found)."""
    msg = str(err or "")
    if not msg:
        return False
    for pat in _NON_RANGE_RPC_PATTERNS:
        if pat.search(msg):
            return False
    for pat in _BLOCK_RANGE_ERROR_PATTERNS:
        if pat.search(msg):
            return True
    return False


def derive_vault_key_pbkdf2(secret: str, salt_hex: str, iterations: int = VAULT_KDF_MIN_ITERATIONS, domain: str = VAULT_KDF_DOMAIN) -> bytes:
    """Derive 256-bit vault key via salted domain-separated PBKDF2-HMAC-SHA256 (matching deploy.js v2)."""
    if not secret:
        raise ValueError("GENOCHAIN_SEED_VAULT_SECRET must be non-empty.")
    salt = bytes.fromhex(str(salt_hex or "").strip())
    if len(salt) < 16:
        raise ValueError(f"Vault KDF salt too short ({len(salt)} bytes < 16 bytes).")
    iters = int(iterations)
    if iters < VAULT_KDF_MIN_ITERATIONS:
        raise ValueError(f"Vault KDF iterations too low ({iters} < {VAULT_KDF_MIN_ITERATIONS}).")
    dom = str(domain or "").strip()
    if not dom:
        raise ValueError("Vault KDF domain is required.")
    return hashlib.pbkdf2_hmac("sha256", f"{dom}:{secret}".encode("utf-8"), salt, iters, dklen=32)


def load_dispatcher_vault_key(
    base_dir: str,
    vault_data: dict | None = None,
    vault_file: str | None = None,
) -> bytes:
    """Load 256-bit vault key from salted PBKDF2-HMAC-SHA256 (v2), legacy v1 secret, *_FILE, LOCAL_VAULT_DIR, vault_file dir, or .local/dispatcher_vault.key."""
    env_secret = (os.environ.get("GENOCHAIN_SEED_VAULT_SECRET") or "").strip() or read_secret_file(
        os.environ.get("GENOCHAIN_SEED_VAULT_SECRET_FILE"),
        required=False,
    )
    if env_secret:
        kdf_meta = vault_data.get("vaultKdf") if isinstance(vault_data, dict) else None
        vault_ver = int(vault_data.get("vaultVersion", 1) or 1) if isinstance(vault_data, dict) else 1
        if isinstance(kdf_meta, dict):
            kdf_alg = str(kdf_meta.get("algorithm") or "").strip()
            kdf_mode = str(kdf_meta.get("mode") or "").strip()
            valid_pbkdf2_alg = (kdf_alg == "PBKDF2-HMAC-SHA256") or (kdf_alg == "" and kdf_mode == "env-pbkdf2")
            valid_pbkdf2_mode = kdf_mode in ("", "env-pbkdf2")
            if valid_pbkdf2_alg and valid_pbkdf2_mode:
                return derive_vault_key_pbkdf2(
                    env_secret,
                    kdf_meta.get("saltHex", ""),
                    int(kdf_meta.get("iterations", 0) or 0),
                    kdf_meta.get("domain", VAULT_KDF_DOMAIN),
                )
        if vault_ver >= 2:
            raise ValueError(f"Unsupported or missing vault v2 KDF metadata: {kdf_meta}")
        # Legacy v1 unversioned vault compatibility fallback
        return hashlib.sha256(env_secret.encode("utf-8")).digest()

    candidate_paths: list[str] = []
    env_key_file = str(os.environ.get("DISPATCHER_VAULT_KEY_FILE") or "").strip()
    if env_key_file:
        candidate_paths.append(os.path.abspath(env_key_file))
    env_key_dir = str(os.environ.get("LOCAL_VAULT_KEY_DIR") or "").strip()
    if env_key_dir:
        candidate_paths.append(os.path.join(os.path.abspath(env_key_dir), "dispatcher_vault.key"))
    env_vault_dir = str(os.environ.get("LOCAL_VAULT_DIR") or "").strip()
    if env_vault_dir:
        candidate_paths.append(os.path.join(os.path.abspath(env_vault_dir), "keys", "dispatcher_vault.key"))
        candidate_paths.append(os.path.join(os.path.abspath(env_vault_dir), "dispatcher_vault.key"))
    default_local_dir_norm = os.path.normcase(os.path.abspath(os.path.join(base_dir, ".local")))
    if vault_file:
        vault_parent = os.path.dirname(os.path.abspath(vault_file))
        if vault_parent and os.path.normcase(vault_parent) != default_local_dir_norm:
            candidate_paths.append(os.path.join(vault_parent, "keys", "dispatcher_vault.key"))
            candidate_paths.append(os.path.join(vault_parent, "dispatcher_vault.key"))
    # DISP-01: Default user-private key directory separated outside `.local/` (matches deploy.js resolveDefaultVaultKeyDir)
    candidate_paths.append(os.path.join(os.path.expanduser("~"), ".genochain_vault_keys", "dispatcher_vault.key"))
    candidate_paths.append(os.path.join(base_dir, ".local", "keys", "dispatcher_vault.key"))
    candidate_paths.append(os.path.join(base_dir, ".local", "dispatcher_vault.key"))

    seen: set[str] = set()
    for key_path in candidate_paths:
        norm = os.path.normcase(os.path.abspath(key_path))
        if norm in seen:
            continue
        seen.add(norm)
        if os.path.exists(key_path):
            enforce_restrictive_file_acl(key_path, is_directory=False)
            with open(key_path, "r", encoding="utf-8") as kf:
                key_hex = kf.read().strip()
            key_bytes = bytes.fromhex(key_hex)
            if len(key_bytes) != 32:
                raise ValueError(f"{key_path} must contain exactly 32 bytes (64 hex chars).")
            return key_bytes
    raise FileNotFoundError(
        "Missing dispatcher vault key (LOCAL_VAULT_KEY_DIR/dispatcher_vault.key, ~/.genochain_vault_keys/dispatcher_vault.key, "
        "LOCAL_VAULT_DIR/dispatcher_vault.key, or GENOCHAIN_SEED_VAULT_SECRET). Refusing predictable key derivation."
    )


def _get_kms_client(kms_client=None):
    """Lazily initialize boto3 KMS client ONLY when AWS KMS envelope encryption is explicitly enabled."""
    if kms_client is not None:
        return kms_client
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "AWS_KMS_KEY_ID is configured, but 'boto3' is not installed. Install boto3 or unset AWS_KMS_KEY_ID."
        ) from exc
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    kwargs = {}
    if region:
        kwargs["region_name"] = region
    if not (os.environ.get("AWS_SECRET_ACCESS_KEY") or "").strip():
        aws_secret_from_file = read_secret_file(os.environ.get("AWS_SECRET_ACCESS_KEY_FILE"), required=False)
        if aws_secret_from_file:
            kwargs["aws_secret_access_key"] = aws_secret_from_file
            aws_access_key = (os.environ.get("AWS_ACCESS_KEY_ID") or "").strip()
            if aws_access_key:
                kwargs["aws_access_key_id"] = aws_access_key
    return boto3.client("kms", **kwargs)


def kms_encrypt_seed_key(
    aes_key_hex: str,
    kms_key_id: str | None = None,
    kms_client=None,
    encryption_context: dict[str, str] | None = None,
    *,
    data_id: int | None = None,
    key_role: str = "raw",
) -> dict:
    """Wrap a 32-byte AES seed key using AWS KMS GenerateDataKey envelope encryption (AES-256-GCM + AAD & EncryptionContext binding, F59)."""
    key_id = (kms_key_id or os.environ.get("AWS_KMS_KEY_ID") or "").strip()
    if not key_id:
        raise ValueError("AWS_KMS_KEY_ID is required for KMS envelope encryption.")
    clean_hex = str(aes_key_hex or "").strip().removeprefix("0x").removeprefix("0X")
    raw_key = bytes.fromhex(clean_hex)
    if len(raw_key) != 32:
        raise ValueError(f"Expected 32-byte AES key hex, got {len(raw_key)} bytes.")
    ctx: dict[str, str] = {"app": "genochain-dispatcher"}
    if isinstance(encryption_context, dict):
        for k, v in encryption_context.items():
            ks = str(k).strip()
            vs = str(v).strip()
            if ks and vs:
                ctx[ks] = vs
    ctx.setdefault("app", "genochain-dispatcher")
    if data_id is not None:
        d_id = int(data_id)
        if d_id <= 0:
            raise ValueError(f"Invalid data_id for KMS envelope encryption: {data_id!r}")
        role = str(key_role or "raw").strip().lower()
        if role not in ("raw", "summary", "cohort_salt"):
            raise ValueError(f"Invalid key_role for KMS envelope encryption: {key_role!r}")
        ctx["dataId"] = str(d_id)
        ctx["keyRole"] = role
        aad = build_vault_envelope_aad(d_id, role, vault_version=3)
    else:
        aad = f"{VAULT_AAD_DOMAIN}|app={ctx['app']}".encode("utf-8")
    client = _get_kms_client(kms_client)
    resp = client.generate_data_key(KeyId=key_id, KeySpec="AES_256", EncryptionContext=ctx)
    plaintext_dek = bytes(resp["Plaintext"])
    encrypted_dek = bytes(resp["CiphertextBlob"])
    if len(plaintext_dek) != 32:
        raise ValueError("KMS returned invalid data key length.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(plaintext_dek).encrypt(nonce, raw_key, aad)
    out = {
        "mode": KMS_ENVELOPE_MODE_V2,
        "kmsKeyId": key_id,
        "encryptedDataKeyB64": base64.b64encode(encrypted_dek).decode("ascii"),
        "nonceHex": nonce.hex(),
        "ciphertextHex": ciphertext.hex(),
        "encryptionContext": ctx,
        "aadBound": True,
    }
    if data_id is not None:
        out["dataId"] = int(data_id)
        out["keyRole"] = str(key_role or "raw").strip().lower()
    return out


def kms_decrypt_seed_key(
    envelope: dict,
    kms_client=None,
    *,
    expected_kms_key_id: str | None = None,
    expected_data_id: int | None = None,
    key_role: str = "raw",
    allow_legacy_v1: bool = False,
) -> str:
    """
    Unwrap an AWS KMS envelope-encrypted 32-byte AES seed key into lowercase 64-char hex (F59):
    - Enforces trusted AWS_KMS_KEY_ID env / expected_kms_key_id precedence over untrusted JSON kmsKeyId (rejects mismatch).
    - Enforces non-empty EncryptionContext with required protocol tag ('app': 'genochain-dispatcher') and dataId binding.
    - Enforces explicit AES-256-GCM AAD binding on aws-kms-envelope-v2 (blocks cross-dataset envelope swap).
    """
    if not isinstance(envelope, dict):
        raise ValueError("Invalid AWS KMS envelope format: expected dict.")
    mode = str(envelope.get("mode") or "").strip()
    if mode == KMS_ENVELOPE_MODE_V1:
        if not allow_legacy_v1:
            raise ValueError(
                "Legacy aws-kms-envelope-v1 without AAD binding is rejected by default; "
                "re-encrypt with aws-kms-envelope-v2 or pass allow_legacy_v1=True explicitly."
            )
    elif mode != KMS_ENVELOPE_MODE_V2:
        raise ValueError(
            f"Invalid AWS KMS envelope format (expected mode='{KMS_ENVELOPE_MODE_V2}', got {mode!r})."
        )

    encrypted_dek = base64.b64decode(str(envelope["encryptedDataKeyB64"]).encode("ascii"))
    nonce = bytes.fromhex(str(envelope["nonceHex"]))
    ciphertext = bytes.fromhex(str(envelope["ciphertextHex"]))
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise ValueError("Malformed KMS AES-GCM nonce or ciphertext.")

    # F59: Trusted operator AWS_KMS_KEY_ID strictly takes precedence over untrusted JSON envelope["kmsKeyId"]
    trusted_key_id = str(expected_kms_key_id or os.environ.get("AWS_KMS_KEY_ID") or "").strip()
    envelope_key_id = str(envelope.get("kmsKeyId") or "").strip()
    if trusted_key_id:
        if envelope_key_id and envelope_key_id != trusted_key_id:
            raise ValueError(
                "KMS key ID mismatch: untrusted envelope kmsKeyId does not match configured AWS_KMS_KEY_ID."
            )
        effective_key_id = trusted_key_id
    else:
        if not envelope_key_id:
            raise ValueError("KMS envelope missing kmsKeyId and AWS_KMS_KEY_ID is not configured.")
        effective_key_id = envelope_key_id

    # F59: Enforce mandatory non-empty EncryptionContext binding
    raw_ctx = envelope.get("encryptionContext")
    if not isinstance(raw_ctx, dict) or len(raw_ctx) == 0:
        raise ValueError("KMS envelope missing required non-empty encryptionContext.")
    ctx = {str(k).strip(): str(v).strip() for k, v in raw_ctx.items() if str(k).strip() and str(v).strip()}
    if ctx.get("app") != "genochain-dispatcher":
        raise ValueError(
            f"KMS envelope encryptionContext missing or invalid protocol tag app={ctx.get('app')!r}."
        )
    role = str(key_role or "raw").strip().lower()
    if expected_data_id is not None:
        exp_did_str = str(int(expected_data_id))
        if mode == KMS_ENVELOPE_MODE_V2 or "dataId" in ctx:
            if ctx.get("dataId") != exp_did_str:
                raise ValueError(
                    f"KMS envelope encryptionContext dataId mismatch (got {ctx.get('dataId')!r}, expected {exp_did_str!r})."
                )
        if "keyRole" in ctx and ctx.get("keyRole") != role:
            raise ValueError(
                f"KMS envelope encryptionContext keyRole mismatch (got {ctx.get('keyRole')!r}, expected {role!r})."
            )
        if "dataId" in envelope and str(envelope.get("dataId")) != exp_did_str:
            raise ValueError(
                f"KMS envelope dataId field mismatch (got {envelope.get('dataId')!r}, expected {exp_did_str!r})."
            )

    client = _get_kms_client(kms_client)
    decrypt_kwargs = {
        "CiphertextBlob": encrypted_dek,
        "EncryptionContext": ctx,
        "KeyId": effective_key_id,
    }
    resp = client.decrypt(**decrypt_kwargs)
    plaintext_dek = bytes(resp["Plaintext"])
    if len(plaintext_dek) != 32:
        raise ValueError("KMS decrypt returned invalid data key length.")

    if mode == KMS_ENVELOPE_MODE_V2:
        if expected_data_id is not None:
            aad = build_vault_envelope_aad(int(expected_data_id), role, vault_version=3)
        elif "dataId" in ctx and ctx["dataId"].isdigit():
            aad = build_vault_envelope_aad(int(ctx["dataId"]), ctx.get("keyRole", role), vault_version=3)
        else:
            aad = f"{VAULT_AAD_DOMAIN}|app={ctx['app']}".encode("utf-8")
    else:
        aad = None

    raw_key = AESGCM(plaintext_dek).decrypt(nonce, ciphertext, aad)
    if len(raw_key) != 32:
        raise ValueError("Decrypted seed key length mismatch (expected 32 bytes).")
    return raw_key.hex()


def check_and_record_rotation_rate_limit(
    rotation_history: dict,
    buyer_addr: str,
    max_per_hour: int = DEFAULT_MAX_ROTATIONS_PER_HOUR,
    now_ts: int | None = None,
    record: bool = False,
) -> tuple[bool, int]:
    """Enforce per-buyer rolling 1-hour key-rotation rate limit to prevent worker ETH gas drain."""
    now = int(time.time() if now_ts is None else now_ts)
    cutoff = now - 3600
    key = str(buyer_addr or "").lower()
    raw_list = rotation_history.get(key)
    recent = []
    for ts in (raw_list if isinstance(raw_list, list) else []):
        parsed_ts = _parse_optional_int(ts, min_value=0)
        if parsed_ts is not None and parsed_ts > cutoff:
            recent.append(parsed_ts)
    limit = max(1, int(max_per_hour))
    if len(recent) >= limit:
        rotation_history[key] = recent
        return False, len(recent)
    if record:
        recent.append(now)
    if recent:
        rotation_history[key] = recent
    else:
        rotation_history.pop(key, None)
    return True, len(recent)


def emit_log(json_mode: bool, level: str, event: str, message: str, **fields) -> None:
    """Emit structured JSON log line when --json-logs is active, otherwise concise plaintext (F52 centrally redacted)."""
    safe_msg = redact_sensitive_url_text(message)
    if json_mode:
        safe_fields = {
            k: (redact_sensitive_url_text(v) if isinstance(v, str) else v)
            for k, v in fields.items()
        }
        record = {
            "ts": int(time.time()),
            "level": level,
            "event": event,
            "message": safe_msg,
            **safe_fields,
        }
        print(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    else:
        print(safe_msg)


def render_prometheus_metrics(state: dict) -> str:
    """Format dispatcher runtime metrics in Prometheus text exposition format 0.0.4."""
    lines = [
        "# HELP genochain_dispatcher_up 1 when last RPC poll succeeded, 0 when degraded.",
        "# TYPE genochain_dispatcher_up gauge",
        f"genochain_dispatcher_up {1 if state.get('rpcConnected') else 0}",
        "# HELP genochain_dispatcher_cycles_total Total poll cycles executed.",
        "# TYPE genochain_dispatcher_cycles_total counter",
        f"genochain_dispatcher_cycles_total {int(state.get('cyclesTotal', 0))}",
        "# HELP genochain_dispatcher_dispatched_total Total RSA-OAEP key capsules delivered on-chain.",
        "# TYPE genochain_dispatcher_dispatched_total counter",
        f"genochain_dispatcher_dispatched_total {int(state.get('dispatchedTotal', 0))}",
        "# HELP genochain_dispatcher_quarantined_total Total poison-pill orders quarantined at 0 gas.",
        "# TYPE genochain_dispatcher_quarantined_total counter",
        f"genochain_dispatcher_quarantined_total {int(state.get('quarantinedTotal', 0))}",
        "# HELP genochain_dispatcher_skipped_total Total order evaluations skipped.",
        "# TYPE genochain_dispatcher_skipped_total counter",
        f"genochain_dispatcher_skipped_total {int(state.get('skippedTotal', 0))}",
        "# HELP genochain_dispatcher_rotation_rate_limited_total Total key-rotation re-deliveries throttled.",
        "# TYPE genochain_dispatcher_rotation_rate_limited_total counter",
        f"genochain_dispatcher_rotation_rate_limited_total {int(state.get('rotationRateLimitedTotal', 0))}",
        "# HELP genochain_dispatcher_rpc_errors_total Total RPC poll cycle errors.",
        "# TYPE genochain_dispatcher_rpc_errors_total counter",
        f"genochain_dispatcher_rpc_errors_total {int(state.get('rpcErrorsTotal', 0))}",
        "# HELP genochain_dispatcher_pending_orders Current pending orders in checkpoint.",
        "# TYPE genochain_dispatcher_pending_orders gauge",
        f"genochain_dispatcher_pending_orders {int(state.get('pendingOrders', 0))}",
        "# HELP genochain_dispatcher_active_dispatched Current active dispatched keys in checkpoint.",
        "# TYPE genochain_dispatcher_active_dispatched gauge",
        f"genochain_dispatcher_active_dispatched {int(state.get('activeDispatched', 0))}",
        "# HELP genochain_dispatcher_last_block Latest processed EVM block height.",
        "# TYPE genochain_dispatcher_last_block gauge",
        f"genochain_dispatcher_last_block {int(state.get('lastBlock', 0))}",
        "# HELP genochain_dispatcher_seed_keys Number of custodial dataset keys currently loaded from vault.",
        "# TYPE genochain_dispatcher_seed_keys gauge",
        f"genochain_dispatcher_seed_keys {int(state.get('seedKeyCount', 0))}",
    ]
    return "\n".join(lines) + "\n"


def _invoke_kms_decrypt(envelope: dict, *, expected_data_id: int, key_role: str) -> str:
    """Invoke kms_decrypt_seed_key with dataId/keyRole binding (preserving 1-arg test double compatibility)."""
    try:
        return kms_decrypt_seed_key(envelope, expected_data_id=expected_data_id, key_role=key_role)
    except TypeError as exc:
        if "unexpected keyword argument" in str(exc) or "takes 1 positional argument" in str(exc):
            return kms_decrypt_seed_key(envelope)
        raise


def load_vault_keys(vault_file: str, base_dir: str) -> tuple[dict[int, str], dict[int, str]]:
    """
    Load custodial dataset AES key envelopes (and optional summary key envelopes) from vault_file.
    Returns (seed_keys, seed_summary_keys). Blocks any plaintext aesKeyHex per INVARIANT-01.
    Enforces explicit AES-256-GCM AAD binding (dataId + role + vaultVersion) on vaultVersion >= 3
    or any vault declaring aadBinding (F59).
    """
    seed_keys: dict[int, str] = {}
    seed_summary_keys: dict[int, str] = {}
    if not vault_file or not os.path.exists(vault_file):
        return seed_keys, seed_summary_keys
    with open(vault_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    vault_ver = int(data.get("vaultVersion", 1) or 1) if isinstance(data, dict) else 1
    aad_required = bool(isinstance(data, dict) and (data.get("aadBinding") or vault_ver >= 3))
    seed_items = data.get("seeds", [])
    needs_local_vault_key = any(
        isinstance(item, dict)
        and (
            ("encryptedKeyEnvelopeHex" in item and "kmsKeyEnvelope" not in item)
            or ("encryptedSummaryKeyEnvelopeHex" in item and "kmsSummaryKeyEnvelope" not in item)
        )
        for item in seed_items
    )
    vault_key = (
        load_dispatcher_vault_key(base_dir, vault_data=data, vault_file=vault_file)
        if needs_local_vault_key
        else None
    )
    for item in seed_items:
        if not isinstance(item, dict):
            continue
        d_id = int(item["dataId"])
        if "kmsKeyEnvelope" in item:
            seed_keys[d_id] = _invoke_kms_decrypt(item["kmsKeyEnvelope"], expected_data_id=d_id, key_role="raw")
        elif "encryptedKeyEnvelopeHex" in item:
            seed_keys[d_id] = unwrap_seed_key_envelope(
                item["encryptedKeyEnvelopeHex"],
                vault_key,
                data_id=d_id,
                key_role="raw",
                vault_version=vault_ver,
                allow_legacy_no_aad=(not aad_required),
            )
        elif "aesKeyHex" in item:
            raise ValueError(
                f"Plaintext aesKeyHex detected for dataId={item.get('dataId')} - blocked by INVARIANT-01."
            )
        if "kmsSummaryKeyEnvelope" in item:
            seed_summary_keys[d_id] = _invoke_kms_decrypt(
                item["kmsSummaryKeyEnvelope"], expected_data_id=d_id, key_role="summary"
            )
        elif "encryptedSummaryKeyEnvelopeHex" in item:
            seed_summary_keys[d_id] = unwrap_seed_key_envelope(
                item["encryptedSummaryKeyEnvelopeHex"],
                vault_key,
                data_id=d_id,
                key_role="summary",
                vault_version=vault_ver,
                allow_legacy_no_aad=(not aad_required),
            )
    return seed_keys, seed_summary_keys


def get_vault_file_stat_sig(vault_file: str) -> tuple[int, int, int] | None:
    """Return (st_mtime_ns, st_size, st_ino) signature for vault hot-reload detection, or None if absent (F59)."""
    try:
        st = os.stat(vault_file)
        return (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
    except OSError:
        return None


class _BoundedHealthServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bounded by a concurrency semaphore and socket timeout for /healthz & /metrics."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = 16, socket_timeout_sec: float = 5.0):
        self._max_workers = max(2, int(max_workers))
        self._socket_timeout = max(1.0, float(socket_timeout_sec))
        self._worker_sem = threading.BoundedSemaphore(self._max_workers)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._worker_sem.acquire(blocking=False):
            try:
                request.settimeout(0.0)
                body_503 = b'{"error":"Health server concurrency cap."}'
                request.send(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body_503)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body_503
                )
            except Exception:
                pass
            self.shutdown_request(request)
            return
        try:
            request.settimeout(self._socket_timeout)
            t = threading.Thread(
                target=self._bounded_process_request_thread,
                args=(request, client_address),
                daemon=True,
            )
            t.start()
        except Exception:
            self._worker_sem.release()
            self.shutdown_request(request)

    def _bounded_process_request_thread(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._worker_sem.release()


def resolve_genomic_nft_address(registry, addresses: dict, registry_address: str) -> str | None:
    """
    Dynamically resolve GenomicNFT address from the active registry via registry.genomicNFT().
    Falls back to baked contractAddresses.json ONLY if the RPC call fails AND registry_address
    matches the baked GenomicsRegistry address (preventing stale NFT binding on REGISTRY_ADDRESS overrides).
    """
    try:
        resolved = registry.functions.genomicNFT().call()
        if resolved and Web3.is_address(resolved) and int(resolved, 16) != 0:
            return Web3.to_checksum_address(resolved)
    except Exception:
        pass
    baked_reg = str((addresses or {}).get("GenomicsRegistry") or "").strip().lower()
    if baked_reg and baked_reg == str(registry_address or "").strip().lower():
        baked_nft = (addresses or {}).get("GenomicNFT")
        if baked_nft and Web3.is_address(baked_nft) and int(baked_nft, 16) != 0:
            return Web3.to_checksum_address(baked_nft)
    return None


def start_health_server(
    host: str,
    port: int,
    state: dict,
    state_lock: threading.Lock,
    max_workers: int = 16,
    socket_timeout_sec: float = 5.0,
):
    """Start bounded lightweight /healthz and /metrics HTTP server in a daemon thread."""

    class _HealthHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _serve(self, *, send_body: bool):
            path_only = self.path.split("?", 1)[0]
            with state_lock:
                snap = dict(state)
            if path_only == "/healthz":
                healthy = bool(snap.get("rpcConnected", False))
                body = json.dumps(
                    {
                        "status": "ok" if healthy else "degraded",
                        "chainId": snap.get("chainId"),
                        "lastBlock": int(snap.get("lastBlock", 0)),
                        "cyclesTotal": int(snap.get("cyclesTotal", 0)),
                        "seedKeyCount": int(snap.get("seedKeyCount", 0)),
                        "pendingOrders": int(snap.get("pendingOrders", 0)),
                        "activeDispatched": int(snap.get("activeDispatched", 0)),
                        "quarantined": int(snap.get("quarantined", 0)),
                        "updatedAt": int(snap.get("updatedAt", 0)),
                    }
                ).encode("utf-8")
                self.send_response(200 if healthy else 503)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                return
            if path_only == "/metrics":
                body = render_prometheus_metrics(snap).encode("utf-8")
                self.send_response(200)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self._serve(send_body=True)

        def do_HEAD(self):
            self._serve(send_body=False)

    server = _BoundedHealthServer(
        (host, int(port)),
        _HealthHandler,
        max_workers=max_workers,
        socket_timeout_sec=socket_timeout_sec,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def unwrap_seed_key_envelope_bytes(
    envelope_hex: str,
    vault_key: bytes | bytearray,
    *,
    data_id: int | None = None,
    key_role: str = "raw",
    vault_version: int = 3,
    allow_legacy_no_aad: bool = False,
) -> bytearray:
    """DISP-01: Unwrap AES-256-GCM vault envelope directly into a mutable zeroable 32-byte bytearray."""
    blob = bytes.fromhex(str(envelope_hex or "").strip().removeprefix("0x").removeprefix("0X"))
    if len(blob) < 12 + 16:
        raise ValueError("Malformed seed key envelope: truncated nonce or GCM tag.")
    nonce, ct_and_tag = blob[:12], blob[12:]
    ver = int(vault_version)
    if ver >= 3 or not allow_legacy_no_aad:
        if data_id is None:
            raise ValueError("data_id is required to authenticate AES-256-GCM AAD for vault envelope.")
        aad = build_vault_envelope_aad(int(data_id), key_role, ver)
    else:
        aad = None
    raw_key = AESGCM(bytes(vault_key)).decrypt(nonce, ct_and_tag, aad)
    if len(raw_key) != 32:
        raise ValueError(f"Decrypted seed key length mismatch (expected 32 bytes, got {len(raw_key)}).")
    return bytearray(raw_key)


def unwrap_seed_key_envelope(
    envelope_hex: str,
    vault_key: bytes,
    *,
    data_id: int | None = None,
    key_role: str = "raw",
    vault_version: int = 3,
    allow_legacy_no_aad: bool = False,
) -> str:
    """
    Unwrap AES-256-GCM vault envelope into ephemeral 32-byte session key hex in memory (F59).
    Enforces explicit AES-256-GCM AAD binding (dataId + keyRole + vaultVersion) by default,
    failing closed against cross-dataset envelope swaps. Legacy v1/v2 vaults without AAD are
    permitted ONLY when vault_version < 3 and allow_legacy_no_aad=True.
    """
    buf = unwrap_seed_key_envelope_bytes(
        envelope_hex,
        vault_key,
        data_id=data_id,
        key_role=key_role,
        vault_version=vault_version,
        allow_legacy_no_aad=allow_legacy_no_aad,
    )
    try:
        return bytes(buf).hex()
    finally:
        wipe_bytearray(buf)


class OnDemandSeedVault:
    """
    DISP-01: Demo/seed-only custodial envelope store that keeps ONLY encrypted envelopes in RAM
    between deliveries, unwraps a single dataset's DEK(s) strictly on-demand inside
    `checkout_ephemeral_keys()` into mutable `bytearray`s (NEVER bulk-decrypting all DEKs on
    `reload()`), and scrubs those `bytearray` buffers to all-zeros immediately on exit.

    Honest CPython Memory-Scrubbing Scope (DISP-01):
    `wipe_bytearray()` overwrites the mutable `bytearray` backing buffer in-place, minimizing
    exposure window in application RAM. However, CPython does not guarantee deterministic erasure
    of immutable temporary `bytes`/`str` objects created inside `cryptography`/JSON/stdlib internals
    or heap allocator freed pages. Production non-demo custody MUST use hardware KMS/HSM enclaves
    (`--kms-cmd` / KMS envelope mode) or disable custodial dispatch entirely (`disableCapsuleDispatcher()`).
    """

    def __init__(self, vault_file: str | None, base_dir: str):
        self._vault_file = vault_file or ""
        self._base_dir = base_dir
        self._vault_ver = 3
        self._aad_required = True
        self._usage_profile = "demo-seed-only"
        self._vault_data: dict = {}
        self._items_by_id: dict[int, dict] = {}
        self.reload()

    @property
    def usage_profile(self) -> str:
        return self._usage_profile

    def __len__(self) -> int:
        return len(self._items_by_id)

    def __contains__(self, data_id: object) -> bool:
        try:
            return int(data_id) in self._items_by_id  # type: ignore[arg-type]
        except Exception:
            return False

    def keys(self):
        return self._items_by_id.keys()

    @staticmethod
    def _validate_envelope_structure(envelope_hex: object, label: str, data_id: int) -> None:
        if not isinstance(envelope_hex, str) or not envelope_hex.strip():
            raise ValueError(f"Malformed {label} for dataId={data_id}: expected non-empty hex string.")
        clean_hex = envelope_hex.strip().removeprefix("0x").removeprefix("0X")
        try:
            blob = bytes.fromhex(clean_hex)
        except ValueError as err:
            raise ValueError(f"Malformed {label} for dataId={data_id}: invalid hex ({err}).") from err
        if len(blob) < 12 + 16:
            raise ValueError(
                f"Malformed {label} for dataId={data_id}: truncated AES-GCM nonce or authentication tag."
            )

    def reload(self) -> None:
        """
        DISP-01: Load and structurally validate encrypted seed envelopes WITHOUT bulk-decrypting
        any DEKs or loading the master vault key at startup. Actual decryption happens strictly
        on-demand per dataset inside `checkout_ephemeral_keys(data_id)`.
        """
        if not self._vault_file or not os.path.exists(self._vault_file):
            self._vault_data = {}
            self._items_by_id = {}
            return
        enforce_restrictive_file_acl(self._vault_file, is_directory=False)
        with open(self._vault_file, "r", encoding="utf-8") as vf:
            data = json.load(vf)
        if not isinstance(data, dict):
            raise ValueError("Invalid custodial vault JSON root: expected object.")
        vault_ver = int(data.get("vaultVersion", 1) or 1)
        aad_required = bool(data.get("aadBinding") or vault_ver >= 3)
        usage_prof = str(data.get("usageProfile") or "demo-seed-only").strip()
        seed_items = data.get("seeds", [])
        if not isinstance(seed_items, list):
            raise ValueError("Invalid custodial vault 'seeds' field: expected list.")
        parsed_items: dict[int, dict] = {}
        for item in seed_items:
            if not isinstance(item, dict):
                continue
            if "aesKeyHex" in item or "summaryKeyHex" in item:
                raise ValueError(
                    f"Plaintext AES key detected in vault for dataId={item.get('dataId')} - blocked by INV-01."
                )
            d_id = int(item["dataId"])
            if d_id <= 0:
                raise ValueError(f"Invalid dataset id in vault: {d_id}")
            if "kmsKeyEnvelope" in item:
                if not item["kmsKeyEnvelope"]:
                    raise ValueError(f"Empty kmsKeyEnvelope for dataId={d_id}.")
            elif "encryptedKeyEnvelopeHex" in item:
                self._validate_envelope_structure(item["encryptedKeyEnvelopeHex"], "encryptedKeyEnvelopeHex", d_id)
            else:
                continue
            if "kmsSummaryKeyEnvelope" in item:
                if not item["kmsSummaryKeyEnvelope"]:
                    raise ValueError(f"Empty kmsSummaryKeyEnvelope for dataId={d_id}.")
            elif "encryptedSummaryKeyEnvelopeHex" in item:
                self._validate_envelope_structure(
                    item["encryptedSummaryKeyEnvelopeHex"], "encryptedSummaryKeyEnvelopeHex", d_id
                )
            parsed_items[d_id] = dict(item)

        self._vault_ver = vault_ver
        self._aad_required = aad_required
        self._usage_profile = usage_prof
        self._vault_data = {k: v for k, v in data.items() if k != "seeds"}
        self._items_by_id = parsed_items

    @contextmanager
    def checkout_ephemeral_keys(self, data_id: int):
        """Unwrap (raw_dek_bytearray, summary_dek_bytearray | None) on-demand and wipe both on exit."""
        d_id = int(data_id)
        item = self._items_by_id.get(d_id)
        if item is None:
            raise KeyError(f"Dataset #{d_id} envelope not present in custodial vault.")
        needs_local = (
            ("encryptedKeyEnvelopeHex" in item and "kmsKeyEnvelope" not in item)
            or ("encryptedSummaryKeyEnvelopeHex" in item and "kmsSummaryKeyEnvelope" not in item)
        )
        vkey_buf = (
            bytearray(load_dispatcher_vault_key(self._base_dir, vault_data=self._vault_data, vault_file=self._vault_file))
            if needs_local
            else None
        )
        raw_buf: bytearray | None = None
        sum_buf: bytearray | None = None
        try:
            if "kmsKeyEnvelope" in item:
                raw_buf = bytearray.fromhex(
                    _invoke_kms_decrypt(item["kmsKeyEnvelope"], expected_data_id=d_id, key_role="raw")
                )
            else:
                raw_buf = unwrap_seed_key_envelope_bytes(
                    item["encryptedKeyEnvelopeHex"],
                    vkey_buf,  # type: ignore[arg-type]
                    data_id=d_id,
                    key_role="raw",
                    vault_version=self._vault_ver,
                    allow_legacy_no_aad=(not self._aad_required),
                )
            if "kmsSummaryKeyEnvelope" in item:
                sum_buf = bytearray.fromhex(
                    _invoke_kms_decrypt(item["kmsSummaryKeyEnvelope"], expected_data_id=d_id, key_role="summary")
                )
            elif "encryptedSummaryKeyEnvelopeHex" in item:
                sum_buf = unwrap_seed_key_envelope_bytes(
                    item["encryptedSummaryKeyEnvelopeHex"],
                    vkey_buf,  # type: ignore[arg-type]
                    data_id=d_id,
                    key_role="summary",
                    vault_version=self._vault_ver,
                    allow_legacy_no_aad=(not self._aad_required),
                )
            yield raw_buf, sum_buf
        finally:
            wipe_bytearray(vkey_buf)
            wipe_bytearray(raw_buf)
            wipe_bytearray(sum_buf)


_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")


def _parse_optional_int(value, *, min_value: int | None = None) -> int | None:
    """Safely parse optional integer checkpoint fields without raising on '', None, bool, or corrupt strings."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            parsed = int(s, 10)
        except ValueError:
            return None
    else:
        return None
    if min_value is not None and parsed < min_value:
        return None
    return parsed


def compute_cycle_start_block(
    *,
    cycle_num: int,
    from_block: int | None,
    saved_block: int,
    deployed_block: int,
    latest_block: int,
    block_window: int,
    initial_start_block: int | None = None,
) -> tuple[int, int | None]:
    """
    Compute event scan start_block and preserved initial_start_block across cycles.
    Preserves Cycle 1's effective initial_start_block while saved_block == 0 && deployed_block == 0
    so interrupted/unresolved-inFlight Cycle 1 never causes Cycle 2+ to skip blocks.
    """
    if from_block is not None and cycle_num == 1:
        start_block = max(0, int(from_block))
        next_initial = start_block if saved_block == 0 else initial_start_block
        return start_block, next_initial
    if 0 < saved_block <= latest_block:
        return max(deployed_block, saved_block - 5), None
    if deployed_block > 0:
        return min(latest_block, deployed_block), None
    if initial_start_block is not None:
        preserved = max(0, min(int(latest_block), int(initial_start_block)))
        return preserved, preserved
    start_block = max(0, int(latest_block) - int(block_window))
    return start_block, start_block


def b64url_decode(b64_str: str) -> bytes:
    """Decode base64url string strictly per RFC 4648 (rejecting non-alphabet characters and invalid padding)."""
    if not isinstance(b64_str, str) or not b64_str or not _B64URL_RE.fullmatch(b64_str):
        raise ValueError("Invalid base64url encoding: illegal character or padding.")
    stripped = b64_str.rstrip("=")
    rem = len(stripped) % 4
    if rem == 1:
        raise ValueError("Invalid base64url length (len % 4 == 1).")
    if "=" in b64_str and len(b64_str) % 4 != 0:
        raise ValueError("Invalid base64url padding length.")
    padded = stripped + ("=" * ((4 - rem) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _validate_rsa_pubkey(pub_key):
    """Ensure imported public key is RSA with bounded modulus [2048, 4096] bits and odd exponent >= 65537."""
    if not isinstance(pub_key, RSAPublicKey):
        raise ValueError(f"Unsupported public key type: expected RSA public key, got {type(pub_key).__name__}")
    if pub_key.key_size < MIN_RSA_KEY_BITS or pub_key.key_size > MAX_RSA_KEY_BITS:
        raise ValueError(
            f"Unsupported RSA public key size rejected: key_size={pub_key.key_size} bits "
            f"(allowed [{MIN_RSA_KEY_BITS}, {MAX_RSA_KEY_BITS}] bits)."
        )
    e_val = int(pub_key.public_numbers().e)
    if e_val < MIN_RSA_PUBLIC_EXPONENT or e_val > MAX_RSA_PUBLIC_EXPONENT or (e_val & 1) == 0:
        raise ValueError(
            f"Invalid RSA public exponent e={e_val} (must be odd integer in [{MIN_RSA_PUBLIC_EXPONENT}, {MAX_RSA_PUBLIC_EXPONENT}])."
        )
    return pub_key


def import_jwk_rsa_pubkey(jwk_str: str):
    """Import and strictly validate an RSA (2048..4096-bit, odd e in [65537, 65537]) public key from JWK or SPKI PEM."""
    if not jwk_str:
        raise ValueError("Empty public key string.")
    if isinstance(jwk_str, str) and jwk_str.strip().startswith("-----BEGIN"):
        trimmed = jwk_str.strip()
        pem_bytes = trimmed.encode("utf-8")
        if len(pem_bytes) > MAX_PEM_PUBKEY_BYTES:
            raise ValueError(
                f"Oversized SPKI PEM public key rejected ({len(pem_bytes)} B > {MAX_PEM_PUBKEY_BYTES} B limit)."
            )
        if trimmed.count("-----BEGIN PUBLIC KEY-----") != 1 or not trimmed.endswith("-----END PUBLIC KEY-----"):
            raise ValueError("Malformed or concatenated SPKI PEM public key block.")
        try:
            pub_key = serialization.load_pem_public_key(pem_bytes)
        except (UnsupportedAlgorithm, ValueError, TypeError) as pem_err:
            raise ValueError(f"Unsupported or invalid SPKI PEM public key: {pem_err}") from pem_err
        return _validate_rsa_pubkey(pub_key)

    if isinstance(jwk_str, str):
        if len(jwk_str) > MAX_JWK_PUBKEY_CHARS:
            raise ValueError(
                f"Oversized JWK public key rejected ({len(jwk_str)} chars > {MAX_JWK_PUBKEY_CHARS} limit)."
            )
        jwk = json.loads(jwk_str)
    else:
        jwk = jwk_str
    if not isinstance(jwk, dict):
        raise ValueError("Invalid JWK public key: expected JSON object.")
    kty = jwk.get("kty")
    if kty is not None and str(kty).upper() != "RSA":
        raise ValueError(f"Unsupported JWK kty '{kty}': expected 'RSA'.")
    if "n" not in jwk or "e" not in jwk:
        raise ValueError("Invalid RSA JWK: missing required 'n' or 'e' component.")
    if not isinstance(jwk["n"], str) or not isinstance(jwk["e"], str):
        raise ValueError("Invalid RSA JWK: 'n' and 'e' must be base64url strings.")
    if len(jwk["n"]) > 1024 or len(jwk["e"]) > 32:
        raise ValueError("Oversized RSA JWK component ('n' or 'e') rejected before decoding.")
    n_bytes = b64url_decode(jwk["n"])
    e_bytes = b64url_decode(jwk["e"])
    if len(n_bytes) > MAX_RSA_MODULUS_BYTES:
        raise ValueError(
            f"Oversized RSA JWK modulus rejected ({len(n_bytes)} B > {MAX_RSA_MODULUS_BYTES} B cap)."
        )
    if len(e_bytes) == 0 or len(e_bytes) > 8:
        raise ValueError(f"Invalid RSA JWK public exponent byte length ({len(e_bytes)} B).")
    n_int = int.from_bytes(n_bytes, byteorder="big")
    e_int = int.from_bytes(e_bytes, byteorder="big")
    n_bits = n_int.bit_length()
    if n_bits < MIN_RSA_KEY_BITS or n_bits > MAX_RSA_KEY_BITS:
        raise ValueError(
            f"Unsupported RSA JWK modulus bit length: {n_bits} bits (allowed [{MIN_RSA_KEY_BITS}, {MAX_RSA_KEY_BITS}])."
        )
    if e_int < MIN_RSA_PUBLIC_EXPONENT or e_int > MAX_RSA_PUBLIC_EXPONENT or (e_int & 1) == 0:
        raise ValueError(
            f"Invalid RSA public exponent e={e_int} (must be odd integer in [{MIN_RSA_PUBLIC_EXPONENT}, {MAX_RSA_PUBLIC_EXPONENT}])."
        )
    try:
        pub_key = RSAPublicNumbers(e_int, n_int).public_key()
    except (UnsupportedAlgorithm, ValueError, TypeError) as rsa_err:
        raise ValueError(f"Invalid RSA JWK public key parameters: {rsa_err}") from rsa_err
    return _validate_rsa_pubkey(pub_key)


def _compute_capsule_envelope_mac(
    raw_key_bytes: bytes,
    *,
    version: str,
    algorithm: str,
    owner: str,
    recipient: str,
    timestamp: int,
    key_cipher_hex: str,
    summary_key_cipher_hex: str = "",
) -> str:
    """Compute canonical domain-separated HMAC-SHA256 over capsule envelope metadata and ciphertexts (matches asymmetric.js)."""
    clean_key = str(key_cipher_hex or "").strip().lower()
    if clean_key.startswith("0x"):
        clean_key = clean_key[2:]
    clean_sum = str(summary_key_cipher_hex or "").strip().lower()
    if clean_sum.startswith("0x"):
        clean_sum = clean_sum[2:]
    mac_key = hashlib.sha256(b"GENOCHAIN-CAPSULE-MAC-KEY-V1:" + raw_key_bytes).digest()
    canonical = json.dumps(
        [
            "GENOCHAIN-CAPSULE-V2",
            str(version or "").strip(),
            str(algorithm or "").strip(),
            str(owner or "").strip().lower(),
            str(recipient or "").strip().lower(),
            str(timestamp),
            clean_key,
            clean_sum,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()


def package_rsa_capsule(
    aes_key_hex: str | bytes | bytearray,
    buyer_pubkey_jwk_str: str,
    buyer_addr: str,
    owner_addr: str,
    summary_key_hex: str | bytes | bytearray | None = None,
) -> str:
    """Wrap raw AES key (and optional independent summary PDF AES key) with buyer's RSA-OAEP (>= 2048-bit) public key."""
    pubkey = import_jwk_rsa_pubkey(buyer_pubkey_jwk_str)
    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    raw_buf: bytearray | None = None
    sum_buf: bytearray | None = None
    try:
        if isinstance(aes_key_hex, (bytes, bytearray)):
            raw_buf = bytearray(aes_key_hex)
        else:
            clean_aes_hex = str(aes_key_hex).strip()
            if clean_aes_hex.lower().startswith("0x"):
                clean_aes_hex = clean_aes_hex[2:]
            raw_buf = bytearray.fromhex(clean_aes_hex)
        if len(raw_buf) != 32:
            raise ValueError(f"Invalid AES-256 key length: expected 32 bytes, got {len(raw_buf)}.")

        ciphertext = pubkey.encrypt(bytes(raw_buf), oaep_padding)
        key_cipher_hex = ciphertext.hex()
        if len(key_cipher_hex) < 512 or len(key_cipher_hex) % 2 != 0 or set(key_cipher_hex) == {"0"}:
            raise ValueError(
                f"Generated keyCipher failed RFC 8017 length/non-zero check (len={len(key_cipher_hex)} < 512)."
            )

        version = "GENO-ASYM-RSA-OAEP-v2"
        algorithm = f"RSA-OAEP-{pubkey.key_size}/SHA-256"
        timestamp_ms = int(time.time() * 1000)
        capsule = {
            "version": version,
            "algorithm": algorithm,
            "authMode": "hmac-v1",
            "owner": owner_addr,
            "recipient": buyer_addr,
            "keyCipher": key_cipher_hex,
            "timestamp": timestamp_ms,
        }
        sum_cipher_hex = ""
        if summary_key_hex is not None:
            if isinstance(summary_key_hex, (bytes, bytearray)):
                if len(summary_key_hex) > 0:
                    sum_buf = bytearray(summary_key_hex)
                    if len(sum_buf) != 32:
                        raise ValueError(f"Invalid summaryKey byte length: expected 32 bytes, got {len(sum_buf)}.")
                    sum_ciphertext = pubkey.encrypt(bytes(sum_buf), oaep_padding)
                    sum_cipher_hex = sum_ciphertext.hex()
                    capsule["summaryKeyCipher"] = sum_cipher_hex
            elif str(summary_key_hex).strip() != "":
                clean_sum_hex = str(summary_key_hex).strip()
                if clean_sum_hex.lower().startswith("0x"):
                    clean_sum_hex = clean_sum_hex[2:]
                if len(clean_sum_hex) != 64:
                    raise ValueError(
                        f"Invalid summaryKeyHex length: expected 64 hex chars (32 bytes), got {len(clean_sum_hex)}."
                    )
                try:
                    sum_buf = bytearray.fromhex(clean_sum_hex)
                except ValueError as hex_err:
                    raise ValueError("Invalid summaryKeyHex: non-hex characters detected.") from hex_err
                if len(sum_buf) != 32:
                    raise ValueError(f"Invalid summaryKeyHex byte length: expected 32 bytes, got {len(sum_buf)}.")
                sum_ciphertext = pubkey.encrypt(bytes(sum_buf), oaep_padding)
                sum_cipher_hex = sum_ciphertext.hex()
                capsule["summaryKeyCipher"] = sum_cipher_hex
        capsule["envelopeMac"] = _compute_capsule_envelope_mac(
            bytes(raw_buf),
            version=version,
            algorithm=algorithm,
            owner=owner_addr,
            recipient=buyer_addr,
            timestamp=timestamp_ms,
            key_cipher_hex=key_cipher_hex,
            summary_key_cipher_hex=sum_cipher_hex,
        )
        return json.dumps(capsule, separators=(",", ":"))
    finally:
        wipe_bytearray(raw_buf)
        wipe_bytearray(sum_buf)


class ArtifactVerificationError(ValueError):
    """Base error raised when pre-delivery ciphertext hash or DEK authentication fails (DISP-02)."""


class ArtifactMetadataUnavailableError(RuntimeError):
    """Transient fail-closed error raised when on-chain artifact hashes cannot be reliably fetched/parsed (DISP-02)."""


class ArtifactHashMismatchError(ArtifactVerificationError):
    """Raised when streamed IPFS artifact SHA-256 does not match the on-chain hash anchor."""


class ArtifactDecryptionError(ArtifactVerificationError):
    """Raised when the custodial DEK fails authenticated AES-256-GCM / GNC2 decryption."""


def build_gnc2_chunk_aad_37b(
    chunk_size: int,
    chunk_index: int,
    chunk_count: int,
    total_plaintext_size: int,
    stream_id: bytes,
) -> bytes:
    """DISP-02: Build exact 37-byte GNC2 base AAD matching crypto/core/streaming.js:50-77."""
    if len(stream_id) != 12:
        raise ArtifactDecryptionError(f"Invalid GNC2 streamId length: {len(stream_id)} != 12")
    is_final = 1 if chunk_index == (chunk_count - 1) else 0
    return struct.pack(
        ">4sIIIQB12s",
        b"GNC2",
        int(chunk_size),
        int(chunk_index),
        int(chunk_count),
        int(total_plaintext_size),
        is_final,
        bytes(stream_id),
    )


def _read_exact_with_hash(stream, n: int, hasher) -> bytes:
    out = bytearray()
    rem = int(n)
    while rem > 0:
        piece = stream.read(min(65536, rem))
        if not piece:
            break
        hasher.update(piece)
        out.extend(piece)
        rem -= len(piece)
    return bytes(out)


def verify_single_artifact_stream(
    stream,
    *,
    dek_bytes: bytes | bytearray,
    expected_sha256_hex: str | None = None,
    role_label: str = "raw",
) -> dict:
    """
    DISP-02: Stream-verify BOTH:
      1. Full-file SHA-256 digest against on-chain `rawDataHash` / `summaryHash` (bounded RAM, 0 full-file buffering for GNC2), AND
      2. Authenticated AES-256-GCM decryption using `dek_bytes` across ALL chunks (`GNC2` 37B AAD) or monolithic AES-GCM.
    Raises ArtifactHashMismatchError on SHA-256 mismatch and ArtifactDecryptionError on wrong key / tampered GCM tag.
    """
    if len(dek_bytes) != 32:
        raise ArtifactDecryptionError(f"Invalid {role_label} DEK length: expected 32 bytes, got {len(dek_bytes)}.")
    norm_expected = str(expected_sha256_hex or "").strip().lower().removeprefix("0x")
    if norm_expected == ("0" * 64):
        norm_expected = ""

    hasher = hashlib.sha256()
    aesgcm = AESGCM(bytes(dek_bytes))
    head4 = _read_exact_with_hash(stream, 4, hasher)
    if len(head4) < 4:
        raise ArtifactDecryptionError(f"Truncated {role_label} ciphertext stream (< 4 bytes).")

    if head4 == b"GNC2":
        hdr_rest = _read_exact_with_hash(stream, 16, hasher)
        if len(hdr_rest) != 16:
            raise ArtifactDecryptionError(f"Truncated {role_label} GNC2 20-byte header.")
        chunk_size, chunk_count, total_plain = struct.unpack(">IIQ", hdr_rest)
        if chunk_size == 0 or chunk_count == 0 or chunk_size > 16 * 1024 * 1024:
            raise ArtifactDecryptionError(
                f"Malformed {role_label} GNC2 header (chunkSize={chunk_size}, chunkCount={chunk_count})."
            )
        stream_id: bytes | None = None
        decrypted_total = 0
        dec_error: Exception | None = None
        for idx in range(chunk_count):
            len_buf = _read_exact_with_hash(stream, 4, hasher)
            if len(len_buf) != 4:
                dec_error = ArtifactDecryptionError(f"Truncated {role_label} GNC2 chunk #{idx} length prefix.")
                break
            (packed_len,) = struct.unpack(">I", len_buf)
            if packed_len < 28 or packed_len > (chunk_size + 64):
                dec_error = ArtifactDecryptionError(f"Invalid {role_label} GNC2 chunk #{idx} length ({packed_len}).")
                break
            iv12 = _read_exact_with_hash(stream, 12, hasher)
            ct_tag = _read_exact_with_hash(stream, packed_len - 12, hasher)
            if len(iv12) != 12 or len(ct_tag) != (packed_len - 12):
                dec_error = ArtifactDecryptionError(f"Truncated {role_label} GNC2 chunk #{idx} body.")
                break
            if idx == 0:
                stream_id = iv12
            if dec_error is None:
                aad37 = build_gnc2_chunk_aad_37b(chunk_size, idx, chunk_count, total_plain, stream_id)  # type: ignore[arg-type]
                try:
                    pt_buf = bytearray(aesgcm.decrypt(iv12, ct_tag, aad37))
                    decrypted_total += len(pt_buf)
                    wipe_bytearray(pt_buf)
                except Exception as gcm_exc:
                    dec_error = ArtifactDecryptionError(
                        f"{role_label} GNC2 chunk #{idx} AES-GCM authentication failed (wrong DEK or tampered ciphertext): {gcm_exc}"
                    )
        # Drain any trailing bytes so full-file SHA-256 is computed over 100% of the stream first!
        trailing = 0
        while True:
            extra = stream.read(65536)
            if not extra:
                break
            hasher.update(extra)
            trailing += len(extra)
        actual_sha = hasher.hexdigest()
        if norm_expected and actual_sha != norm_expected:
            raise ArtifactHashMismatchError(
                f"{role_label} artifact SHA-256 mismatch (actual={actual_sha}, expected={norm_expected})."
            )
        if dec_error is not None:
            raise dec_error
        if trailing > 0 or decrypted_total != total_plain:
            raise ArtifactDecryptionError(
                f"{role_label} GNC2 length mismatch (plain={decrypted_total}, header={total_plain}, trailing={trailing})."
            )
        return {"format": "GNC2", "sha256": actual_sha, "plaintextBytes": decrypted_total, "chunks": chunk_count}

    # Monolithic AES-256-GCM: 12B IV || ciphertext || 16B tag
    mono_buf = bytearray(head4)
    while True:
        piece = stream.read(65536)
        if not piece:
            break
        hasher.update(piece)
        if len(mono_buf) + len(piece) > MAX_MONOLITHIC_VERIFY_BYTES:
            raise ArtifactDecryptionError(
                f"{role_label} non-GNC2 artifact exceeds {MAX_MONOLITHIC_VERIFY_BYTES} B monolithic verification ceiling."
            )
        mono_buf.extend(piece)
    actual_sha = hasher.hexdigest()
    if norm_expected and actual_sha != norm_expected:
        wipe_bytearray(mono_buf)
        raise ArtifactHashMismatchError(
            f"{role_label} artifact SHA-256 mismatch (actual={actual_sha}, expected={norm_expected})."
        )
    if len(mono_buf) < 28:
        wipe_bytearray(mono_buf)
        raise ArtifactDecryptionError(f"Truncated {role_label} monolithic AES-GCM payload ({len(mono_buf)} B < 28 B).")
    try:
        iv_bytes = bytes(mono_buf[:12])
        ct_bytes = bytes(mono_buf[12:])
        try:
            pt_mono = bytearray(aesgcm.decrypt(iv_bytes, ct_bytes, b"GENOCHAIN-AES256GCM-SINGLE-V1"))
        except Exception:
            pt_mono = bytearray(aesgcm.decrypt(iv_bytes, ct_bytes, None))
        plain_len = len(pt_mono)
        wipe_bytearray(pt_mono)
    except Exception as gcm_exc:
        raise ArtifactDecryptionError(
            f"{role_label} monolithic AES-GCM authentication failed (wrong DEK or tampered ciphertext): {gcm_exc}"
        ) from gcm_exc
    finally:
        wipe_bytearray(mono_buf)
    return {"format": "AES-256-GCM", "sha256": actual_sha, "plaintextBytes": plain_len, "chunks": 1}


def _open_dispatcher_artifact_stream(
    cid: str,
    *,
    data_id: int,
    chain_id: int,
    registry_address: str,
    ipfs_gateway_url: str = "",
    siwe_domain: str = "",
    kubo_rpc_url: str = "",
    private_key: str | None = None,
    timeout_sec: float = 30.0,
):
    clean_cid = str(cid or "").strip()
    gw_base = str(ipfs_gateway_url or "").strip().rstrip("/")
    if gw_base:
        if not private_key:
            raise ValueError("Private IPFS Gateway fetch requires DISPATCHER_PRIVATE_KEY / --private-key-file for EIP-4361 SIWE signing.")
        acct = Account.from_key(private_key)
        parsed = urllib.parse.urlsplit(gw_base)
        eff_dom = str(siwe_domain or parsed.netloc).strip().lower()
        base_path = re.sub(r"/(?:v1/)?ipfs$", "", parsed.path.rstrip("/"), flags=re.IGNORECASE)
        env_gw_base_path = str(os.getenv("GATEWAY_BASE_PATH", "")).strip().rstrip("/")
        if env_gw_base_path and not env_gw_base_path.startswith("/"):
            env_gw_base_path = "/" + env_gw_base_path
        uri_base_path = base_path or env_gw_base_path
        uri_scheme = (
            parsed.scheme
            if eff_dom == parsed.netloc.lower()
            else ("http" if eff_dom.startswith(("127.0.0.1", "localhost", "[::1]")) else "https")
        )
        encoded_cid = urllib.parse.quote(clean_cid, safe="")
        full_uri = f"{uri_scheme}://{eff_dom}{uri_base_path}/ipfs/{encoded_cid}"
        req_url = f"{parsed.scheme}://{parsed.netloc}{base_path}/ipfs/{encoded_cid}"
        ts_now = int(time.time())
        nonce = f"disp{os.urandom(16).hex()}"
        issued = datetime.fromtimestamp(ts_now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        exp = datetime.fromtimestamp(ts_now + 180, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        siwe_msg = "\n".join(
            [
                f"{eff_dom} wants you to sign in with your Ethereum account:",
                Web3.to_checksum_address(acct.address),
                "",
                f"Authorize GenoChain Private IPFS Gateway download of dataset #{int(data_id)} artifact {clean_cid}.",
                "",
                f"URI: {full_uri}",
                "Version: 1",
                f"Chain ID: {int(chain_id)}",
                f"Nonce: {nonce}",
                f"Issued At: {issued}",
                f"Expiration Time: {exp}",
                "Resources:",
                f"- urn:genochain:registry:{str(registry_address).strip().lower()}",
                "- urn:genochain:action:fetch",
                f"- urn:genochain:data-id:{int(data_id)}",
                f"- urn:genochain:cid:{clean_cid}",
            ]
        )
        sig_hex = acct.sign_message(encode_defunct(text=siwe_msg)).signature.hex()
        if not sig_hex.startswith("0x"):
            sig_hex = "0x" + sig_hex
        req = urllib.request.Request(
            req_url,
            method="GET",
            headers={
                "Host": eff_dom,
                "X-GenoChain-Data-Id": str(int(data_id)),
                "X-GenoChain-Address": Web3.to_checksum_address(acct.address),
                "X-GenoChain-Timestamp": str(ts_now),
                "X-GenoChain-Nonce": nonce,
                "X-GenoChain-Signature": sig_hex,
                "X-GenoChain-Domain": eff_dom,
                "X-GenoChain-Uri": full_uri,
            },
        )
        return urllib.request.urlopen(req, timeout=timeout_sec)

    kubo_base = str(kubo_rpc_url or "http://127.0.0.1:5001").strip().rstrip("/")
    if kubo_base.endswith("/api/v0"):
        kubo_base = kubo_base[:-7]
    req_kubo = urllib.request.Request(
        f"{kubo_base}/api/v0/cat?arg={urllib.parse.quote(clean_cid, safe='')}&offline=true",
        method="POST",
    )
    return urllib.request.urlopen(req_kubo, timeout=timeout_sec)


def verify_dataset_artifacts_before_delivery(
    *,
    registry,
    registry_abi: list,
    data_id: int,
    data_fields: dict,
    data_item,
    raw_dek_buf: bytes | bytearray,
    summary_dek_buf: bytes | bytearray | None,
    chain_id: int,
    registry_address: str,
    ipfs_gateway_url: str = "",
    siwe_domain: str = "",
    kubo_rpc_url: str = "",
    private_key: str | None = None,
) -> dict:
    """
    DISP-02: Verify full-file SHA-256 AND DEK decryption for `rawCiphertextCid` AND (when summary DEK
    is present) `summaryCiphertextCid` BEFORE wrapping or submitting `storeTransformedCapsule`.
    """
    raw_cid = str(data_fields.get("rawCiphertextCid", data_item[4] if len(data_item) > 4 else "") or "").strip()
    sum_cid = str(data_fields.get("summaryCiphertextCid", data_item[5] if len(data_item) > 5 else "") or "").strip()
    raw_hash_raw = data_fields.get("rawDataHash", data_item[3] if len(data_item) > 3 else b"")
    expected_raw_sha = (
        Web3.to_hex(raw_hash_raw)[2:].lower()
        if isinstance(raw_hash_raw, (bytes, bytearray))
        else str(raw_hash_raw or "").strip().lower().removeprefix("0x")
    )
    def _parse_bytes32_hex(val, label: str) -> str:
        if isinstance(val, (bytes, bytearray)):
            if len(val) != 32:
                raise ArtifactMetadataUnavailableError(
                    f"Malformed {label} from getArtifactHashes({data_id}): expected 32 bytes, got {len(val)}."
                )
            return bytes(val).hex().lower()
        if isinstance(val, str):
            clean = val.strip().lower().removeprefix("0x")
            if len(clean) == 64 and all(c in "0123456789abcdef" for c in clean):
                return clean
        raise ArtifactMetadataUnavailableError(
            f"Malformed {label} from getArtifactHashes({data_id}): expected 32-byte bytes32."
        )

    expected_sum_sha = ""
    if sum_cid:
        if not hasattr(registry.functions, "getArtifactHashes"):
            raise ArtifactMetadataUnavailableError(
                f"Registry ABI missing getArtifactHashes(uint256) for dataId={data_id}; "
                "refusing to skip summaryHash integrity verification (DISP-02)."
            )
        try:
            ah = registry.functions.getArtifactHashes(int(data_id)).call()
        except Exception as rpc_err:
            raise ArtifactMetadataUnavailableError(
                f"RPC failure calling getArtifactHashes({data_id}): {rpc_err}"
            ) from rpc_err
        if not isinstance(ah, (tuple, list)) or len(ah) != 3:
            raise ArtifactMetadataUnavailableError(
                f"Malformed getArtifactHashes({data_id}) tuple: expected 3 bytes32 entries, got {type(ah).__name__}."
            )
        ah_raw = _parse_bytes32_hex(ah[0], "rawHash")
        ah_sum = _parse_bytes32_hex(ah[1], "summaryHash")
        ah_meta = _parse_bytes32_hex(ah[2], "metadataHash")
        zero_32 = "00" * 32
        if ah_sum != zero_32:
            expected_sum_sha = ah_sum
        elif ah_raw != zero_32 and ah_sum == zero_32 and ah_meta == zero_32:
            # Verified legacy single-anchor record (raw != 0, sum == 0, meta == 0): summaryHash legitimately unset
            expected_sum_sha = ""
        else:
            raise ArtifactMetadataUnavailableError(
                f"Unexpected zero summaryHash on non-legacy getArtifactHashes({data_id}) "
                f"(raw_zero={ah_raw == zero_32}, meta_zero={ah_meta == zero_32}); refusing unverified delivery."
            )

    with _open_dispatcher_artifact_stream(
        raw_cid,
        data_id=data_id,
        chain_id=chain_id,
        registry_address=registry_address,
        ipfs_gateway_url=ipfs_gateway_url,
        siwe_domain=siwe_domain,
        kubo_rpc_url=kubo_rpc_url,
        private_key=private_key,
    ) as raw_stream:
        raw_info = verify_single_artifact_stream(
            raw_stream,
            dek_bytes=raw_dek_buf,
            expected_sha256_hex=expected_raw_sha,
            role_label="raw",
        )

    sum_info = None
    eff_sum_dek = summary_dek_buf if (summary_dek_buf is not None and len(summary_dek_buf) > 0) else raw_dek_buf
    if sum_cid and eff_sum_dek is not None and len(eff_sum_dek) > 0:
        with _open_dispatcher_artifact_stream(
            sum_cid,
            data_id=data_id,
            chain_id=chain_id,
            registry_address=registry_address,
            ipfs_gateway_url=ipfs_gateway_url,
            siwe_domain=siwe_domain,
            kubo_rpc_url=kubo_rpc_url,
            private_key=private_key,
        ) as sum_stream:
            sum_info = verify_single_artifact_stream(
                sum_stream,
                dek_bytes=eff_sum_dek,
                expected_sha256_hex=expected_sum_sha,
                role_label="summary",
            )
    return {"raw": raw_info, "summary": sum_info}


RESEARCHER_KEY_REGISTERED_TOPIC0 = Web3.to_hex(
    Web3.keccak(text="ResearcherKeyRegistered(address,string)")
)
RESEARCHER_PUBKEY_SELECTOR = Web3.keccak(text="researcherPublicKeys(address)")[:4]


class InvalidUtf8PubkeyError(ValueError):
    """Raised when researcherPublicKeys[buyer] contains raw non-UTF-8 bytes (e.g. 0xff)."""

    def __init__(self, raw_bytes: bytes, cause: Exception | None = None):
        self.raw_bytes = bytes(raw_bytes) if isinstance(raw_bytes, (bytes, bytearray)) else b""
        self.sha256_hex = hashlib.sha256(self.raw_bytes).hexdigest()
        self.pubkey_hash = f"sha256:{self.sha256_hex}"
        self.cause = cause
        super().__init__(
            f"invalid_utf8_pubkey (len={len(self.raw_bytes)}, sha256={self.sha256_hex[:16]})"
        )


def _extract_invalid_utf8_pubkey_hash(err: Exception) -> str:
    if isinstance(err, InvalidUtf8PubkeyError):
        return err.pubkey_hash
    bad_obj = getattr(err, "object", None)
    raw_b = (
        bytes(bad_obj)
        if isinstance(bad_obj, (bytes, bytearray))
        else str(err).encode("utf-8", errors="replace")
    )
    return f"sha256:{hashlib.sha256(raw_b).hexdigest()}"


def _is_underpriced_or_fee_too_low_error(err_l: str) -> bool:
    """Match Geth, Nethermind, Erigon, Besu, and Hardhat replacement/fee-floor rejection errors (R2-L3)."""
    s = str(err_l or "").lower()
    return any(
        tok in s
        for tok in (
            "underpriced",
            "fee too low",
            "feetoolow",
            "gas price too low",
            "gaspricetoolow",
            "fee cap too low",
            "less than block base fee",
        )
    )


def compute_pubkey_hash(pubkey_str: str) -> str:
    """Compute canonical keccak256 hex digest matching Solidity keccak256(bytes(researcherPublicKeys[buyer]))."""
    return Web3.to_hex(Web3.keccak(text=pubkey_str or ""))


def fetch_researcher_pubkey_safe(w3, registry, buyer_addr: str) -> str:
    """
    Safely read researcherPublicKeys[buyer] without letting non-UTF-8 bytes (e.g. 0xff) crash web3 ABI decode.
    Uses raw w3.eth.call + eth_abi.decode(['bytes'], ...) on live Web3 contracts, falling back to
    registry.functions.researcherPublicKeys(buyer).call() in unit-test mocks.
    """
    eff_w3 = w3 if w3 is not None else getattr(registry, "w3", None)
    reg_addr = getattr(registry, "address", None)
    has_mock_fn = hasattr(getattr(registry, "functions", None), "researcherPublicKeys")
    can_raw_call = (
        eff_w3 is not None
        and isinstance(reg_addr, str)
        and Web3.is_address(reg_addr)
        and hasattr(eff_w3, "eth")
        and callable(getattr(eff_w3.eth, "call", None))
        and (isinstance(eff_w3, Web3) or not has_mock_fn)
    )
    if can_raw_call:
        calldata = RESEARCHER_PUBKEY_SELECTOR + abi_encode(
            ["address"], [Web3.to_checksum_address(buyer_addr)]
        )
        raw_ret = eff_w3.eth.call(
            {"to": Web3.to_checksum_address(reg_addr), "data": Web3.to_hex(calldata)}
        )
        if isinstance(raw_ret, str):
            raw_ret_bytes = bytes.fromhex(raw_ret[2:] if raw_ret.startswith(("0x", "0X")) else raw_ret)
        elif isinstance(raw_ret, (bytes, bytearray)):
            raw_ret_bytes = bytes(raw_ret)
        else:
            raw_ret_bytes = bytes(raw_ret)
        if not raw_ret_bytes:
            err_msg = "Empty eth_call response (0x) from researcherPublicKeys — transient RPC/node-sync fault"
            if BadFunctionCallOutput is not None:
                raise BadFunctionCallOutput(err_msg)
            raise RuntimeError(err_msg)
        # R3-S3-M1: Let eth_abi DecodingError (truncated ABI, raw EVM revert 0x08c379a0...,
        # NonEmptyPaddingBytes) propagate as a transient RPC fault instead of classifying it as
        # InvalidUtf8PubkeyError. A genuine on-chain non-UTF-8 string (0xff) ALWAYS ABI-decodes cleanly
        # as `bytes` and fails ONLY on raw_bytes.decode("utf-8") below.
        (raw_bytes,) = abi_decode(["bytes"], raw_ret_bytes)
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError as ude:
            raise InvalidUtf8PubkeyError(raw_bytes, cause=ude) from ude

    try:
        val = registry.functions.researcherPublicKeys(buyer_addr).call()
    except UnicodeDecodeError as ude:
        bad_obj = getattr(ude, "object", b"")
        raw_b = (
            bytes(bad_obj)
            if isinstance(bad_obj, (bytes, bytearray))
            else str(ude).encode("utf-8", errors="replace")
        )
        raise InvalidUtf8PubkeyError(raw_b, cause=ude) from ude
    if isinstance(val, (bytes, bytearray)):
        try:
            return bytes(val).decode("utf-8")
        except UnicodeDecodeError as ude:
            raise InvalidUtf8PubkeyError(bytes(val), cause=ude) from ude
    return "" if val is None else str(val)


def _parse_raw_log_int(val) -> int:
    if isinstance(val, str) and val.startswith(("0x", "0X")):
        return int(val, 16)
    return int(val)


def _fetch_raw_key_reg_log_window(
    w3, registry_address: str, start_blk: int, end_blk: int
) -> list[dict]:
    try:
        raw_logs = w3.eth.get_logs(
            {
                "fromBlock": int(start_blk),
                "toBlock": int(end_blk),
                "address": Web3.to_checksum_address(registry_address),
                "topics": [RESEARCHER_KEY_REGISTERED_TOPIC0],
            }
        )
    except Exception as err:
        if is_block_range_limit_error(err) and end_blk > start_blk:
            mid = (start_blk + end_blk) // 2
            return _fetch_raw_key_reg_log_window(w3, registry_address, start_blk, mid) + _fetch_raw_key_reg_log_window(
                w3, registry_address, mid + 1, end_blk
            )
        raise

    parsed: list[dict] = []
    for log in raw_logs or []:
        topics = log.get("topics") if isinstance(log, dict) else getattr(log, "topics", None)
        if not topics or len(topics) < 2:
            continue
        raw_t1 = topics[1]
        if isinstance(raw_t1, (bytes, bytearray)):
            t1_hex = raw_t1.hex()
        else:
            t1_hex = str(raw_t1)
            if t1_hex.startswith(("0x", "0X")):
                t1_hex = t1_hex[2:]
        if len(t1_hex) < 40:
            continue
        try:
            r_addr = Web3.to_checksum_address("0x" + t1_hex[-40:])
            blk_num = _parse_raw_log_int(
                log["blockNumber"] if isinstance(log, dict) else getattr(log, "blockNumber")
            )
            log_idx = _parse_raw_log_int(
                log["logIndex"] if isinstance(log, dict) else getattr(log, "logIndex")
            )
        except Exception:
            continue
        # Deliberately NEVER UTF-8-decode log['data'] (publicKey string) so poisoned historical 0xff logs
        # cannot crash or DoS the dispatcher watch loop (R2-C1).
        parsed.append({"researcher": r_addr, "blockNumber": blk_num, "logIndex": log_idx})
    return parsed


def get_researcher_key_registered_logs_chunked(
    w3,
    registry_address: str,
    from_block: int,
    to_block: int,
    chunk_size: int = DEFAULT_LOG_CHUNK_SIZE,
) -> list[dict]:
    """Scan ResearcherKeyRegistered logs via raw eth_getLogs without decoding the unused publicKey string."""
    if from_block > to_block:
        return []
    logs: list[dict] = []
    cur = from_block
    while cur <= to_block:
        end = min(cur + chunk_size - 1, to_block)
        logs.extend(_fetch_raw_key_reg_log_window(w3, registry_address, cur, end))
        cur = end + 1
    return logs


def get_logs_chunked(event_obj, from_block: int, to_block: int, chunk_size: int = DEFAULT_LOG_CHUNK_SIZE):
    """Fetch event logs in bounded block ranges with adaptive bisection on RPC range-limit errors."""
    if from_block > to_block:
        return []
    logs = []
    cur = from_block
    while cur <= to_block:
        end = min(cur + chunk_size - 1, to_block)
        logs.extend(_fetch_log_window(event_obj, cur, end))
        cur = end + 1
    return logs


def _fetch_log_window(event_obj, start_blk: int, end_blk: int):
    try:
        return list(event_obj().get_logs(from_block=start_blk, to_block=end_blk))
    except Exception as err:
        if is_block_range_limit_error(err) and end_blk > start_blk:
            mid = (start_blk + end_blk) // 2
            return _fetch_log_window(event_obj, start_blk, mid) + _fetch_log_window(event_obj, mid + 1, end_blk)
        raise


def _sanitize_buyer_addr(value) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s or not Web3.is_address(s):
        return None
    return Web3.to_checksum_address(s)


def _sanitize_pending_orders(raw_pending) -> dict:
    """Sanitize numeric and address checkpoint fields in pendingOrders so '' or corrupt values never raise ValueError."""
    if not isinstance(raw_pending, dict):
        return {}
    sanitized: dict = {}
    int_fields = (
        "inFlightNonce",
        "inFlightGasLimit",
        "inFlightMaxFeePerGas",
        "inFlightMaxPriorityFeePerGas",
        "inFlightGasPrice",
        "rbfAttempts",
        "inFlightRbfAttempts",
        "gatewayFinalityRetries",
        "gatewayFinalityFirstAt",
        "nextRetryAfter",
        "addedAt",
        "updatedAt",
    )
    for k, val in raw_pending.items():
        if not isinstance(val, dict):
            continue
        entry = dict(val)
        parsed_did = _parse_optional_int(entry.get("dataId"), min_value=1)
        if parsed_did is not None:
            entry["dataId"] = parsed_did
        elif "dataId" in entry:
            entry.pop("dataId", None)
        if "buyer" in entry:
            clean_buyer = _sanitize_buyer_addr(entry.get("buyer"))
            if clean_buyer is not None:
                entry["buyer"] = clean_buyer
            else:
                entry.pop("buyer", None)
        for f in int_fields:
            if f in entry:
                parsed = _parse_optional_int(entry.get(f), min_value=0)
                if parsed is None:
                    entry.pop(f, None)
                else:
                    entry[f] = parsed
        sanitized[str(k)] = entry
    return sanitized


def _sanitize_order_records(raw_map, *, ts_field: str) -> dict:
    """Sanitize dispatchedKeys / quarantined checkpoint maps so corrupt dataId, buyer, or timestamps never crash cycles."""
    if not isinstance(raw_map, dict):
        return {}
    sanitized: dict = {}
    for k, val in raw_map.items():
        if not isinstance(val, dict):
            continue
        parsed_did = _parse_optional_int(val.get("dataId"), min_value=1)
        clean_buyer = _sanitize_buyer_addr(val.get("buyer"))
        if parsed_did is None or clean_buyer is None:
            continue
        entry = dict(val)
        entry["dataId"] = parsed_did
        entry["buyer"] = clean_buyer
        if "isEscrow" in entry:
            entry["isEscrow"] = bool(entry["isEscrow"])
        if ts_field in entry:
            parsed_ts = _parse_optional_int(entry.get(ts_field), min_value=0)
            if parsed_ts is not None:
                entry[ts_field] = parsed_ts
            else:
                entry.pop(ts_field, None)
        sanitized[str(k)] = entry
    return sanitized


def load_checkpoint(
    checkpoint_file: str,
    chain_id: int | None = None,
    registry_address: str | None = None,
    genesis_hash: str | None = None,
    latest_block: int | None = None,
    shallow_reorg_threshold: int = SHALLOW_REORG_THRESHOLD,
    json_logs: bool = False,
) -> dict:
    """Load persistent dispatcher checkpoint safely; preserve state on shallow reorgs/lagging RPCs."""
    default_cp = {
        "chainId": chain_id,
        "registryAddress": (registry_address or "").lower(),
        "genesisHash": (genesis_hash or "").lower(),
        "lastBlock": 0,
        "initialStartBlock": None,
        "updatedAt": 0,
        "pendingOrders": {},
        "dispatchedKeys": {},
        "quarantined": {},
        "rotationHistory": {},
        "cumulativeGasWeiSpent": 0,
    }
    if not os.path.exists(checkpoint_file):
        return default_cp
    try:
        with open(checkpoint_file, "r", encoding="utf-8") as cf:
            raw = json.load(cf)
        if not isinstance(raw, dict):
            return default_cp
        saved_last = _parse_optional_int(raw.get("lastBlock"), min_value=0) or 0
        saved_initial_start = _parse_optional_int(raw.get("initialStartBlock"), min_value=0)
        saved_chain_id = _parse_optional_int(raw.get("chainId"), min_value=0)
        saved_registry = str(raw.get("registryAddress") or "").lower()
        saved_genesis = str(raw.get("genesisHash") or "").lower()
        hard_mismatch = (
            (chain_id is not None and saved_chain_id is not None and int(saved_chain_id) != int(chain_id))
            or (registry_address and saved_registry and saved_registry != registry_address.lower())
            or (genesis_hash and saved_genesis and saved_genesis != genesis_hash.lower())
        )
        if hard_mismatch:
            emit_log(
                json_logs,
                "warn",
                "checkpoint_reset",
                f"[!] Phat hien thay doi chain/hop dong (checkpoint chainId={saved_chain_id}, "
                f"registry={saved_registry}) -> tu dong dat lai checkpoint sach!",
                savedChainId=saved_chain_id,
                savedRegistry=saved_registry,
            )
            return default_cp

        effective_last = saved_last
        if latest_block is not None and saved_last > int(latest_block):
            delta = saved_last - int(latest_block)
            if delta <= max(0, int(shallow_reorg_threshold)):
                effective_last = max(0, int(latest_block) - 5)
                emit_log(
                    json_logs,
                    "warn",
                    "shallow_reorg_clamped",
                    f"[!] Phat hien shallow reorg / RPC tre (saved={saved_last}, tip={latest_block}, "
                    f"delta={delta} <= {shallow_reorg_threshold}) -> giu nguyen state, lui lastBlock={effective_last}.",
                    savedLastBlock=saved_last,
                    tipBlock=int(latest_block),
                    effectiveLastBlock=effective_last,
                )
            else:
                emit_log(
                    json_logs,
                    "warn",
                    "deep_reorg_reset",
                    f"[!] Phat hien deep chain reset (checkpoint lastBlock={saved_last}, "
                    f"tip={latest_block}, delta={delta}) -> tu dong dat lai checkpoint sach!",
                    savedLastBlock=saved_last,
                    tipBlock=int(latest_block),
                    delta=delta,
                )
                return default_cp

        return {
            "chainId": chain_id if chain_id is not None else saved_chain_id,
            "registryAddress": (registry_address or saved_registry).lower(),
            "genesisHash": (genesis_hash or saved_genesis).lower(),
            "lastBlock": effective_last,
            "initialStartBlock": saved_initial_start if effective_last == 0 else None,
            "updatedAt": _parse_optional_int(raw.get("updatedAt"), min_value=0) or 0,
            "pendingOrders": _sanitize_pending_orders(raw.get("pendingOrders")),
            "dispatchedKeys": _sanitize_order_records(raw.get("dispatchedKeys"), ts_field="dispatchedAt"),
            "quarantined": _sanitize_order_records(raw.get("quarantined"), ts_field="timestamp"),
            "rotationHistory": raw.get("rotationHistory") if isinstance(raw.get("rotationHistory"), dict) else {},
            "cumulativeGasWeiSpent": _parse_optional_int(raw.get("cumulativeGasWeiSpent"), min_value=0) or 0,
        }
    except Exception:
        return default_cp


def prune_rotation_history(rotation_history: dict, now_ts: int | None = None) -> dict:
    """Prune expired (>3600s old) buyer rotation timestamps in place to keep checkpoint O(active)."""
    if not isinstance(rotation_history, dict):
        return {}
    now = int(time.time() if now_ts is None else now_ts)
    cutoff = now - 3600
    stale_keys = []
    for buyer_k, ts_list in list(rotation_history.items()):
        if not isinstance(ts_list, list):
            stale_keys.append(buyer_k)
            continue
        recent = []
        for ts in ts_list:
            parsed_ts = _parse_optional_int(ts, min_value=0)
            if parsed_ts is not None and parsed_ts > cutoff:
                recent.append(parsed_ts)
        if recent:
            rotation_history[buyer_k] = recent
        else:
            stale_keys.append(buyer_k)
    for k in stale_keys:
        rotation_history.pop(k, None)
    return rotation_history


def _sanitize_checkpoint_reasons(section: object) -> dict:
    """Defense-in-depth V4-S2-L2 / BOOST-V5-L02: redact sensitive URL credentials/API keys from persisted checkpoint reasons."""
    if not isinstance(section, dict):
        return {}
    sanitized: dict = {}
    for k, v in section.items():
        if isinstance(v, dict) and (
            isinstance(v.get("reason"), str) or isinstance(v.get("inFlightCancelReason"), str)
        ):
            entry_copy = dict(v)
            if isinstance(entry_copy.get("reason"), str):
                entry_copy["reason"] = redact_sensitive_url_text(entry_copy["reason"])[:240]
            if isinstance(entry_copy.get("inFlightCancelReason"), str):
                entry_copy["inFlightCancelReason"] = redact_sensitive_url_text(entry_copy["inFlightCancelReason"])[:240]
            sanitized[k] = entry_copy
        else:
            sanitized[k] = v
    return sanitized


def save_checkpoint(checkpoint_file: str, checkpoint: dict, latest_block: int) -> None:
    """Atomically persist dispatcher checkpoint with URL/token-redacted reasons."""
    abs_path = os.path.abspath(checkpoint_file)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    last_blk_int = _parse_optional_int(latest_block, min_value=0) or 0
    payload = {
        "chainId": checkpoint.get("chainId"),
        "registryAddress": checkpoint.get("registryAddress", ""),
        "genesisHash": checkpoint.get("genesisHash", ""),
        "lastBlock": last_blk_int,
        "updatedAt": int(time.time()),
        "pendingOrders": _sanitize_checkpoint_reasons(checkpoint.get("pendingOrders", {})),
        "dispatchedKeys": checkpoint.get("dispatchedKeys", {}),
        "quarantined": _sanitize_checkpoint_reasons(checkpoint.get("quarantined", {})),
        "rotationHistory": checkpoint.get("rotationHistory", {}),
        "cumulativeGasWeiSpent": _parse_optional_int(checkpoint.get("cumulativeGasWeiSpent"), min_value=0) or 0,
    }
    init_start = _parse_optional_int(checkpoint.get("initialStartBlock"), min_value=0)
    if last_blk_int == 0 and init_start is not None:
        payload["initialStartBlock"] = init_start
    tmp_path = f"{abs_path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as cf:
        json.dump(payload, cf, indent=2)
        cf.flush()
        os.fsync(cf.fileno())
    os.replace(tmp_path, abs_path)


def build_error_selector_map(*abis) -> dict[str, str]:
    """Build 4-byte lowercase selector ('0x........') -> custom error name map from contract ABIs."""
    selector_map: dict[str, str] = {}
    for abi in abis:
        if not isinstance(abi, list):
            continue
        for entry in abi:
            if not isinstance(entry, dict) or entry.get("type") != "error":
                continue
            name = entry.get("name")
            if not name:
                continue
            sig_types = ",".join(str(inp.get("type", "")) for inp in entry.get("inputs", []))
            selector = Web3.to_hex(Web3.keccak(text=f"{name}({sig_types})")[:4]).lower()
            selector_map[selector] = name
    return selector_map


def decode_custom_error(err: Exception, selector_map: dict[str, str]) -> str | None:
    """Decode Solidity custom error name from exception message, args, or 4-byte selector."""
    candidates = [str(err)]
    for attr in ("data", "message"):
        val = getattr(err, attr, None)
        if val is not None:
            candidates.append(str(val))
    for arg in getattr(err, "args", ()):
        candidates.append(str(arg))

    combined = " ".join(candidates)
    for err_name in set(selector_map.values()):
        if err_name in combined:
            return err_name
    for match in re.findall(r"0x[0-9a-fA-F]{8}", combined):
        sel = match.lower()
        if sel in selector_map:
            return selector_map[sel]
    return None


def _is_contract_revert_error(err: Exception, selector_map: dict[str, str] | None = None) -> bool:
    """Distinguish deterministic EVM contract reverts from transient network/RPC errors."""
    if ContractCustomError and isinstance(err, ContractCustomError):
        return True
    if ContractLogicError and isinstance(err, ContractLogicError):
        return True
    if selector_map and decode_custom_error(err, selector_map) is not None:
        return True
    msg = str(err).lower()
    revert_tokens = (
        "execution reverted",
        "reverted with",
        "vm exception",
        "revert:",
        "custom error",
        "enforcedpause",
        "reentrancyguardreentrantcall",
        "invalidcapsuleformat",
        "accessnotgranted",
        "accessexpired",
        "disputewindowexpired",
        "escrownotactive",
        "escrowdisputederror",
        "datanotactive",
        "notdataowner",
        "emptycapsule",
        "invalidaddress",
        "capsulealreadydelivered",
    )
    return any(tok in msg for tok in revert_tokens)


TRANSIENT_REVERT_ERRORS = frozenset(
    {"NotDataOwner", "DataNotActive", "EscrowDisputedError", "EnforcedPause", "ReentrancyGuardReentrantCall"}
)
TERMINAL_ORDER_ERRORS = frozenset(
    {"AccessExpired", "DisputeWindowExpired", "EscrowNotActive", "AccessNotGranted", "DataNotFound"}
)
QUARANTINE_REVERT_ERRORS = frozenset({"InvalidCapsuleFormat", "EmptyCapsule", "InvalidAddress"})


def _receipt_field(receipt, field: str, default=None):
    if isinstance(receipt, dict):
        return receipt.get(field, default)
    return getattr(receipt, field, default)


def classify_store_capsule_error(
    err: Exception,
    selector_map: dict[str, str] | None = None,
    quarantine_unknown_revert: bool = False,
) -> tuple[str, str | None]:
    """Classify storeTransformedCapsule preflight/re-simulation failure into already_delivered, prune, transient, or quarantine."""
    smap = selector_map or {}
    err_str = str(err)
    decoded_err = decode_custom_error(err, smap)

    if decoded_err == "CapsuleAlreadyDelivered" or "CapsuleAlreadyDelivered" in err_str:
        return "already_delivered", "CapsuleAlreadyDelivered"

    for name in TERMINAL_ORDER_ERRORS:
        if decoded_err == name or name in err_str:
            return "prune", decoded_err or name

    for name in TRANSIENT_REVERT_ERRORS:
        if decoded_err == name or name in err_str:
            return "transient", decoded_err or name

    if not _is_contract_revert_error(err, smap):
        return "transient", decoded_err

    for name in QUARANTINE_REVERT_ERRORS:
        if decoded_err == name or name in err_str:
            return "quarantine", decoded_err or name

    if quarantine_unknown_revert:
        return "quarantine", decoded_err or "revert"
    return "transient", decoded_err or "unclassified_revert"


def classify_mined_revert(
    tx_fn,
    worker_account: str,
    receipt,
    gas_limit: int,
    selector_map: dict[str, str] | None = None,
) -> tuple[str, str | None]:
    """Classify a mined reverted storeTransformedCapsule tx without blindly quarantining transient races."""
    gas_used = int(_receipt_field(receipt, "gasUsed", 0) or 0)
    if gas_limit > 0 and gas_used >= int(gas_limit * 0.98):
        return "transient", "out_of_gas"

    block_num = _receipt_field(receipt, "blockNumber", None)
    call_targets = [block_num, "latest"] if block_num is not None else ["latest"]
    for idx, blk_id in enumerate(call_targets):
        try:
            tx_fn.call({"from": worker_account}, block_identifier=blk_id)
            return "transient", "intra_block_race"
        except Exception as sim_err:
            if _is_contract_revert_error(sim_err, selector_map):
                return classify_store_capsule_error(sim_err, selector_map, quarantine_unknown_revert=False)
            if idx == 0 and len(call_targets) > 1:
                continue
            return "transient", "resim_rpc_error"
    return "transient", "unknown_revert"


def clear_inflight_fields(entry: dict | None) -> None:
    """Remove all inFlight* and rbfAttempts tracking fields from a pendingOrders entry."""
    if not isinstance(entry, dict):
        return
    for field in INFLIGHT_FIELDS:
        entry.pop(field, None)


def mark_pending_order(
    cp_pending: dict,
    key: str,
    data_id: int,
    buyer_addr: str,
    is_escrow_flag: bool,
    reason: str,
    *,
    clear_inflight: bool = False,
    preserve_finality: bool = False,
) -> dict:
    """Persist transiently skipped order into checkpoint pendingOrders, preserving inFlight* metadata unless cleared."""
    now_ts = int(time.time())
    existing = cp_pending.get(key)
    existing_added_at = (
        _parse_optional_int(existing.get("addedAt"), min_value=1) if isinstance(existing, dict) else None
    )
    entry = {
        "dataId": int(data_id),
        "buyer": buyer_addr,
        "isEscrow": bool(is_escrow_flag or (existing.get("isEscrow") if isinstance(existing, dict) else False)),
        "reason": redact_sensitive_url_text(reason)[:240],
        "addedAt": existing_added_at if existing_added_at is not None else now_ts,
        "updatedAt": now_ts,
    }
    if not clear_inflight and isinstance(existing, dict):
        for field in INFLIGHT_FIELDS:
            if field in existing:
                entry[field] = existing[field]
    if preserve_finality and isinstance(existing, dict):
        for fin_field in ("gatewayFinalityRetries", "gatewayFinalityFirstAt", "nextRetryAfter"):
            if fin_field in existing:
                entry[fin_field] = existing[fin_field]
    cp_pending[key] = entry
    return entry


DEFAULT_GATEWAY_FINALITY_MAX_RETRIES = 25
DEFAULT_GATEWAY_FINALITY_MAX_WINDOW_SEC = 1200
DEFAULT_GATEWAY_FINALITY_BACKOFF_BASE_SEC = 6


def _check_order_still_open_at_latest(
    registry,
    registry_abi: list,
    data_id: int,
    buyer: str,
    caller_address: str,
) -> tuple[bool, str]:
    """
    F-02: Re-check live on-chain state at `latest` when Private Gateway (`GATEWAY_RPC_BLOCK_TAG=safe`)
    returns HTTP 401/403/404 due to finality lag (`safe < latest`) or minor clock skew.
    Returns `(still_open, state_label)`:
      - `(True, "active_escrow" | "active_direct_access" | "rpc_transient")` -> eligible for bounded finality retry!
      - `(False, "dataset_terminal" | "already_delivered" | "order_closed")` -> terminal!
    """
    try:
        d_id = int(data_id)
        cs_buyer = Web3.to_checksum_address(buyer)
        cs_caller = Web3.to_checksum_address(caller_address)
        item_raw = registry.functions.getGenomicData(d_id).call(block_identifier="latest")
        item_fields = unpack_abi_outputs(registry_abi, "getGenomicData", item_raw)
        if int(item_fields.get("status", 0)) != 0:
            return False, "dataset_terminal"
        dep_raw = registry.functions.escrowDeposits(d_id, cs_buyer).call(block_identifier="latest")
        dep_f = unpack_abi_outputs(registry_abi, "escrowDeposits", dep_raw)
        escrow_open = (
            int(dep_f.get("amount", 0)) > 0
            and not bool(dep_f.get("released"))
            and not bool(dep_f.get("refunded"))
            and not bool(dep_f.get("capsuleDelivered"))
        )
        if escrow_open:
            return True, "active_escrow"
        has_grant = bool(registry.functions.hasActiveAccess(d_id, cs_buyer).call(block_identifier="latest"))
        if not has_grant:
            return False, "order_closed"
        if hasattr(registry.functions, "buyerCapsules"):
            cap_str = str(
                registry.functions.buyerCapsules(d_id, cs_buyer).call(
                    {"from": cs_caller}, block_identifier="latest"
                )
                or ""
            ).strip()
            if cap_str:
                return False, "already_delivered"
        return True, "active_direct_access"
    except Exception as exc:
        if _is_contract_revert_error(exc):
            return False, "dataset_terminal"
        return True, "rpc_transient"


def record_inflight_tx(
    cp_pending: dict,
    key: str,
    data_id: int,
    buyer_addr: str,
    is_escrow_flag: bool,
    tx_hash_hex: str,
    tx_dict: dict,
    pubkey_hash: str,
    is_key_rotation: bool,
    *,
    rbf_attempts: int = 0,
    reason: str = "inflight_tx_sent",
) -> dict:
    """Record full in-flight transaction & fee metadata in pendingOrders before awaiting receipt."""
    entry = mark_pending_order(
        cp_pending,
        key,
        data_id,
        buyer_addr,
        is_escrow_flag,
        reason,
        clear_inflight=False,
    )
    entry["inFlightTxHash"] = str(tx_hash_hex)
    entry["inFlightNonce"] = int(tx_dict["nonce"])
    if tx_dict.get("maxFeePerGas") is not None:
        entry["inFlightMaxFeePerGas"] = int(tx_dict["maxFeePerGas"])
    else:
        entry.pop("inFlightMaxFeePerGas", None)
    if tx_dict.get("maxPriorityFeePerGas") is not None:
        entry["inFlightMaxPriorityFeePerGas"] = int(tx_dict["maxPriorityFeePerGas"])
    else:
        entry.pop("inFlightMaxPriorityFeePerGas", None)
    if tx_dict.get("gasPrice") is not None:
        entry["inFlightGasPrice"] = int(tx_dict["gasPrice"])
    else:
        entry.pop("inFlightGasPrice", None)
    entry["inFlightGasLimit"] = int(tx_dict.get("gas", 0) or 0)
    entry["inFlightPubkeyHash"] = str(pubkey_hash or "")
    entry["inFlightIsKeyRotation"] = bool(is_key_rotation)
    entry["rbfAttempts"] = int(rbf_attempts)
    return entry


def check_gas_limit_ceiling(estimated_gas: int, max_gas_limit: int) -> tuple[bool, int, str]:
    """
    Validate buffered estimated gas (estimated * 1.25) against max_gas_limit.
    Never clamps below estimated_gas or buffered gas; refuses at 0 gas if buffered exceeds ceiling.
    """
    est = max(0, int(estimated_gas))
    cap = max(21_000, int(max_gas_limit))
    buffered = int(est * 1.25)
    if buffered > cap or est > cap:
        return False, buffered, f"gas_limit_exceeded ({buffered} > max_gas_limit={cap})"
    gas_limit = min(max(buffered, min(500_000, cap)), cap)
    return True, gas_limit, "ok"


def validate_fee_params_ceiling(fee_params: dict, max_fee_wei: int) -> tuple[bool, str]:
    """Ensure EIP-1559 or legacy fee parameters do not exceed max_fee_wei (--max-fee-gwei)."""
    cap = max(1, int(max_fee_wei))
    for field in ("maxFeePerGas", "maxPriorityFeePerGas", "gasPrice"):
        val = fee_params.get(field)
        if val is not None and int(val) > cap:
            return False, f"fee_cap_exceeded ({field}={int(val)} wei > max={cap} wei)"
    return True, "ok"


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


def _resolve_min_priority_fee_floor(
    w3: Web3,
    base_fee: int,
    max_fee_wei: int | None = None,
    bump_factor: float = 1.0,
) -> int:
    """
    Resolve minimum/fallback EIP-1559 priority-fee floor (B3-L1):
    - When max_fee_wei is None OR 2*base_fee*bump + 1 gwei <= max_fee_wei: preserve 1 gwei floor.
    - When 2*base_fee*bump + 1 gwei > max_fee_wei (including sub-1-gwei L2 caps 0.001..0.999 gwei AND
      tight caps such as --max-fee-gwei=1.0..1.5 on low-fee L2 chains): bound fallback floor strictly
      inside remaining headroom (cap - 2*base_fee*bump) so the dispatcher never self-deadlocks in
      waiting_fee_cap while still letting genuine baseFee / RPC priority-fee spikes halt cleanly.
    """
    one_gwei = int(w3.to_wei(1, "gwei"))
    if max_fee_wei is None:
        return one_gwei
    cap = max(1, int(max_fee_wei))
    base_int = max(0, int(base_fee))
    bumped_base_2x = int(base_int * 2 * bump_factor)
    if bumped_base_2x + one_gwei <= cap:
        return one_gwei
    if bumped_base_2x < cap:
        headroom = cap - bumped_base_2x
        return max(1, min(one_gwei, headroom // 4))
    if base_int < cap:
        headroom = cap - base_int
        return max(1, min(one_gwei, headroom // 4))
    return max(1, min(one_gwei, cap // 4))


def build_fee_params(
    w3: Web3,
    bump_factor: float = 1.0,
    base_fee_override: int | None = None,
    max_fee_wei: int | None = None,
) -> dict:
    """Construct EIP-1559 fee parameters (with optional fee bump) or legacy gasPrice fallback."""
    if base_fee_override is not None:
        base_fee = base_fee_override
    else:
        try:
            latest_blk = w3.eth.get_block("latest")
            base_fee = latest_blk.get("baseFeePerGas")
        except Exception:
            base_fee = None

    if base_fee is not None:
        base_int = max(0, int(base_fee))
        one_gwei = int(w3.to_wei(1, "gwei"))
        cap = max(1, int(max_fee_wei)) if max_fee_wei is not None else None
        bumped_base_2x = int(base_int * 2 * bump_factor)
        # Treat cap as tight whenever an artificial 1 gwei priority floor would itself exceed cap
        # (covers both sub-1-gwei L2 caps and exact 1.0..1.5 gwei boundary caps!).
        is_tight_cap = cap is not None and (bumped_base_2x + one_gwei > cap)
        min_prio_floor = _resolve_min_priority_fee_floor(
            w3, base_int, max_fee_wei, bump_factor=bump_factor
        )
        used_fallback_floor = False
        try:
            raw_prio = int(w3.eth.max_priority_fee)
            if raw_prio <= 0:
                raw_prio = min_prio_floor
                used_fallback_floor = True
        except Exception:
            raw_prio = min_prio_floor
            used_fallback_floor = True
        bumped_prio = (
            int(math.ceil(raw_prio * bump_factor))
            if bump_factor > 1.0
            else int(raw_prio * bump_factor)
        )
        if is_tight_cap:
            prio_fee = max(bumped_prio, 1)
            # Only cap artificial fallback-floor bumps against (cap - 2*base_fee*bump) when
            # 2*base_fee*bump < cap; never mask a genuine RPC max_priority_fee or base_fee spike!
            if used_fallback_floor and bumped_base_2x < cap:
                prio_fee = min(prio_fee, max(1, cap - bumped_base_2x))
        else:
            prio_fee = max(bumped_prio, min_prio_floor)
        max_fee = max(bumped_base_2x + prio_fee, prio_fee)
        return {
            "maxPriorityFeePerGas": prio_fee,
            "maxFeePerGas": max_fee,
        }
    try:
        raw_gp = int(w3.eth.gas_price)
        bumped_gp = int(math.ceil(raw_gp * bump_factor)) if bump_factor > 1.0 else int(raw_gp * bump_factor)
        return {"gasPrice": max(bumped_gp, 1)}
    except Exception:
        return {}


def _try_get_tx_receipt(w3: Web3, tx_hash_hex: str):
    """Return mined receipt or None if still pending/not found; re-raises non-not-found RPC errors."""
    try:
        return w3.eth.get_transaction_receipt(tx_hash_hex)
    except Exception as exc:
        cls_name = type(exc).__name__.lower()
        msg_l = str(exc).lower()
        if "transactionnotfound" in cls_name or "not found" in msg_l or "unknown transaction" in msg_l:
            return None
        raise


def _send_signed_or_unlocked(w3: Web3, tx_dict: dict, private_key: str | None):
    if private_key:
        signed_tx = w3.eth.account.sign_transaction(tx_dict, private_key=private_key)
        raw_bytes = getattr(signed_tx, "rawTransaction", None) or getattr(
            signed_tx, "raw_transaction", None
        )
        return w3.eth.send_raw_transaction(raw_bytes)
    return w3.eth.send_transaction(tx_dict)


class _RbfUnrecoverableError(Exception):
    """Deterministic unrecoverable error raised during RBF rebuild requiring same-nonce cancel (C-02)."""

    def __init__(self, action: str, reason: str, pubkey_hash: str = ""):
        super().__init__(reason)
        self.action = str(action)
        self.reason = str(reason)
        self.pubkey_hash = str(pubkey_hash or "")


def partition_inflight_tasks(tasks: list[dict], pending_orders: dict) -> tuple[list[dict], list[dict]]:
    """
    Partition candidate tasks into (inflight_tasks_sorted_by_nonce, regular_tasks) for Stage 0 pre-pass (U-04).
    """
    inflight: list[tuple[int, str, dict]] = []
    regular: list[dict] = []
    for task in tasks:
        order_key = task["orderKey"]
        entry = pending_orders.get(order_key)
        if isinstance(entry, dict) and entry.get("inFlightTxHash"):
            parsed_nonce = _parse_optional_int(entry.get("inFlightNonce"), min_value=0)
            sort_nonce = parsed_nonce if parsed_nonce is not None else (1 << 62)
            inflight.append((sort_nonce, str(order_key), task))
        else:
            regular.append(task)
    inflight.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in inflight], regular


def build_rbf_tx_for_order(
    *,
    registry,
    registry_abi: list,
    seed_keys: dict | OnDemandSeedVault,
    seed_summary_keys: dict | None = None,
    error_selector_map: dict[str, str],
    data_id: int,
    buyer: str,
    saved_inflight_pubkey_hash: str,
    w3=None,
):
    """
    Rebuild storeTransformedCapsule tx_fn for same-nonce RBF (C-02).
    Raises _RbfUnrecoverableError ONLY for deterministic unrecoverable states that require
    cancelling the stuck inFlightNonce via a 21,000-gas 0-value self-transfer.
    Transient network/RPC errors propagate as normal Exceptions so reconcile_inflight_tx stays in 'waiting'.
    """
    if data_id not in seed_keys:
        raise _RbfUnrecoverableError("requeue", "missing_seed_key", saved_inflight_pubkey_hash)
    try:
        _di = registry.functions.getGenomicData(data_id).call()
    except Exception as gd_err:
        if _is_contract_revert_error(gd_err, error_selector_map):
            gd_name = decode_custom_error(gd_err, error_selector_map)
            if gd_name == "DataNotFound":
                raise _RbfUnrecoverableError("prune", "DataNotFound", saved_inflight_pubkey_hash) from gd_err
            raise _RbfUnrecoverableError(
                "requeue", gd_name or "getGenomicData_reverted", saved_inflight_pubkey_hash
            ) from gd_err
        raise
    _df = unpack_abi_outputs(registry_abi, "getGenomicData", _di)
    _st_val = int(_df.get("status", _di[9]))
    if _st_val == 2:
        raise _RbfUnrecoverableError("prune", "DataNotActive_revoked", saved_inflight_pubkey_hash)
    if _st_val == 1:
        raise _RbfUnrecoverableError("requeue", "DataNotActive_paused", saved_inflight_pubkey_hash)
    _owner = Web3.to_checksum_address(_df.get("currentOwner", _di[2]))
    try:
        _pk = fetch_researcher_pubkey_safe(w3, registry, buyer)
    except (UnicodeDecodeError, InvalidUtf8PubkeyError) as pk_err:
        bad_pk_hash = _extract_invalid_utf8_pubkey_hash(pk_err)
        raise _RbfUnrecoverableError("quarantine", "invalid_utf8_pubkey", bad_pk_hash) from pk_err
    if not _pk or not str(_pk).strip():
        raise _RbfUnrecoverableError("requeue", "missing_pubkey", saved_inflight_pubkey_hash)
    _cur_pk_hash = compute_pubkey_hash(_pk)
    try:
        if isinstance(seed_keys, OnDemandSeedVault):
            with seed_keys.checkout_ephemeral_keys(data_id) as (_raw_b, _sum_b):
                _cap_json = package_rsa_capsule(
                    _raw_b,
                    _pk,
                    buyer,
                    _owner,
                    summary_key_hex=_sum_b,
                )
        else:
            _cap_json = package_rsa_capsule(
                seed_keys[data_id],
                _pk,
                buyer,
                _owner,
                summary_key_hex=(seed_summary_keys or {}).get(data_id),
            )
    except (ValueError, json.JSONDecodeError, TypeError, UnsupportedAlgorithm) as pkg_err:
        raise _RbfUnrecoverableError("quarantine", f"invalid_rsa_pubkey: {pkg_err}", _cur_pk_hash) from pkg_err
    return registry.functions.storeTransformedCapsule(data_id, buyer, _cap_json), _cur_pk_hash


def reconcile_inflight_tx(
    *,
    w3: Web3,
    worker_account: str,
    private_key: str | None,
    order_key: str,
    data_id: int,
    buyer: str,
    checkpoint: dict,
    checkpoint_file: str,
    saved_block: int,
    max_gas_limit: int,
    max_fee_wei: int,
    receipt_timeout: float,
    error_selector_map: dict[str, str],
    max_rotations_per_hour: int,
    build_tx_fn,
    base_fee_override: int | None = None,
    chain_id: int | None = None,
) -> tuple[str, object]:
    """
    Reconcile a checkpointed inFlightTxHash BEFORE estimate_gas / sending a new nonce:
    - Mined status==1 -> persist dispatchedKeys, clear pendingOrders & return ('mined_ok', receipt).
    - Mined status==0 -> clear inFlight*, classify revert & return ('mined_revert', (receipt, action, reason)).
    - Unmined & confirmed_nonce > inFlightNonce -> clear inFlight*, save checkpoint & return ('cleared_reprocess', reason).
    - Unmined & confirmed_nonce <= inFlightNonce -> perform same-nonce RBF (>=1.15x fee bump capped by max_fee_wei).
      Never falls through to N+1 when fee cap is exceeded; re-checks receipt on 'nonce too low',
      and persists bumped attempted fee floor on 'underpriced'/'fee too low'/unmined 'already known'.
    """
    pending_orders = checkpoint["pendingOrders"]
    dispatched_keys = checkpoint["dispatchedKeys"]
    quarantined = checkpoint["quarantined"]
    rotation_history = checkpoint["rotationHistory"]

    entry = pending_orders.get(order_key)
    if not isinstance(entry, dict) or not entry.get("inFlightTxHash"):
        return "none", None

    tx_hash_hex = str(entry["inFlightTxHash"])
    in_flight_nonce = _parse_optional_int(entry.get("inFlightNonce"), min_value=0)
    in_flight_gas_limit = _parse_optional_int(entry.get("inFlightGasLimit"), min_value=0) or 0
    in_flight_pubkey_hash = str(entry.get("inFlightPubkeyHash") or "")
    active_pubkey_hash = in_flight_pubkey_hash
    in_flight_is_rotation = bool(entry.get("inFlightIsKeyRotation", False))
    in_flight_cancel_action = str(entry.get("inFlightCancelAction") or "")
    in_flight_cancel_reason = str(entry.get("inFlightCancelReason") or "")
    in_flight_cancel_pk_hash = str(entry.get("inFlightCancelPubkeyHash") or active_pubkey_hash)
    rbf_attempts = _parse_optional_int(entry.get("rbfAttempts"), min_value=0) or 0
    is_escrow_flag = bool(entry.get("isEscrow", False))
    resolved_chain_id = _parse_optional_int(chain_id, min_value=1)
    if resolved_chain_id is None:
        try:
            resolved_chain_id = _parse_optional_int(getattr(w3.eth, "chain_id", None), min_value=1)
        except Exception:
            resolved_chain_id = None

    def _finalize_mined(receipt):
        status = int(_receipt_field(receipt, "status", 0) or 0)
        if in_flight_cancel_action:
            clear_inflight_fields(entry)
            if status == 1:
                try:
                    save_checkpoint(checkpoint_file, checkpoint, saved_block)
                except Exception:
                    pass
                return "rbf_cancelled_terminal", (
                    in_flight_cancel_action,
                    in_flight_cancel_reason,
                    in_flight_cancel_pk_hash,
                )
            entry["reason"] = f"rbf_cancel_mined_status_{status}"
            entry["updatedAt"] = int(time.time())
            try:
                save_checkpoint(checkpoint_file, checkpoint, saved_block)
            except Exception:
                pass
            return "cleared_reprocess", f"cancel_mined_status_{status}"
        if status == 1:
            if in_flight_is_rotation:
                check_and_record_rotation_rate_limit(
                    rotation_history, buyer, max_rotations_per_hour, record=True
                )
            pending_orders.pop(order_key, None)
            quarantined.pop(order_key, None)
            dispatched_keys[order_key] = {
                "dataId": int(data_id),
                "buyer": buyer,
                "isEscrow": is_escrow_flag,
                "pubkeyHash": active_pubkey_hash,
                "dispatchedAt": int(time.time()),
            }
            try:
                save_checkpoint(checkpoint_file, checkpoint, saved_block)
            except Exception:
                pass
            return "mined_ok", receipt
        clear_inflight_fields(entry)
        rev_action, rev_reason = "transient", "mined_revert"
        tx_fn_for_sim = None
        if callable(build_tx_fn):
            try:
                built_sim = build_tx_fn()
                tx_fn_for_sim = built_sim[0] if isinstance(built_sim, tuple) and len(built_sim) == 2 else built_sim
            except Exception:
                tx_fn_for_sim = None
        if tx_fn_for_sim is not None:
            rev_action, rev_reason = classify_mined_revert(
                tx_fn_for_sim, worker_account, receipt, in_flight_gas_limit, error_selector_map
            )
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "mined_revert", (receipt, rev_action, rev_reason, active_pubkey_hash)

    try:
        receipt = _try_get_tx_receipt(w3, tx_hash_hex)
    except Exception as rpc_err:
        return "waiting", f"receipt_rpc_error: {rpc_err}"

    if receipt is not None:
        return _finalize_mined(receipt)

    # Still unmined: compare confirmed nonce against inFlightNonce
    try:
        confirmed_nonce = int(w3.eth.get_transaction_count(worker_account, "latest"))
    except Exception as nonce_err:
        return "waiting", f"confirmed_nonce_rpc_error: {nonce_err}"

    if in_flight_nonce is None:
        clear_inflight_fields(entry)
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "cleared_reprocess", "missing_inflight_nonce"

    target_nonce = int(in_flight_nonce)
    if confirmed_nonce > target_nonce:
        clear_inflight_fields(entry)
        entry["reason"] = "inflight_nonce_consumed_recheck"
        entry["updatedAt"] = int(time.time())
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "cleared_reprocess", "nonce_consumed"

    # confirmed_nonce <= target_nonce: perform strictly same-nonce RBF (>= 1.15x bump, capped by max_fee_wei)
    cur_bumped = build_fee_params(
        w3,
        bump_factor=1.15,
        base_fee_override=base_fee_override,
        max_fee_wei=max_fee_wei,
    )
    prev_max_fee = _parse_optional_int(entry.get("inFlightMaxFeePerGas"), min_value=0)
    prev_prio_fee = _parse_optional_int(entry.get("inFlightMaxPriorityFeePerGas"), min_value=0)
    prev_gas_price = _parse_optional_int(entry.get("inFlightGasPrice"), min_value=0)
    if prev_max_fee is not None or prev_prio_fee is not None or "maxFeePerGas" in cur_bumped:
        if prev_max_fee is None and prev_gas_price is not None:
            # Legacy Type-0 checkpoint reconciled on an EIP-1559 block: seed fee floor from prev_gas_price (R2-L3)
            prev_fee_ref = prev_gas_price
            prev_prio_ref = prev_prio_fee if prev_prio_fee is not None else prev_gas_price
        else:
            prev_fee_ref = prev_max_fee or 0
            prev_prio_ref = prev_prio_fee or 0
        min_max = (int(prev_fee_ref) * 115 + 99) // 100
        min_prio = (int(prev_prio_ref) * 115 + 99) // 100
        if min_max > 0:
            min_prio = min(min_max, min_prio)
        one_gwei = int(w3.to_wei(1, "gwei"))
        cap_int = max(1, int(max_fee_wei))
        cur_max_ref = int(cur_bumped.get("maxFeePerGas", 0) or 0)
        cur_prio_ref = int(cur_bumped.get("maxPriorityFeePerGas", 0) or 0)
        rbf_prio_floor = one_gwei if (cur_max_ref <= cap_int and cur_prio_ref >= one_gwei) else 1
        new_prio = max(min_prio, cur_prio_ref, rbf_prio_floor)
        new_max = max(min_max, cur_max_ref, new_prio)
        rbf_fee_params = {
            "maxPriorityFeePerGas": new_prio,
            "maxFeePerGas": new_max,
        }
    else:
        min_gp = (int(prev_gas_price or 0) * 115 + 99) // 100
        rbf_fee_params = {
            "gasPrice": max(min_gp, int(cur_bumped.get("gasPrice", 1) or 1)),
        }

    fee_ok, fee_msg = validate_fee_params_ceiling(rbf_fee_params, max_fee_wei)
    if not fee_ok:
        entry["reason"] = f"rbf_waiting_{fee_msg}"[:240]
        entry["updatedAt"] = int(time.time())
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "waiting_fee_cap", fee_msg

    def _persist_rejected_rbf_fee_floor(err_obj: Exception, label: str) -> tuple[str, object]:
        """
        Persist rejected RBF fee floor on 'underpriced'/'fee too low'/unmined 'already known' so the next
        cycle bumps 1.15x above the rejected floor instead of looping forever at identical fees.
        Strictly enforces --max-fee-gwei ceiling: if already at cap, returns 'waiting_fee_cap'.
        """
        cap = max(1, int(max_fee_wei))
        now_ts = int(time.time())
        if "maxFeePerGas" in rbf_fee_params:
            attempted_max = int(rbf_fee_params["maxFeePerGas"])
            attempted_prio = int(rbf_fee_params.get("maxPriorityFeePerGas", 0) or 0)
            if attempted_max >= cap:
                entry["inFlightMaxFeePerGas"] = cap
                entry["inFlightMaxPriorityFeePerGas"] = min(cap, attempted_prio)
                entry.pop("inFlightGasPrice", None)
                entry["reason"] = redact_sensitive_url_text(f"rbf_waiting_fee_cap_reached ({label}): {err_obj}")[:240]
                entry["updatedAt"] = now_ts
                try:
                    save_checkpoint(checkpoint_file, checkpoint, saved_block)
                except Exception:
                    pass
                return "waiting_fee_cap", f"fee_cap_exceeded ({label} reached max_fee_wei={cap})"
            entry["inFlightMaxFeePerGas"] = min(cap, attempted_max)
            entry["inFlightMaxPriorityFeePerGas"] = min(cap, attempted_prio)
            entry.pop("inFlightGasPrice", None)
        elif "gasPrice" in rbf_fee_params:
            attempted_gp = int(rbf_fee_params["gasPrice"])
            if attempted_gp >= cap:
                entry["inFlightGasPrice"] = cap
                entry.pop("inFlightMaxFeePerGas", None)
                entry.pop("inFlightMaxPriorityFeePerGas", None)
                entry["reason"] = redact_sensitive_url_text(f"rbf_waiting_fee_cap_reached ({label}): {err_obj}")[:240]
                entry["updatedAt"] = now_ts
                try:
                    save_checkpoint(checkpoint_file, checkpoint, saved_block)
                except Exception:
                    pass
                return "waiting_fee_cap", f"fee_cap_exceeded ({label} reached max_fee_wei={cap})"
            entry["inFlightGasPrice"] = min(cap, attempted_gp)
            entry.pop("inFlightMaxFeePerGas", None)
            entry.pop("inFlightMaxPriorityFeePerGas", None)
        entry["rbfAttempts"] = rbf_attempts + 1
        safe_err_text = redact_sensitive_url_text(err_obj)
        entry["reason"] = f"{label}: {safe_err_text}"[:240]
        entry["updatedAt"] = now_ts
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "waiting", f"{label}: {safe_err_text}"

    def _send_same_nonce_cancel(c_action: str, c_reason: str | None, c_pk_hash: str) -> tuple[str, object]:
        if int(max_gas_limit) < 21_000:
            entry["reason"] = f"rbf_cancel_waiting_gas_cap (21000 > max_gas_limit={max_gas_limit})"[:240]
            entry["updatedAt"] = int(time.time())
            try:
                save_checkpoint(checkpoint_file, checkpoint, saved_block)
            except Exception:
                pass
            return "waiting_gas_cap", f"gas_limit_exceeded (cancel 21000 > max_gas_limit={max_gas_limit})"
        cancel_tx = {
            "from": worker_account,
            "to": worker_account,
            "value": 0,
            "nonce": target_nonce,
            "gas": 21_000,
            **rbf_fee_params,
        }
        if resolved_chain_id is not None:
            cancel_tx["chainId"] = int(resolved_chain_id)
        try:
            cancel_tx_hash = _send_signed_or_unlocked(w3, cancel_tx, private_key)
        except Exception as cancel_err:
            err_l = str(cancel_err).lower()
            if "nonce too low" in err_l or "already known" in err_l:
                receipt_check_ok = False
                nonce_check_ok = False
                try:
                    rec_after = _try_get_tx_receipt(w3, tx_hash_hex)
                    receipt_check_ok = True
                    if rec_after is not None:
                        return _finalize_mined(rec_after)
                except Exception:
                    pass
                try:
                    confirmed_after = int(w3.eth.get_transaction_count(worker_account, "latest"))
                    nonce_check_ok = True
                    if confirmed_after > target_nonce:
                        clear_inflight_fields(entry)
                        entry["reason"] = "cancel_nonce_consumed_recheck"
                        entry["updatedAt"] = int(time.time())
                        try:
                            save_checkpoint(checkpoint_file, checkpoint, saved_block)
                        except Exception:
                            pass
                        # A different TX at target_nonce (e.g., original storeTransformedCapsule) may have mined:
                        # clear in-flight state and re-evaluate authoritative on-chain status instead of guessing!
                        return "cleared_reprocess", "cancel_nonce_consumed_recheck"
                except Exception:
                    pass
                if "already known" in err_l:
                    if receipt_check_ok and nonce_check_ok:
                        return _persist_rejected_rbf_fee_floor(cancel_err, f"rbf_cancel_already_known ({c_reason})")
                    return "waiting", redact_sensitive_url_text(f"rbf_cancel_already_known_unverified ({c_reason}): {cancel_err}")
            if _is_underpriced_or_fee_too_low_error(err_l):
                return _persist_rejected_rbf_fee_floor(cancel_err, f"rbf_cancel_underpriced ({c_reason})")
            return "waiting", redact_sensitive_url_text(f"rbf_cancel_send_error ({c_reason}): {cancel_err}")
        cancel_tx_hex = Web3.to_hex(cancel_tx_hash)
        cancel_entry = record_inflight_tx(
            pending_orders,
            order_key,
            data_id,
            buyer,
            is_escrow_flag,
            cancel_tx_hex,
            cancel_tx,
            active_pubkey_hash,
            in_flight_is_rotation,
            rbf_attempts=rbf_attempts + 1,
            reason=f"rbf_cancel_{c_reason or c_action}",
        )
        cancel_entry["inFlightCancelAction"] = c_action
        cancel_entry["inFlightCancelReason"] = c_reason or ""
        cancel_entry["inFlightCancelPubkeyHash"] = c_pk_hash
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        try:
            cancel_rcpt = w3.eth.wait_for_transaction_receipt(cancel_tx_hash, timeout=receipt_timeout)
        except Exception:
            return "timeout_pending", cancel_tx_hex
        c_status = int(_receipt_field(cancel_rcpt, "status", 0) or 0)
        clear_inflight_fields(cancel_entry)
        if c_status != 1:
            cancel_entry["reason"] = f"rbf_cancel_mined_status_{c_status}"
            cancel_entry["updatedAt"] = int(time.time())
            try:
                save_checkpoint(checkpoint_file, checkpoint, saved_block)
            except Exception:
                pass
            return "cleared_reprocess", f"cancel_mined_status_{c_status}"
        try:
            save_checkpoint(checkpoint_file, checkpoint, saved_block)
        except Exception:
            pass
        return "rbf_cancelled_terminal", (c_action, c_reason, c_pk_hash)

    if in_flight_cancel_action:
        return _send_same_nonce_cancel(
            in_flight_cancel_action, in_flight_cancel_reason, in_flight_cancel_pk_hash
        )

    tx_fn = None
    effective_pubkey_hash = in_flight_pubkey_hash
    if callable(build_tx_fn):
        try:
            built = build_tx_fn()
            if isinstance(built, tuple) and len(built) == 2:
                tx_fn, built_pk_hash = built
                if built_pk_hash:
                    effective_pubkey_hash = str(built_pk_hash)
            else:
                tx_fn = built
        except _RbfUnrecoverableError as unrec_err:
            return _send_same_nonce_cancel(
                unrec_err.action,
                unrec_err.reason,
                unrec_err.pubkey_hash or active_pubkey_hash,
            )
        except Exception as build_err:
            return "waiting", f"rbf_build_tx_error: {build_err}"
    if tx_fn is None:
        return _send_same_nonce_cancel("requeue", "rbf_tx_unavailable", active_pubkey_hash)

    # C-02 / R2-M1: Always re-estimate gas on RBF rebuild when tx_fn supports estimate_gas (prevents stale
    # inFlightGasLimit OOG on 2048 -> 4096-bit rotation AND stale max() lock on 4096 -> 2048 downgrade,
    # and cancels stuck nonce cheaply with a 21,000-gas self-transfer across ALL unrecoverable branches).
    rbf_gas_limit = in_flight_gas_limit
    est_fn = getattr(tx_fn, "estimate_gas", None)
    if callable(est_fn):
        try:
            est_g = int(est_fn({"from": worker_account}))
        except Exception as est_err:
            if _is_contract_revert_error(est_err, error_selector_map):
                est_action, est_reason = classify_store_capsule_error(
                    est_err, error_selector_map, quarantine_unknown_revert=False
                )
                if est_action in ("already_delivered", "prune", "quarantine"):
                    term_pk_hash = (
                        effective_pubkey_hash if est_action == "quarantine" else active_pubkey_hash
                    )
                    return _send_same_nonce_cancel(est_action, est_reason, term_pk_hash)
                # Genuine contract revert classified as transient (DataNotActive, EscrowDisputedError,
                # NotDataOwner, EnforcedPause, ReentrancyGuardReentrantCall): cancel stuck nonce at 21k gas!
                return _send_same_nonce_cancel(
                    "requeue", est_reason or "rbf_transient_revert", active_pubkey_hash
                )
            return "waiting", f"rbf_estimate_gas_error: {est_err}"
        ok_g, fresh_gas_limit, g_msg = check_gas_limit_ceiling(est_g, max_gas_limit)
        if not ok_g:
            return _send_same_nonce_cancel("requeue", g_msg, active_pubkey_hash)
        rbf_gas_limit = fresh_gas_limit
    else:
        if rbf_gas_limit <= 0:
            return _send_same_nonce_cancel("requeue", "rbf_gas_limit_unavailable", active_pubkey_hash)
        if rbf_gas_limit > max_gas_limit:
            return _send_same_nonce_cancel(
                "requeue",
                f"gas_limit_exceeded ({rbf_gas_limit} > max_gas_limit={max_gas_limit})",
                active_pubkey_hash,
            )

    tx_params = {
        "from": worker_account,
        "nonce": target_nonce,
        "gas": rbf_gas_limit,
        **rbf_fee_params,
    }
    if resolved_chain_id is not None:
        tx_params["chainId"] = int(resolved_chain_id)
    try:
        tx_dict = tx_fn.build_transaction(tx_params)
    except Exception as build_tx_err:
        return "waiting", f"rbf_build_tx_error: {build_tx_err}"
    try:
        rbf_tx_hash = _send_signed_or_unlocked(w3, tx_dict, private_key)
    except Exception as send_err:
        err_l = str(send_err).lower()
        if "nonce too low" in err_l or "already known" in err_l:
            receipt_check_ok = False
            nonce_check_ok = False
            try:
                rec_after = _try_get_tx_receipt(w3, tx_hash_hex)
                receipt_check_ok = True
                if rec_after is not None:
                    return _finalize_mined(rec_after)
            except Exception:
                pass
            try:
                confirmed_after = int(w3.eth.get_transaction_count(worker_account, "latest"))
                nonce_check_ok = True
                if confirmed_after > target_nonce:
                    clear_inflight_fields(entry)
                    entry["reason"] = "rbf_nonce_too_low_consumed"
                    entry["updatedAt"] = int(time.time())
                    try:
                        save_checkpoint(checkpoint_file, checkpoint, saved_block)
                    except Exception:
                        pass
                    return "cleared_reprocess", "nonce_too_low_consumed"
            except Exception:
                pass
            if "already known" in err_l:
                if receipt_check_ok and nonce_check_ok:
                    return _persist_rejected_rbf_fee_floor(send_err, "rbf_already_known")
                return "waiting", redact_sensitive_url_text(f"rbf_already_known_unverified: {send_err}")
            return "waiting", redact_sensitive_url_text(f"rbf_nonce_too_low_pending: {send_err}")
        if _is_underpriced_or_fee_too_low_error(err_l):
            return _persist_rejected_rbf_fee_floor(send_err, "rbf_underpriced")
        return "waiting", redact_sensitive_url_text(f"rbf_send_error: {send_err}")

    rbf_tx_hex = Web3.to_hex(rbf_tx_hash)
    in_flight_gas_limit = rbf_gas_limit
    active_pubkey_hash = effective_pubkey_hash
    in_flight_pubkey_hash = effective_pubkey_hash
    record_inflight_tx(
        pending_orders,
        order_key,
        data_id,
        buyer,
        is_escrow_flag,
        rbf_tx_hex,
        tx_dict,
        effective_pubkey_hash,
        in_flight_is_rotation,
        rbf_attempts=rbf_attempts + 1,
        reason=f"rbf_attempt_{rbf_attempts + 1}",
    )
    try:
        save_checkpoint(checkpoint_file, checkpoint, saved_block)
    except Exception:
        pass

    try:
        rbf_receipt = w3.eth.wait_for_transaction_receipt(rbf_tx_hash, timeout=receipt_timeout)
    except Exception:
        return "timeout_pending", rbf_tx_hex
    return _finalize_mined(rbf_receipt)


def connect_rpc_with_retry(
    w3,
    rpc_url: str,
    *,
    retries: int = 1,
    initial_backoff_sec: float = DEFAULT_RPC_CONNECT_BACKOFF_SEC,
    sleep_fn=time.sleep,
) -> bool:
    """Bounded startup RPC connection check with exponential backoff (F62)."""
    max_attempts = max(1, int(retries))
    backoff = max(0.0, float(initial_backoff_sec))
    for attempt in range(1, max_attempts + 1):
        try:
            if w3.is_connected():
                return True
        except Exception:
            pass
        if attempt < max_attempts:
            delay = min(5.0, backoff * (2 ** (attempt - 1)))
            if delay > 0.0:
                sleep_fn(delay)
    return False


def validate_startup_chain_and_registry(
    w3,
    addresses: dict,
    *,
    registry_override: str = "",
    expected_chain_id_override: str | int | None = None,
) -> tuple[int, str]:
    """
    F63: Fail-closed startup verification of live EVM chainId against contractAddresses.json /
    EXPECTED_CHAIN_ID and non-empty deployed bytecode at GenomicsRegistry.
    Returns (live_chain_id, checksum_registry_address) or raises ValueError.
    """
    live_chain_id = int(w3.eth.chain_id)
    raw_reg_override = str(registry_override or "").strip()
    if raw_reg_override:
        if not Web3.is_address(raw_reg_override):
            raise ValueError(f"Dia chi --registry-address khong hop le: {raw_reg_override}")
        registry_address = Web3.to_checksum_address(raw_reg_override)
    else:
        raw_addr = str((addresses or {}).get("GenomicsRegistry") or "").strip()
        if not raw_addr or not Web3.is_address(raw_addr):
            raise ValueError("Missing or invalid GenomicsRegistry address in contractAddresses.json.")
        registry_address = Web3.to_checksum_address(raw_addr)

    expected_chain_id: int | None = None
    raw_expected = str(expected_chain_id_override if expected_chain_id_override is not None else "").strip()
    if raw_expected:
        if not raw_expected.isdigit():
            raise ValueError(f"Invalid --expected-chain-id / EXPECTED_CHAIN_ID: {raw_expected!r}")
        expected_chain_id = int(raw_expected)
    elif not raw_reg_override and isinstance(addresses, dict) and addresses.get("chainId") is not None:
        raw_addr_cid = str(addresses.get("chainId")).strip()
        if not raw_addr_cid.isdigit():
            raise ValueError(f"Malformed chainId in contractAddresses.json: {addresses.get('chainId')!r}")
        expected_chain_id = int(raw_addr_cid)

    if expected_chain_id is not None and live_chain_id != expected_chain_id:
        raise ValueError(
            f"Chain ID mismatch at startup: live RPC chainId={live_chain_id} != expected chainId={expected_chain_id} "
            f"(from {'EXPECTED_CHAIN_ID' if raw_expected else 'contractAddresses.json'}). "
            "Mount the target network's contractAddresses.json or set REGISTRY_ADDRESS + EXPECTED_CHAIN_ID."
        )

    get_code_fn = getattr(getattr(w3, "eth", None), "get_code", None)
    if callable(get_code_fn):
        try:
            code = get_code_fn(registry_address)
        except Exception as exc:
            if live_chain_id not in (31337, 1337):
                raise ValueError(
                    f"Failed to verify deployed bytecode at GenomicsRegistry {registry_address} on chainId={live_chain_id}: "
                    f"{redact_sensitive_url_text(exc)}"
                ) from exc
            code = None
        if code is not None:
            code_bytes = bytes(code)
            if len(code_bytes) == 0 or (live_chain_id not in (31337, 1337) and code_bytes == b"\x00"):
                raise ValueError(
                    f"No contract bytecode deployed at GenomicsRegistry {registry_address} on live chainId={live_chain_id}. "
                    "Verify REGISTRY_ADDRESS / mounted contractAddresses.json matches the target network."
                )
        elif live_chain_id not in (31337, 1337):
            raise ValueError(
                f"RPC returned empty getCode result for GenomicsRegistry {registry_address} on non-local chainId={live_chain_id}."
            )

    return live_chain_id, registry_address


def check_delivered_same_key_status(w3, registry, cp_dispatched: dict, key: str, buyer_addr: str) -> str:
    """
    F58: Tri-state check distinguishing genuine not-delivered state from transient RPC faults
    so transient RPC failures NEVER cause duplicate gas-wasting delivery transactions.
    Returns 'delivered' | 'not_delivered' | 'rpc_error'.
    """
    prev = cp_dispatched.get(key)
    if not isinstance(prev, dict) or not prev.get("pubkeyHash"):
        return "not_delivered"
    try:
        cur_pk = fetch_researcher_pubkey_safe(w3, registry, buyer_addr)
    except (UnicodeDecodeError, InvalidUtf8PubkeyError):
        return "not_delivered"
    except Exception:
        return "rpc_error"
    return "delivered" if bool(cur_pk and compute_pubkey_hash(cur_pk) == prev.get("pubkeyHash")) else "not_delivered"


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Genomics on Blockchain - Automated Capsule Dispatcher Service"
    )
    parser.add_argument(
        "--from-block",
        type=int,
        default=None,
        help="Block bat dau quet su kien (neu bo trong se dung checkpoint hoac block_window gan nhat)",
    )
    parser.add_argument(
        "--block-window",
        type=int,
        default=2000,
        help="So luong block toi da quet nguoc ve truoc khi khong co checkpoint (mac dinh: 2000)",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_LOG_CHUNK_SIZE,
        help=f"Kich thuoc cua so block cho get_logs (mac dinh: {DEFAULT_LOG_CHUNK_SIZE})",
    )
    parser.add_argument(
        "--rpc-url",
        default=os.getenv("RPC_URL", "http://127.0.0.1:8545"),
        help="EVM RPC endpoint URL (mac dinh: http://127.0.0.1:8545)",
    )
    parser.add_argument(
        "--private-key",
        default=os.getenv("DISPATCHER_PRIVATE_KEY") or os.getenv("WORKER_PRIVATE_KEY"),
        help="Private key cua worker de ky giao dich offline (bat buoc tru khi truyen --private-key-file hoac --unlocked-local-signer)",
    )
    parser.add_argument(
        "--private-key-file",
        default=os.getenv("DISPATCHER_PRIVATE_KEY_FILE") or os.getenv("WORKER_PRIVATE_KEY_FILE"),
        help="Duong dan tep chua private key cua worker (vi du: /run/secrets/dispatcher_private_key)",
    )
    parser.add_argument(
        "--unlocked-local-signer",
        action="store_true",
        help="Chi dung cho moi truong Hardhat localhost dev: cho phep dung unlocked Deployer signer tu node cuc bo",
    )
    parser.add_argument(
        "--vault-file",
        default=os.getenv("DISPATCHER_VAULT_FILE"),
        help="Duong dan tep JSON seed/custodial vault (ho tro tu dong hot-reload khi mtime thay doi)",
    )
    parser.add_argument(
        "--registry-address",
        default=os.getenv("REGISTRY_ADDRESS", ""),
        help="Ghi de dia chi GenomicsRegistry tai runtime (mac dinh doc tu contractAddresses.json)",
    )
    parser.add_argument(
        "--deployed-block",
        default=os.getenv("DEPLOYED_BLOCK", ""),
        help="Ghi de deployedBlock tai runtime (mac dinh doc tu contractAddresses.json)",
    )
    parser.add_argument(
        "--expected-chain-id",
        default=os.getenv("EXPECTED_CHAIN_ID", ""),
        help="Chain ID ky vong fail-closed (mac dinh doi chieu contractAddresses.json khi khong ghi de REGISTRY_ADDRESS)",
    )
    parser.add_argument(
        "--addresses-file",
        default=os.getenv("CONTRACT_ADDRESSES_FILE", ""),
        help="Duong dan runtime toi contractAddresses.json (mac dinh frontend/src/contracts/contractAddresses.json)",
    )
    parser.add_argument(
        "--rpc-connect-retries",
        type=int,
        default=None,
        help="So lan thu ket noi RPC luc khoi dong voi exponential backoff (mac dinh: 5 khi --watch, 1 khi one-shot)",
    )
    parser.add_argument(
        "--rpc-connect-backoff-sec",
        type=float,
        default=float(os.getenv("DISPATCHER_RPC_CONNECT_BACKOFF_SEC", str(DEFAULT_RPC_CONNECT_BACKOFF_SEC))),
        help=f"Thoi gian nghi backoff khoi tao khi thu ket noi RPC (mac dinh: {DEFAULT_RPC_CONNECT_BACKOFF_SEC}s)",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Chay che do daemon poll lien tuc voi exponential backoff khi loi RPC tam thoi",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Thoi gian nghi (giay) giua cac chu ky poll o che do --watch (mac dinh: 5.0)",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        help="So chu ky toi da (mac dinh: 1 khi chay don le, 0 = vo han khi bat --watch)",
    )
    parser.add_argument(
        "--checkpoint",
        default=None,
        help="Duong dan tep JSON checkpoint tuy chinh (mac dinh: .local/dispatcher_checkpoint.json)",
    )
    parser.add_argument(
        "--max-rotations-per-hour",
        type=int,
        default=DEFAULT_MAX_ROTATIONS_PER_HOUR,
        help=f"Gioi han xoay khoa RSA toi da moi gio cho moi nguoi mua (mac dinh: {DEFAULT_MAX_ROTATIONS_PER_HOUR})",
    )
    parser.add_argument(
        "--max-gas-limit",
        type=int,
        default=int(os.getenv("DISPATCHER_MAX_GAS_LIMIT", str(DEFAULT_MAX_GAS_LIMIT))),
        help=f"Tran gas limit toi da cho moi giao dich storeTransformedCapsule (mac dinh: {DEFAULT_MAX_GAS_LIMIT})",
    )
    parser.add_argument(
        "--max-fee-gwei",
        type=float,
        default=float(os.getenv("DISPATCHER_MAX_FEE_GWEI", str(DEFAULT_MAX_FEE_GWEI))),
        help=f"Tran phi toi da (Gwei) cho moi giao dich va RBF (mac dinh: {DEFAULT_MAX_FEE_GWEI})",
    )
    parser.add_argument(
        "--receipt-timeout",
        type=float,
        default=float(os.getenv("DISPATCHER_RECEIPT_TIMEOUT", str(DEFAULT_RECEIPT_TIMEOUT_SEC))),
        help=f"Thoi gian cho bien lai giao dich (giay) truoc khi giu inFlightTxHash de RBF (mac dinh: {DEFAULT_RECEIPT_TIMEOUT_SEC})",
    )
    parser.add_argument(
        "--max-key-reg-expansions",
        type=int,
        default=int(os.getenv("DISPATCHER_MAX_KEY_REG_EXPANSIONS", str(DEFAULT_MAX_KEY_REG_EXPANSIONS))),
        help=f"Gioi han mo rong ResearcherKeyRegistered tren cold-start cat ngang (mac dinh: {DEFAULT_MAX_KEY_REG_EXPANSIONS})",
    )
    parser.add_argument(
        "--json-logs",
        action="store_true",
        help="Xuat nhat ky dang JSON cau truc cho he thong thu thap log production",
    )
    parser.add_argument(
        "--health-port",
        type=int,
        default=0,
        help="Cong HTTP cho /healthz va /metrics Prometheus (0 = tat, mac dinh: 0)",
    )
    parser.add_argument(
        "--health-host",
        default="127.0.0.1",
        help="Dia chi bind cua HTTP health/metrics server (mac dinh: 127.0.0.1)",
    )
    parser.add_argument(
        "--ipfs-gateway",
        default=os.getenv("DISPATCHER_IPFS_GATEWAY") or os.getenv("IPFS_GATEWAY_URL") or os.getenv("IPFS_ACCESS_GATEWAY_URL", ""),
        help="URL Private IPFS Access Gateway de tai va xac minh ciphertext qua EIP-4361 SIWE truoc khi giao khoa",
    )
    parser.add_argument(
        "--siwe-domain",
        default=os.getenv("SIWE_DOMAIN") or os.getenv("GATEWAY_DOMAIN", ""),
        help="Domain EIP-4361 SIWE khi xac thuc voi Private IPFS Access Gateway",
    )
    parser.add_argument(
        "--kubo-rpc",
        default=os.getenv("IPFS_RPC", "http://127.0.0.1:5001"),
        help="Endpoint Kubo RPC cuc bo khi xac minh artifact truc tiep (mac dinh: http://127.0.0.1:5001)",
    )
    _verify_env_raw = str(os.getenv("DISPATCHER_VERIFY_IPFS_ARTIFACTS", "1")).strip().lower()
    _default_verify_artifacts = _verify_env_raw not in ("0", "false", "no", "off")
    parser.add_argument(
        "--verify-ipfs-artifacts",
        dest="verify_ipfs_artifacts",
        action="store_true",
        default=_default_verify_artifacts,
        help="Bat buoc stream kiem SHA-256 toan tep va giai ma thu AES-GCM/GNC2 cho raw & summary truoc khi giao capsule (mac dinh: BAT)",
    )
    parser.add_argument(
        "--no-verify-ipfs-artifacts",
        dest="verify_ipfs_artifacts",
        action="store_false",
        help="Tat kiem tra artifact IPFS truoc giao capsule (chi dung cho moi truong unit test ngoai tuyen khong co Kubo/Gateway)",
    )
    parser.add_argument(
        "--gateway-finality-max-retries",
        type=int,
        default=int(os.getenv("DISPATCHER_GATEWAY_FINALITY_MAX_RETRIES", str(DEFAULT_GATEWAY_FINALITY_MAX_RETRIES))),
        help=f"So lan thu lai toi da khi Gateway tra 401/403/404 do do tre safe < latest (mac dinh: {DEFAULT_GATEWAY_FINALITY_MAX_RETRIES})",
    )
    parser.add_argument(
        "--gateway-finality-window-sec",
        type=int,
        default=int(os.getenv("DISPATCHER_GATEWAY_FINALITY_MAX_WINDOW_SEC", str(DEFAULT_GATEWAY_FINALITY_MAX_WINDOW_SEC))),
        help=f"Cua so thoi gian toi da (giay) cho Gateway bat kip block safe (mac dinh: {DEFAULT_GATEWAY_FINALITY_MAX_WINDOW_SEC}s)",
    )
    parser.add_argument(
        "--gateway-finality-backoff-sec",
        type=float,
        default=float(os.getenv("DISPATCHER_GATEWAY_FINALITY_BACKOFF_BASE_SEC", str(DEFAULT_GATEWAY_FINALITY_BACKOFF_BASE_SEC))),
        help=f"Thoi gian backoff co so (giay) giua cac lan cho finality Gateway (mac dinh: {DEFAULT_GATEWAY_FINALITY_BACKOFF_BASE_SEC}s)",
    )
    parser.add_argument(
        "--max-cumulative-gas-eth",
        type=float,
        default=float(os.getenv("DISPATCHER_MAX_CUMULATIVE_GAS_ETH", str(DEFAULT_MAX_CUMULATIVE_GAS_ETH))),
        help=f"Tran ngan sach phi gas tich luy toi da (ETH) cua daemon (mac dinh: {DEFAULT_MAX_CUMULATIVE_GAS_ETH} ETH)",
    )
    parser.add_argument(
        "--confirmations",
        type=int,
        default=int(os.getenv("DISPATCHER_CONFIRMATIONS", "1")),
        help="So block xac nhan toi thieu truoc khi ghi nhan giao capsule hoan tat (mac dinh: 1)",
    )
    parser.add_argument(
        "--lock-file",
        default=os.getenv("DISPATCHER_LOCK_FILE", ""),
        help="Duong dan tep khoa single-instance (mac dinh: <checkpoint>.lock)",
    )
    args = parser.parse_args()
    json_logs = bool(args.json_logs)

    # DISP-02 / F59: Reject --private-key on process argv immediately (visible in ps / /proc/cmdline)
    if any(arg == "--private-key" or arg.startswith("--private-key=") for arg in sys.argv[1:]):
        emit_log(
            json_logs,
            "error",
            "deprecated_private_key_cli_flag",
            "[ERROR] DEPRECATED: --private-key CLI flag is rejected because it exposes secrets in process argv (ps / /proc/cmdline). "
            "Migrate to --private-key-file, DISPATCHER_PRIVATE_KEY_FILE, or Docker secrets (/run/secrets/dispatcher_private_key).",
        )
        sys.exit(2)

    max_rotations_per_hour = max(1, int(args.max_rotations_per_hour))
    max_gas_limit = max(21_000, int(args.max_gas_limit))
    max_fee_gwei = max(0.001, float(args.max_fee_gwei))
    max_fee_wei = max(1, int(Web3.to_wei(max_fee_gwei, "gwei")))
    receipt_timeout = max(0.5, float(args.receipt_timeout))
    max_key_reg_expansions = max(0, int(args.max_key_reg_expansions))
    ipfs_gateway_url = str(args.ipfs_gateway or "").strip()
    siwe_domain = str(args.siwe_domain or "").strip()
    kubo_rpc_url = str(args.kubo_rpc or "http://127.0.0.1:5001").strip()
    verify_ipfs_artifacts = bool(args.verify_ipfs_artifacts)
    gateway_finality_max_retries = max(0, int(args.gateway_finality_max_retries))
    gateway_finality_window_sec = max(0, int(args.gateway_finality_window_sec))
    gateway_finality_backoff_sec = max(0.0, float(args.gateway_finality_backoff_sec))
    max_cumulative_gas_eth = float(args.max_cumulative_gas_eth)
    max_cumulative_gas_wei = (
        int(Web3.to_wei(max_cumulative_gas_eth, "ether")) if max_cumulative_gas_eth > 0 else 0
    )
    required_confirmations = max(1, int(args.confirmations))

    emit_log(json_logs, "info", "startup", "=" * 75)
    emit_log(json_logs, "info", "startup", "[DAEMON] AUTOMATED GENOMICS CAPSULE DISPATCHER - GENOCHAIN PROTOCOL")
    emit_log(json_logs, "info", "startup", "=" * 75)

    rpc_url = args.rpc_url
    safe_rpc_url = redact_sensitive_url_text(rpc_url)
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": DEFAULT_RPC_TIMEOUT_SEC}))

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    contracts_dir = os.path.join(base_dir, "frontend", "src", "contracts")

    addresses_file = (
        os.path.abspath(str(args.addresses_file).strip())
        if str(args.addresses_file or "").strip()
        else os.path.join(contracts_dir, "contractAddresses.json")
    )
    registry_abi_file = os.path.join(contracts_dir, "GenomicsRegistryABI.json")
    nft_abi_file = os.path.join(contracts_dir, "GenomicNFTABI.json")
    default_vault_dir = os.path.abspath(
        str(os.environ.get("LOCAL_VAULT_DIR") or "").strip() or os.path.join(base_dir, ".local")
    )
    seed_vault_file = (
        os.path.abspath(args.vault_file)
        if args.vault_file
        else os.path.join(default_vault_dir, "dispatcher_seed_vault.json")
    )

    if not os.path.exists(addresses_file) or not os.path.exists(registry_abi_file):
        emit_log(json_logs, "error", "config_missing", "[!] Thieu contractAddresses.json hoac GenomicsRegistryABI.json. Hay deploy contract truoc!")
        sys.exit(1)

    with open(addresses_file, "r", encoding="utf-8") as f:
        addresses = json.load(f)
    with open(registry_abi_file, "r", encoding="utf-8") as f:
        registry_abi = json.load(f)
    nft_abi = None
    if os.path.exists(nft_abi_file):
        with open(nft_abi_file, "r", encoding="utf-8") as f:
            nft_abi = json.load(f)

    raw_dep_override = str(args.deployed_block or "").strip()
    deployed_block = max(
        0,
        int(raw_dep_override) if raw_dep_override.isdigit() else int(addresses.get("deployedBlock", 0) or 0),
    )

    vault_stat_sig = get_vault_file_stat_sig(seed_vault_file)
    vault_store = OnDemandSeedVault(seed_vault_file, base_dir)

    raw_reg_override = str(args.registry_address or "").strip()
    if raw_reg_override:
        if not Web3.is_address(raw_reg_override):
            emit_log(json_logs, "error", "invalid_registry_address", f"[!] Dia chi --registry-address khong hop le: {raw_reg_override}")
            sys.exit(1)
        registry_address = Web3.to_checksum_address(raw_reg_override)
    else:
        registry_address = addresses.get("GenomicsRegistry")
    emit_log(
        json_logs,
        "info",
        "config_loaded",
        f"[+] Dia chi GenomicsRegistry : {registry_address} (deployedBlock={deployed_block})",
        registryAddress=registry_address,
        deployedBlock=deployed_block,
        vaultFile=seed_vault_file,
        seedKeyCount=len(vault_store),
        usageProfile=vault_store.usage_profile,
    )
    if not json_logs:
        print(
            f"[+] So luong seed envelopes  : {len(vault_store)} datasets "
            f"({seed_vault_file}, profile={vault_store.usage_profile}, 0 persistent plaintext DEKs)"
        )
    if len(vault_store) == 0:
        emit_log(
            json_logs,
            "warn",
            "vault_empty_waiting",
            "[WARN] Vault custodial hien tai rong (0 dataset keys). Sovereign donor giao khoa truc tiep tu trinh duyet; daemon se tu dong hot-reload ngay khi tep vault duoc cap nhat.",
            vaultFile=seed_vault_file,
        )

    # Fail fast on missing or malformed DISPATCHER_PRIVATE_KEY / --private-key-file BEFORE touching chain state
    resolved_private_key = (args.private_key or "").strip() or None
    if not resolved_private_key:
        pk_file_candidates = [
            args.private_key_file,
            os.getenv("DISPATCHER_PRIVATE_KEY_FILE"),
            os.getenv("WORKER_PRIVATE_KEY_FILE"),
        ]
        seen_pk_files: set[str] = set()
        for pk_cand in pk_file_candidates:
            cand_s = str(pk_cand or "").strip()
            if not cand_s or cand_s in seen_pk_files:
                continue
            seen_pk_files.add(cand_s)
            try:
                resolved_private_key = read_secret_file(cand_s, required=False)
            except Exception as pkf_err:
                emit_log(
                    json_logs,
                    "error",
                    "invalid_private_key_file",
                    f"[!] Khong the doc --private-key-file ({cand_s}): {pkf_err}",
                )
                sys.exit(1)
            if resolved_private_key:
                break

    worker_account = None
    if resolved_private_key:
        try:
            worker_account = w3.eth.account.from_key(resolved_private_key).address
        except Exception as pk_err:
            emit_log(json_logs, "error", "invalid_private_key", f"[!] Loi --private-key khong hop le (tu choi fallback ve Deployer): {pk_err}")
            sys.exit(1)
    elif args.unlocked_local_signer:
        worker_account = addresses.get("Deployer")
        if not worker_account:
            emit_log(json_logs, "error", "missing_local_deployer", "[!] --unlocked-local-signer duoc bat nhung contractAddresses.json khong co truong Deployer.")
            sys.exit(1)
        emit_log(
            json_logs,
            "warn",
            "unlocked_local_signer_enabled",
            f"[WARN] Dang dung --unlocked-local-signer ({worker_account}) cho moi truong dev Hardhat cuc bo.",
            worker=worker_account,
        )
    else:
        emit_log(
            json_logs,
            "error",
            "missing_private_key",
            "[!] Thieu DISPATCHER_PRIVATE_KEY / DISPATCHER_PRIVATE_KEY_FILE / WORKER_PRIVATE_KEY / --private-key. Tu choi tu dong fallback sang tai khoan Deployer (chi dung --unlocked-local-signer cho dev cuc bo).",
        )
        sys.exit(1)

    env_retries_raw = str(os.getenv("DISPATCHER_RPC_CONNECT_RETRIES", "")).strip()
    if args.rpc_connect_retries is not None:
        eff_rpc_retries = max(1, int(args.rpc_connect_retries))
    elif env_retries_raw.isdigit():
        eff_rpc_retries = max(1, int(env_retries_raw))
    else:
        eff_rpc_retries = DEFAULT_RPC_CONNECT_RETRIES_WATCH if args.watch else 1

    if not connect_rpc_with_retry(
        w3,
        rpc_url,
        retries=eff_rpc_retries,
        initial_backoff_sec=args.rpc_connect_backoff_sec,
    ):
        emit_log(json_logs, "error", "rpc_unreachable", f"[!] Node RPC tai {safe_rpc_url} khong the ket noi.", rpcUrl=safe_rpc_url)
        if not json_logs:
            print("[*] De khoi chay daemon:")
            print("    1. cmd /c npx hardhat node")
            print("    2. cmd /c npx hardhat run scripts/deploy/deploy.js --network localhost")
            print("    3. cmd /c python scripts/demo/capsule_dispatcher.py --unlocked-local-signer")
        sys.exit(1)

    emit_log(json_logs, "info", "rpc_connected", "[OK] Da ket noi thanh cong voi EVM RPC Node!", rpcUrl=safe_rpc_url)
    try:
        live_chain_id, registry_address = validate_startup_chain_and_registry(
            w3,
            addresses,
            registry_override=args.registry_address,
            expected_chain_id_override=args.expected_chain_id,
        )
    except ValueError as cfg_err:
        emit_log(
            json_logs,
            "error",
            "startup_chain_or_registry_mismatch",
            f"[!] {redact_sensitive_url_text(cfg_err)}",
        )
        sys.exit(1)

    if args.unlocked_local_signer:
        if live_chain_id not in (31337, 1337):
            emit_log(
                json_logs,
                "error",
                "unlocked_signer_non_local_chain",
                f"[!] Tu choi --unlocked-local-signer tren mang khong phai local dev (chainId={live_chain_id}). Hay dung DISPATCHER_PRIVATE_KEY.",
                chainId=live_chain_id,
            )
            sys.exit(1)
    if live_chain_id != 31337 and is_known_hardhat_dev_account(worker_account):
        emit_log(
            json_logs,
            "error",
            "hardhat_dev_key_forbidden_non_local",
            f"[!] Tu choi khoa Hardhat/Anvil mac dinh ({worker_account}) tren mang khong phai local Hardhat (chainId={live_chain_id}).",
            chainId=live_chain_id,
            worker=worker_account,
        )
        sys.exit(1)
    registry = w3.eth.contract(address=registry_address, abi=registry_abi)
    error_selector_map = build_error_selector_map(registry_abi, nft_abi)

    nft = None
    nft_address = resolve_genomic_nft_address(registry, addresses, registry_address)
    if nft_address and nft_abi:
        nft = w3.eth.contract(address=nft_address, abi=nft_abi)

    checkpoint_file = (
        os.path.abspath(args.checkpoint)
        if args.checkpoint
        else os.path.join(default_vault_dir, "dispatcher_checkpoint.json")
    )
    lock_file_path = (
        os.path.abspath(str(args.lock_file).strip())
        if str(args.lock_file or "").strip()
        else f"{checkpoint_file}.lock"
    )
    try:
        instance_lock_fh = acquire_single_instance_lock(lock_file_path)
    except Exception as lock_err:
        emit_log(
            json_logs,
            "error",
            "single_instance_lock_busy",
            f"[!] {lock_err}",
            lockFile=lock_file_path,
        )
        sys.exit(1)

    chunk_size = max(1, int(args.chunk_size))
    max_cycles = args.max_cycles if args.max_cycles is not None else (0 if args.watch else 1)
    poll_interval = max(0.2, float(args.interval))
    cycle_num = 0
    consecutive_rpc_errors = 0

    metrics_lock = threading.Lock()
    metrics_state = {
        "rpcConnected": True,
        "chainId": live_chain_id,
        "lastBlock": deployed_block,
        "cyclesTotal": 0,
        "seedKeyCount": len(vault_store),
        "dispatchedTotal": 0,
        "quarantinedTotal": 0,
        "skippedTotal": 0,
        "rotationRateLimitedTotal": 0,
        "rpcErrorsTotal": 0,
        "pendingOrders": 0,
        "activeDispatched": 0,
        "quarantined": 0,
        "updatedAt": int(time.time()),
    }
    health_server = None
    if int(args.health_port) > 0:
        health_server, _health_thread = start_health_server(
            args.health_host, int(args.health_port), metrics_state, metrics_lock
        )
        emit_log(
            json_logs,
            "info",
            "health_server_started",
            f"[+] Health/Metrics server listening on http://{args.health_host}:{int(args.health_port)} (/healthz, /metrics)",
            host=args.health_host,
            port=int(args.health_port),
        )

    def is_already_delivered_same_key(cp_dispatched: dict, key: str, buyer_addr: str) -> bool:
        """Return True if already delivered for same pubkey; raise on transient RPC error (never conflate RPC error with False, F58)."""
        st = check_delivered_same_key_status(w3, registry, cp_dispatched, key, buyer_addr)
        if st == "rpc_error":
            raise ConnectionError(f"Transient RPC error while checking researcher pubkey for {key}")
        return st == "delivered"

    def prune_order_state(cp_pending: dict, cp_dispatched: dict, cp_quarantined: dict, key: str) -> None:
        cp_pending.pop(key, None)
        cp_dispatched.pop(key, None)
        cp_quarantined.pop(key, None)

    def _shutdown_health_server():
        nonlocal health_server, instance_lock_fh
        srv = health_server
        health_server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        lk = instance_lock_fh
        instance_lock_fh = None
        if lk is not None:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    lk.seek(0)
                    msvcrt.locking(lk.fileno(), msvcrt.LK_UNLCK, 1)
            except Exception:
                pass
            try:
                lk.close()
            except Exception:
                pass

    atexit.register(_shutdown_health_server)

    stop_event = threading.Event()
    received_signal = []

    def _handle_shutdown_signal(signum, _frame):
        # Strictly async-signal-safe: avoid print/stdout locks inside signal handler
        sig_label = "SIGTERM" if signum == getattr(signal, "SIGTERM", None) else "SIGINT"
        received_signal.append(sig_label)
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig_val = getattr(signal, sig_name, None)
        if sig_val is not None:
            try:
                signal.signal(sig_val, _handle_shutdown_signal)
            except (ValueError, OSError, AttributeError):
                pass

    initial_start_block: int | None = None
    while not stop_event.is_set() and (max_cycles == 0 or cycle_num < max_cycles):
        cycle_num += 1
        try:
            # Dynamic custodial vault hot-reload when --vault-file mtime/size changes
            cur_vault_sig = get_vault_file_stat_sig(seed_vault_file)
            if cur_vault_sig != vault_stat_sig:
                try:
                    vault_store.reload()
                    vault_stat_sig = cur_vault_sig
                    with metrics_lock:
                        metrics_state["seedKeyCount"] = len(vault_store)
                    emit_log(
                        json_logs,
                        "info",
                        "vault_reloaded",
                        f"[+] Da hot-reload custodial vault: {len(vault_store)} dataset envelopes ({seed_vault_file})",
                        vaultFile=seed_vault_file,
                        seedKeyCount=len(vault_store),
                    )
                except Exception as vault_err:
                    emit_log(
                        json_logs,
                        "warn",
                        "vault_reload_error",
                        f"[!] Khong the hot-reload vault (giu nguyen bo khoa hien tai): {vault_err}",
                        error=str(vault_err)[:240],
                    )

            if not w3.is_connected():
                raise ConnectionError(f"Lost RPC connectivity to {safe_rpc_url}")

            # L-PY-01: Fetch latest block ONCE per cycle and reuse (number, timestamp, baseFeePerGas)
            latest_blk = w3.eth.get_block("latest")
            latest_block = int(latest_blk["number"])
            latest_chain_ts = int(latest_blk["timestamp"])
            latest_base_fee = latest_blk.get("baseFeePerGas")
            try:
                chain_id = int(w3.eth.chain_id)
            except Exception:
                chain_id = live_chain_id
            try:
                genesis_blk = w3.eth.get_block(0)
                genesis_hash = Web3.to_hex(genesis_blk["hash"]) if genesis_blk and genesis_blk.get("hash") else ""
            except Exception:
                genesis_hash = ""
            try:
                global_dispatcher = Web3.to_checksum_address(registry.functions.capsuleDispatcher().call())
            except Exception:
                global_dispatcher = ""

            checkpoint = load_checkpoint(
                checkpoint_file,
                chain_id=chain_id,
                registry_address=registry_address,
                genesis_hash=genesis_hash,
                latest_block=latest_block,
                json_logs=json_logs,
            )
            saved_block = checkpoint["lastBlock"]
            if initial_start_block is None and checkpoint.get("initialStartBlock") is not None:
                initial_start_block = _parse_optional_int(checkpoint.get("initialStartBlock"), min_value=0)
            pending_orders = checkpoint["pendingOrders"]
            dispatched_keys = checkpoint["dispatchedKeys"]
            quarantined = checkpoint["quarantined"]
            rotation_history = checkpoint["rotationHistory"]

            start_block, initial_start_block = compute_cycle_start_block(
                cycle_num=cycle_num,
                from_block=args.from_block,
                saved_block=saved_block,
                deployed_block=deployed_block,
                latest_block=latest_block,
                block_window=args.block_window,
                initial_start_block=initial_start_block,
            )
            checkpoint["initialStartBlock"] = initial_start_block if saved_block == 0 else None

            emit_log(
                json_logs,
                "info",
                "cycle_start",
                f"[+] Chu ky #{cycle_num} | Pham vi block quet su kien: #{start_block} -> #{latest_block} (chunk={chunk_size})",
                cycle=cycle_num,
                startBlock=start_block,
                latestBlock=latest_block,
                chunkSize=chunk_size,
            )

            # Build deduplicated candidate orders: map (dataId, buyer_lower) -> task metadata
            candidate_map = {}

            def add_candidate(data_id: int, buyer_addr: str, is_escrow: bool = False, confirmed_order: bool = True):
                clean_buyer = _sanitize_buyer_addr(buyer_addr)
                d_id = _parse_optional_int(data_id, min_value=1)
                if clean_buyer is None or d_id is None:
                    return
                key = f"{d_id}:{clean_buyer.lower()}"
                existing_entry = candidate_map.get(key)
                if existing_entry:
                    existing_entry["isEscrow"] = existing_entry["isEscrow"] or is_escrow
                    existing_entry["confirmedOrder"] = existing_entry["confirmedOrder"] or confirmed_order
                else:
                    candidate_map[key] = {
                        "orderKey": key,
                        "dataId": d_id,
                        "buyer": clean_buyer,
                        "isEscrow": bool(is_escrow),
                        "confirmedOrder": bool(confirmed_order),
                    }

            # 1. Re-queue persisted active orders for late pubkey registration, key rotation, and pruning
            for _k, entry in list(pending_orders.items()):
                if isinstance(entry, dict) and entry.get("dataId") and entry.get("buyer"):
                    add_candidate(entry["dataId"], entry["buyer"], bool(entry.get("isEscrow", False)), confirmed_order=True)
            for _k, entry in list(dispatched_keys.items()):
                if isinstance(entry, dict) and entry.get("dataId") and entry.get("buyer"):
                    add_candidate(entry["dataId"], entry["buyer"], bool(entry.get("isEscrow", False)), confirmed_order=True)
            for _k, entry in list(quarantined.items()):
                if isinstance(entry, dict) and entry.get("dataId") and entry.get("buyer"):
                    add_candidate(
                        entry["dataId"],
                        entry["buyer"],
                        bool(entry.get("isEscrow", False)),
                        confirmed_order=True,
                    )

            # 2. Scan AccessGranted, EscrowDeposited, DirectAccessGranted, CapsuleDelivered, ResearcherKeyRegistered
            if hasattr(registry.events, "AccessGranted"):
                for ev in get_logs_chunked(registry.events.AccessGranted, start_block, latest_block, chunk_size):
                    add_candidate(ev.args.dataId, ev.args.researcher, is_escrow=False, confirmed_order=True)

            if hasattr(registry.events, "EscrowDeposited"):
                for ev in get_logs_chunked(registry.events.EscrowDeposited, start_block, latest_block, chunk_size):
                    add_candidate(ev.args.dataId, ev.args.buyer, is_escrow=True, confirmed_order=True)

            if hasattr(registry.events, "DirectAccessGranted"):
                for ev in get_logs_chunked(registry.events.DirectAccessGranted, start_block, latest_block, chunk_size):
                    add_candidate(ev.args.dataId, ev.args.recipient, is_escrow=False, confirmed_order=True)

            latest_delivered_pos: dict[str, tuple[int, int]] = {}
            if hasattr(registry.events, "CapsuleDelivered"):
                for ev in get_logs_chunked(registry.events.CapsuleDelivered, start_block, latest_block, chunk_size):
                    key = f"{int(ev.args.dataId)}:{ev.args.researcher.lower()}"
                    pos = (int(ev.blockNumber), int(ev.logIndex))
                    if key not in latest_delivered_pos or pos > latest_delivered_pos[key]:
                        latest_delivered_pos[key] = pos

            known_buyers = {c["buyer"].lower() for c in candidate_map.values()}
            is_truncated_cold_start = saved_block == 0 and start_block > deployed_block
            cold_start_expansions = 0
            latest_key_reg_pos: dict[str, tuple[int, int]] = {}
            if hasattr(registry.events, "ResearcherKeyRegistered"):
                for ev in get_researcher_key_registered_logs_chunked(
                    w3, registry_address, start_block, latest_block, chunk_size
                ):
                    r_checksum = Web3.to_checksum_address(ev["researcher"])
                    r_lower = r_checksum.lower()
                    pos = (int(ev["blockNumber"]), int(ev["logIndex"]))
                    if r_lower in known_buyers:
                        if r_lower not in latest_key_reg_pos or pos > latest_key_reg_pos[r_lower]:
                            latest_key_reg_pos[r_lower] = pos
                    elif is_truncated_cold_start and cold_start_expansions < max_key_reg_expansions:
                        if r_lower not in latest_key_reg_pos or pos > latest_key_reg_pos[r_lower]:
                            latest_key_reg_pos[r_lower] = pos
                        for d_id in vault_store.keys():
                            if cold_start_expansions >= max_key_reg_expansions:
                                break
                            cand_key = f"{int(d_id)}:{r_lower}"
                            if cand_key not in candidate_map:
                                add_candidate(d_id, r_checksum, is_escrow=False, confirmed_order=False)
                                cold_start_expansions += 1

            tasks_to_process = list(candidate_map.values())
            inflight_tasks, regular_tasks = partition_inflight_tasks(tasks_to_process, pending_orders)
            emit_log(
                json_logs,
                "info",
                "candidates_collected",
                f"[+] Tim thay {len(tasks_to_process)} don hang/cap khoa can kiem tra tren Blockchain "
                f"(inFlight={len(inflight_tasks)}, regular={len(regular_tasks)}).",
                candidateCount=len(tasks_to_process),
                inflightCount=len(inflight_tasks),
            )

            dispatched_count = 0
            quarantined_count = 0
            skipped_count = 0
            rotation_rate_limited_count = 0
            interrupted_mid_cycle = False
            has_unresolved_inflight_nonce = False
            reprocess_tasks: list[dict] = []

            # Stage 0 (U-04 / M-10 / C-02): Reconcile ALL checkpointed inFlightTxHash entries FIRST,
            # ordered ascending by inFlightNonce, BEFORE reading next_nonce or broadcasting any new TX.
            # On EVM, a higher nonce (N+1) cannot mine until lower nonce (N) clears; once any lower
            # inFlightNonce remains unresolved, defer higher-nonce entries without bumping their fees
            # or blocking another receipt_timeout cycle.
            for task in inflight_tasks:
                if stop_event.is_set():
                    interrupted_mid_cycle = True
                    break
                order_key = task["orderKey"]
                data_id = task["dataId"]
                buyer = task["buyer"]
                if not (isinstance(pending_orders.get(order_key), dict) and pending_orders[order_key].get("inFlightTxHash")):
                    reprocess_tasks.append(task)
                    continue
                if has_unresolved_inflight_nonce:
                    emit_log(
                        json_logs,
                        "warn",
                        "inflight_deferred_by_lower_nonce",
                        f"    [!] Tam hoan RBF in-flight dataId={data_id}, buyer={buyer[:10]}... (nonce={pending_orders[order_key].get('inFlightNonce')}) vi nonce thap hon chua xac nhan.",
                        dataId=data_id,
                        buyer=buyer,
                        inFlightNonce=pending_orders[order_key].get("inFlightNonce"),
                    )
                    skipped_count += 1
                    continue

                saved_inflight_pubkey_hash = str(pending_orders[order_key].get("inFlightPubkeyHash") or "")

                def _build_rbf_tx_fn(_d_id=data_id, _buyer=buyer, _saved_pk=saved_inflight_pubkey_hash):
                    return build_rbf_tx_for_order(
                        registry=registry,
                        registry_abi=registry_abi,
                        seed_keys=vault_store,
                        seed_summary_keys=None,
                        error_selector_map=error_selector_map,
                        data_id=_d_id,
                        buyer=_buyer,
                        saved_inflight_pubkey_hash=_saved_pk,
                        w3=w3,
                    )

                try:
                    rec_status, rec_payload = reconcile_inflight_tx(
                        w3=w3,
                        worker_account=worker_account,
                        private_key=resolved_private_key,
                        order_key=order_key,
                        data_id=data_id,
                        buyer=buyer,
                        checkpoint=checkpoint,
                        checkpoint_file=checkpoint_file,
                        saved_block=saved_block,
                        max_gas_limit=max_gas_limit,
                        max_fee_wei=max_fee_wei,
                        receipt_timeout=receipt_timeout,
                        error_selector_map=error_selector_map,
                        max_rotations_per_hour=max_rotations_per_hour,
                        build_tx_fn=_build_rbf_tx_fn,
                        base_fee_override=latest_base_fee,
                        chain_id=chain_id,
                    )
                except Exception as rec_err:
                    has_unresolved_inflight_nonce = True
                    skipped_count += 1
                    emit_log(
                        json_logs,
                        "warn",
                        "inflight_reconcile_error",
                        f"    [!] Loi Stage-0 reconcile in-flight dataId={data_id}, buyer={buyer[:10]}...: {rec_err}",
                        dataId=data_id,
                        buyer=buyer,
                        error=str(rec_err)[:240],
                    )
                    continue
                if rec_status == "mined_ok":
                    dispatched_count += 1
                    tx_hex_ok = Web3.to_hex(_receipt_field(rec_payload, "transactionHash"))
                    emit_log(
                        json_logs,
                        "info",
                        "inflight_capsule_mined",
                        f"    [+] Giao dich in-flight da xac nhan thanh cong! TxHash: {tx_hex_ok}",
                        dataId=data_id,
                        buyer=buyer,
                        txHash=tx_hex_ok,
                    )
                    continue
                if rec_status == "rbf_cancelled_terminal":
                    term_action, term_reason, term_pk_hash = rec_payload
                    reconciled_term_pk = term_pk_hash or saved_inflight_pubkey_hash
                    if term_action == "already_delivered":
                        dispatched_keys[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(task.get("isEscrow", False)),
                            "pubkeyHash": reconciled_term_pk,
                            "dispatchedAt": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined.pop(order_key, None)
                    elif term_action == "prune":
                        prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                    elif term_action == "quarantine":
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(task.get("isEscrow", False)),
                            "pubkeyHash": reconciled_term_pk,
                            "reason": f"RBF preflight reverted ({term_reason or 'invalid_capsule'}); stuck nonce cancelled",
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                    elif term_action == "requeue":
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            bool(task.get("isEscrow", False)),
                            f"rbf_cancelled_requeued ({term_reason or 'requeue'})",
                            clear_inflight=True,
                        )
                    try:
                        save_checkpoint(checkpoint_file, checkpoint, saved_block)
                    except Exception:
                        pass
                    skipped_count += 1
                    continue
                if rec_status == "mined_revert":
                    if isinstance(rec_payload, tuple) and len(rec_payload) >= 4:
                        rev_rcpt, rev_action, rev_reason, rev_pk_hash = rec_payload[:4]
                    else:
                        rev_rcpt, rev_action, rev_reason = rec_payload
                        rev_pk_hash = saved_inflight_pubkey_hash
                    reconciled_pk_hash = rev_pk_hash or saved_inflight_pubkey_hash
                    tx_hex_rev = Web3.to_hex(_receipt_field(rev_rcpt, "transactionHash"))
                    if rev_action == "already_delivered":
                        dispatched_keys[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(task.get("isEscrow", False)),
                            "pubkeyHash": reconciled_pk_hash,
                            "dispatchedAt": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined.pop(order_key, None)
                    elif rev_action == "prune":
                        prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                    elif rev_action == "quarantine":
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(task.get("isEscrow", False)),
                            "pubkeyHash": reconciled_pk_hash,
                            "reason": f"In-flight tx reverted ({rev_reason or 'invalid_capsule'}, tx={tx_hex_rev})",
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                    else:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            bool(task.get("isEscrow", False)),
                            f"inflight_mined_revert ({rev_reason or 'race'}): tx={tx_hex_rev}",
                            clear_inflight=True,
                        )
                    try:
                        save_checkpoint(checkpoint_file, checkpoint, saved_block)
                    except Exception:
                        pass
                    skipped_count += 1
                    continue
                if rec_status in ("waiting", "waiting_fee_cap", "waiting_gas_cap", "timeout_pending"):
                    has_unresolved_inflight_nonce = True
                    emit_log(
                        json_logs,
                        "warn",
                        f"inflight_{rec_status}",
                        f"    [!] Giu nguyen giao dich in-flight dataId={data_id}, buyer={buyer[:10]}... ({rec_status}: {rec_payload})",
                        dataId=data_id,
                        buyer=buyer,
                        status=rec_status,
                        detail=str(rec_payload)[:200],
                    )
                    skipped_count += 1
                    continue
                # rec_status == "cleared_reprocess": evaluate in Stage 1
                reprocess_tasks.append(task)

            stage1_tasks = reprocess_tasks + regular_tasks
            next_nonce = w3.eth.get_transaction_count(worker_account, "pending") if not interrupted_mid_cycle else 0

            for task in stage1_tasks:
                if stop_event.is_set():
                    interrupted_mid_cycle = True
                    break
                order_key = task["orderKey"]
                data_id = task["dataId"]
                buyer = task["buyer"]

                # U-04: Never broadcast N+1 transactions while an earlier inFlightNonce remains unresolved;
                # persist confirmed orders to pendingOrders at 0 gas so no order is lost across restarts.
                if has_unresolved_inflight_nonce:
                    if (task.get("confirmedOrder") or order_key in pending_orders) and order_key not in quarantined:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            bool(task.get("isEscrow", False)),
                            "deferred_unresolved_inflight_nonce",
                            clear_inflight=False,
                        )
                    skipped_count += 1
                    continue

                if data_id not in vault_store:
                    has_tracked_state = (
                        task["confirmedOrder"]
                        or order_key in pending_orders
                        or order_key in dispatched_keys
                        or order_key in quarantined
                    )
                    if has_tracked_state:
                        # L3-02 / L3-F2: Persist ONLY genuinely active, unfulfilled, worker-authorized
                        # confirmed orders whose dataset AES key is not yet in seed_keys so hot-reloading
                        # seed_vault_file delivers them even after >5 blocks elapse, while pruning revoked,
                        # opted-out sovereign, refunded, expired, OR already-fulfilled sovereign-donor orders
                        # (including stale dispatched_keys / quarantined entries when the key is absent).
                        keep_missing_key = True
                        mk_is_escrow = bool(task["isEscrow"])
                        mk_should_prune_all = False
                        try:
                            di = registry.functions.getGenomicData(data_id).call()
                            df = unpack_abi_outputs(registry_abi, "getGenomicData", di)
                            st_val = int(df.get("status", di[9]))
                            mk_owner = Web3.to_checksum_address(df.get("currentOwner", di[2]))
                            if st_val == 2:
                                keep_missing_key = False
                                mk_should_prune_all = True
                            else:
                                # Skip/prune sovereign opted-out or unauthorized datasets when key is absent
                                if worker_account.lower() != mk_owner.lower():
                                    mk_explicit = bool(
                                        registry.functions.isAuthorizedWorker(data_id, worker_account).call()
                                    )
                                    if not mk_explicit:
                                        mk_opted_out = bool(registry.functions.dispatcherDisabled(data_id).call())
                                        mk_is_global = bool(
                                            global_dispatcher
                                            and worker_account.lower() == global_dispatcher.lower()
                                        )
                                        if mk_opted_out or not mk_is_global:
                                            keep_missing_key = False
                                            mk_should_prune_all = True

                                if keep_missing_key:
                                    latest_ts_mk = latest_chain_ts
                                    dep_mk_raw = registry.functions.escrowDeposits(data_id, buyer).call()
                                    dep_mk = unpack_abi_outputs(registry_abi, "escrowDeposits", dep_mk_raw)
                                    mk_amt = int(dep_mk["amount"])
                                    mk_rel = bool(dep_mk["released"])
                                    mk_ref = bool(dep_mk["refunded"])
                                    mk_deliv = bool(dep_mk["capsuleDelivered"])
                                    mk_pending_escrow = mk_amt > 0 and (not mk_rel) and (not mk_ref)
                                    if mk_pending_escrow:
                                        mk_is_escrow = True
                                        # For an active escrow, dep_mk["capsuleDelivered"] is the sole authoritative
                                        # per-escrow delivery flag (never let a prior grant's buyerCapsules drop a new escrow).
                                        mk_lock_dl = 0
                                        if hasattr(registry.functions, "getEscrowLockDeadline"):
                                            try:
                                                mk_lock_dl = int(
                                                    registry.functions.getEscrowLockDeadline(data_id, buyer).call()
                                                )
                                            except Exception:
                                                mk_lock_dl = 0
                                        if mk_lock_dl <= 0:
                                            mk_lock_dl = int(dep_mk["depositTime"]) + int(dep_mk["disputeWindow"])
                                        if mk_deliv or latest_ts_mk >= mk_lock_dl:
                                            keep_missing_key = False
                                            mk_should_prune_all = True
                                    else:
                                        grant_mk_raw = registry.functions.accessGrants(data_id, buyer).call()
                                        grant_mk = unpack_abi_outputs(registry_abi, "accessGrants", grant_mk_raw)
                                        g_granted = bool(
                                            grant_mk.get("isGranted", grant_mk_raw[0] if len(grant_mk_raw) > 0 else False)
                                        )
                                        g_exp = int(
                                            grant_mk.get("expiresAt", grant_mk_raw[2] if len(grant_mk_raw) > 2 else 0)
                                        )
                                        mk_already_delivered = mk_deliv or (order_key in latest_delivered_pos)
                                        if not mk_already_delivered and st_val == 0 and g_granted and g_exp > latest_ts_mk:
                                            try:
                                                mk_existing_cap = str(
                                                    registry.functions.buyerCapsules(data_id, buyer).call(
                                                        {"from": worker_account}
                                                    )
                                                    or ""
                                                ).strip()
                                                if mk_existing_cap:
                                                    mk_already_delivered = True
                                            except Exception:
                                                pass
                                        if (not g_granted) or (g_exp <= latest_ts_mk) or mk_already_delivered:
                                            keep_missing_key = False
                                            mk_should_prune_all = True
                        except Exception as mk_err:
                            if decode_custom_error(mk_err, error_selector_map) == "DataNotFound":
                                keep_missing_key = False
                                mk_should_prune_all = True
                        if mk_should_prune_all:
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                        elif keep_missing_key and task["confirmedOrder"] and order_key not in dispatched_keys and order_key not in quarantined:
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                mk_is_escrow,
                                "missing_seed_key",
                            )
                    skipped_count += 1
                    continue

                try:
                    # Inspect dataset status & current NFT owner
                    try:
                        data_item = registry.functions.getGenomicData(data_id).call()
                        data_fields = unpack_abi_outputs(registry_abi, "getGenomicData", data_item)
                        dataset_owner = Web3.to_checksum_address(data_fields.get("currentOwner", data_item[2]))
                        data_status = int(data_fields.get("status", data_item[9]))
                    except Exception as gd_err:
                        if decode_custom_error(gd_err, error_selector_map) == "DataNotFound":
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                        elif task["confirmedOrder"] and order_key not in quarantined:
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                task["isEscrow"],
                                redact_sensitive_url_text(f"getGenomicData_rpc_error: {gd_err}"),
                            )
                        skipped_count += 1
                        continue

                    if data_status != 0:
                        emit_log(
                            json_logs,
                            "info",
                            "dataset_inactive",
                            f"    [-] Bo qua dataId={data_id}, buyer={buyer[:10]}... (Dataset khong Active: status={data_status})",
                            dataId=data_id,
                            buyer=buyer,
                            status=data_status,
                        )
                        if data_status == 2:
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                        else:
                            # Paused (status == 1): persist genuine pending/active orders into pendingOrders
                            # so they are NEVER silently dropped once >5 blocks elapse before unpause!
                            keep_paused_order = False
                            paused_is_escrow = bool(task["isEscrow"])
                            needs_new_paused_escrow = False
                            try:
                                latest_ts_paused = latest_chain_ts
                                dep_p_raw = registry.functions.escrowDeposits(data_id, buyer).call()
                                dep_p = unpack_abi_outputs(registry_abi, "escrowDeposits", dep_p_raw)
                                p_amt = int(dep_p["amount"])
                                p_rel = bool(dep_p["released"])
                                p_ref = bool(dep_p["refunded"])
                                p_deliv = bool(dep_p["capsuleDelivered"])
                                p_pending = p_amt > 0 and (not p_rel) and (not p_ref)
                                if p_pending:
                                    paused_is_escrow = True
                                    if not p_deliv and latest_ts_paused >= int(dep_p["depositTime"]) + int(dep_p["disputeWindow"]):
                                        keep_paused_order = False
                                    else:
                                        keep_paused_order = True
                                        needs_new_paused_escrow = not p_deliv
                                else:
                                    grant_raw = registry.functions.accessGrants(data_id, buyer).call()
                                    grant_f = unpack_abi_outputs(registry_abi, "accessGrants", grant_raw)
                                    g_granted = bool(grant_f.get("isGranted", grant_raw[0] if len(grant_raw) > 0 else False))
                                    g_exp = int(grant_f.get("expiresAt", grant_raw[2] if len(grant_raw) > 2 else 0))
                                    keep_paused_order = g_granted and g_exp > latest_ts_paused
                            except Exception:
                                keep_paused_order = bool(task["confirmedOrder"])
                                needs_new_paused_escrow = bool(task["isEscrow"])

                            if keep_paused_order:
                                # Always track an unfulfilled paused escrow (capsuleDelivered=False) even if
                                # dispatched_keys holds a prior completed purchase under the same pubkey!
                                paused_same_key_st = (
                                    "not_delivered"
                                    if needs_new_paused_escrow
                                    else check_delivered_same_key_status(w3, registry, dispatched_keys, order_key, buyer)
                                )
                                if order_key not in quarantined and (needs_new_paused_escrow or paused_same_key_st == "not_delivered"):
                                    mark_pending_order(
                                        pending_orders,
                                        order_key,
                                        data_id,
                                        buyer,
                                        paused_is_escrow,
                                        f"dataset_paused_status_{data_status}",
                                    )
                                elif paused_same_key_st == "rpc_error":
                                    emit_log(
                                        json_logs,
                                        "warn",
                                        "pubkey_check_rpc_error",
                                        f"    [WARN] Loi RPC tam thoi khi kiem tra pubkey paused dataId={data_id}, buyer={buyer[:10]}... (bo qua chu ky nay)",
                                        dataId=data_id,
                                        buyer=buyer,
                                    )
                            else:
                                prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                        skipped_count += 1
                        continue

                    # Reuse single cycle-start latest_chain_ts (0 redundant get_block('latest') RPCs per order)

                    # Inspect authoritative on-chain escrow & access grant state (ABI field-name unpacked)
                    dep_raw = registry.functions.escrowDeposits(data_id, buyer).call()
                    dep_fields = unpack_abi_outputs(registry_abi, "escrowDeposits", dep_raw)
                    escrow_amount = int(dep_fields["amount"])
                    escrow_deposit_time = int(dep_fields["depositTime"])
                    escrow_dispute_window = int(dep_fields["disputeWindow"])
                    escrow_released = bool(dep_fields["released"])
                    escrow_refunded = bool(dep_fields["refunded"])
                    escrow_delivered = bool(dep_fields["capsuleDelivered"])
                    is_pending_escrow = escrow_amount > 0 and (not escrow_released) and (not escrow_refunded)

                    has_active_grant = bool(registry.functions.hasActiveAccess(data_id, buyer).call())

                    if is_pending_escrow:
                        if registry.functions.escrowDisputed(data_id, buyer).call():
                            emit_log(
                                json_logs,
                                "info",
                                "escrow_disputed",
                                f"    [-] Bo qua dataId={data_id}, buyer={buyer[:10]}... (Escrow dang tranh chap -> luu pendingOrders)",
                                dataId=data_id,
                                buyer=buyer,
                            )
                            if order_key not in quarantined:
                                mark_pending_order(
                                    pending_orders,
                                    order_key,
                                    data_id,
                                    buyer,
                                    True,
                                    "escrow_disputed",
                                )
                            skipped_count += 1
                            continue
                        if not escrow_delivered:
                            if latest_chain_ts >= escrow_deposit_time + escrow_dispute_window:
                                emit_log(
                                    json_logs,
                                    "info",
                                    "escrow_expired",
                                    f"    [-] Bo qua dataId={data_id}, buyer={buyer[:10]}... (Escrow da qua han disputeWindow)",
                                    dataId=data_id,
                                    buyer=buyer,
                                )
                                prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                                skipped_count += 1
                                continue
                        else:
                            lock_dl = int(registry.functions.getEscrowLockDeadline(data_id, buyer).call())
                            if lock_dl > 0 and latest_chain_ts >= lock_dl:
                                if not has_active_grant:
                                    prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                                else:
                                    rot_same_key_st = check_delivered_same_key_status(
                                        w3, registry, dispatched_keys, order_key, buyer
                                    )
                                    if rot_same_key_st == "not_delivered":
                                        mark_pending_order(
                                            pending_orders,
                                            order_key,
                                            data_id,
                                            buyer,
                                            True,
                                            "awaiting_escrow_release_for_rotation",
                                        )
                                    elif rot_same_key_st == "rpc_error":
                                        emit_log(
                                            json_logs,
                                            "warn",
                                            "pubkey_check_rpc_error",
                                            f"    [WARN] Loi RPC tam thoi khi kiem tra pubkey post-lock dataId={data_id}, buyer={buyer[:10]}...",
                                            dataId=data_id,
                                            buyer=buyer,
                                        )
                                skipped_count += 1
                                continue
                    else:
                        if not has_active_grant:
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                            skipped_count += 1
                            continue

                    # Promote cold-start key-rotation candidates to confirmedOrder once active escrow/grant
                    # is verified on-chain so any subsequent transient RPC error persists to pendingOrders.
                    task["confirmedOrder"] = True
                    task["isEscrow"] = bool(task["isEscrow"] or is_pending_escrow)

                    # Respect per-dataset global dispatcher opt-out (C-04) & verify worker authority cleanly (0 gas)
                    if worker_account.lower() != dataset_owner.lower():
                        explicit_worker = bool(registry.functions.isAuthorizedWorker(data_id, worker_account).call())
                        if not explicit_worker:
                            opted_out = bool(registry.functions.dispatcherDisabled(data_id).call())
                            is_global_dispatcher = bool(
                                global_dispatcher and worker_account.lower() == global_dispatcher.lower()
                            )
                            if opted_out or not is_global_dispatcher:
                                reason_msg = (
                                    "Chu so huu da tat quyen global dispatcher - 0 gas"
                                    if opted_out
                                    else "Worker chua duoc uy quyen cho bo du lieu nay - 0 gas"
                                )
                                emit_log(
                                    json_logs,
                                    "info",
                                    "worker_unauthorized",
                                    f"    [-] Bo qua dataId={data_id}, buyer={buyer[:10]}... ({reason_msg})",
                                    dataId=data_id,
                                    buyer=buyer,
                                    optedOut=opted_out,
                                )
                                # F58: Evict opted_out orders cleanly from pendingOrders once fulfilled or non-escrow,
                                # while preserving unfulfilled opted-out escrows (capsuleDelivered=False, L3-04 R18-06q)
                                # so temporary opt-out toggles during an active escrow still deliver if re-enabled.
                                if opted_out:
                                    if is_pending_escrow and not escrow_delivered and order_key not in quarantined:
                                        mark_pending_order(
                                            pending_orders,
                                            order_key,
                                            data_id,
                                            buyer,
                                            True,
                                            "opted_out",
                                        )
                                    else:
                                        pending_orders.pop(order_key, None)
                                else:
                                    unauth_same_key_st = (
                                        "not_delivered"
                                        if (is_pending_escrow and not escrow_delivered)
                                        else check_delivered_same_key_status(
                                            w3, registry, dispatched_keys, order_key, buyer
                                        )
                                    )
                                    if order_key not in quarantined and (
                                        (is_pending_escrow and not escrow_delivered)
                                        or unauth_same_key_st == "not_delivered"
                                    ):
                                        mark_pending_order(
                                            pending_orders,
                                            order_key,
                                            data_id,
                                            buyer,
                                            is_pending_escrow,
                                            "worker_not_authorized",
                                        )
                                    elif unauth_same_key_st == "delivered":
                                        pending_orders.pop(order_key, None)
                                skipped_count += 1
                                continue

                    # Fetch buyer public key & compute hash safely (R2-C1: never crash on non-UTF-8 0xff pubkeys)
                    try:
                        buyer_pubkey = fetch_researcher_pubkey_safe(w3, registry, buyer)
                    except (UnicodeDecodeError, InvalidUtf8PubkeyError) as pk_err:
                        bad_pk_hash = _extract_invalid_utf8_pubkey_hash(pk_err)
                        q_entry_bad = quarantined.get(order_key)
                        if q_entry_bad and q_entry_bad.get("pubkeyHash") == bad_pk_hash:
                            emit_log(
                                json_logs,
                                "info",
                                "quarantined_skipped",
                                f"    [-] Bo qua don cach ly (invalid_utf8_pubkey) dataId={data_id}, buyer={buyer[:10]}...",
                                dataId=data_id,
                                buyer=buyer,
                                reason="invalid_utf8_pubkey",
                            )
                            skipped_count += 1
                            continue
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                            "pubkeyHash": bad_pk_hash,
                            "reason": f"invalid_utf8_pubkey: {pk_err}"[:240],
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "invalid_utf8_pubkey_quarantined",
                            f"    [QUARANTINE] Public key khong hop le (non-UTF-8) cho dataId={data_id}, buyer={buyer[:10]}... -> cach ly (0 gas): {pk_err}",
                            dataId=data_id,
                            buyer=buyer,
                            pubkeyHash=bad_pk_hash,
                            error=str(pk_err)[:240],
                        )
                        continue
                    if not buyer_pubkey or len(buyer_pubkey.strip()) == 0:
                        emit_log(
                            json_logs,
                            "info",
                            "missing_pubkey",
                            f"    [!] Buyer {buyer} chua dang ky Public Key tren chain -> luu vao pendingOrders.",
                            dataId=data_id,
                            buyer=buyer,
                        )
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            "missing_pubkey",
                        )
                        skipped_count += 1
                        continue

                    pubkey_hash = compute_pubkey_hash(buyer_pubkey)

                    # Quarantine check: skip if same poison-pill pubkey; auto-unquarantine if buyer updated their key
                    q_entry = quarantined.get(order_key)
                    if q_entry:
                        if q_entry.get("pubkeyHash") == pubkey_hash:
                            emit_log(
                                json_logs,
                                "info",
                                "quarantined_skipped",
                                f"    [-] Bo qua don cach ly (quarantined) dataId={data_id}, buyer={buyer[:10]}... "
                                f"(reason={q_entry.get('reason', 'invalid key/capsule')})",
                                dataId=data_id,
                                buyer=buyer,
                                reason=q_entry.get("reason", "invalid key/capsule"),
                            )
                            skipped_count += 1
                            continue
                        emit_log(
                            json_logs,
                            "info",
                            "unquarantined_new_pubkey",
                            f"    [+] Buyer {buyer[:10]}... da cap nhat Public Key moi -> go cach ly va thu lai!",
                            dataId=data_id,
                            buyer=buyer,
                        )
                        quarantined.pop(order_key, None)

                    # Check whether capsule already exists for this exact public key (prevent false cold-start rotation)
                    existing_capsule = ""
                    try:
                        existing_capsule = registry.functions.buyerCapsules(data_id, buyer).call({"from": worker_account})
                    except Exception:
                        existing_capsule = ""

                    prev_disp = dispatched_keys.get(order_key)
                    is_key_rotation = False
                    # Never let a stale buyerCapsules entry from an earlier expired grant skip delivery
                    # for a brand-new unfulfilled escrow (is_pending_escrow and not escrow_delivered).
                    if existing_capsule and len(existing_capsule) > 0 and not (is_pending_escrow and not escrow_delivered):
                        if prev_disp and prev_disp.get("pubkeyHash") == pubkey_hash:
                            pending_orders.pop(order_key, None)
                            skipped_count += 1
                            continue
                        if not prev_disp:
                            reg_pos = latest_key_reg_pos.get(buyer.lower())
                            deliv_pos = latest_delivered_pos.get(order_key)
                            # If ResearcherKeyRegistered occurred in this window and no CapsuleDelivered followed
                            # (either deliv_pos is None from an earlier block < start_block, or reg_pos > deliv_pos),
                            # treat as candidate key rotation; if buyer re-registered identical key, estimate_gas
                            # catches CapsuleAlreadyDelivered at 0 gas and persists dispatched_keys.
                            rotated_after_delivery = bool(reg_pos and (deliv_pos is None or reg_pos > deliv_pos))
                            if not rotated_after_delivery:
                                dispatched_keys[order_key] = {
                                    "dataId": data_id,
                                    "buyer": buyer,
                                    "isEscrow": is_pending_escrow,
                                    "pubkeyHash": pubkey_hash,
                                    "dispatchedAt": int(time.time()),
                                }
                                pending_orders.pop(order_key, None)
                                skipped_count += 1
                                continue
                        is_key_rotation = True
                        rot_allowed, rot_count = check_and_record_rotation_rate_limit(
                            rotation_history, buyer, max_rotations_per_hour, record=False
                        )
                        if not rot_allowed:
                            rotation_rate_limited_count += 1
                            skipped_count += 1
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                is_pending_escrow,
                                f"rotation_rate_limited ({rot_count}/{max_rotations_per_hour} per hour)",
                            )
                            emit_log(
                                json_logs,
                                "warn",
                                "rotation_rate_limited",
                                f"    [THROTTLE] Buyer {buyer[:10]}... vuot gioi han xoay khoa ({rot_count}/{max_rotations_per_hour}/h) -> tam giu pendingOrders (0 gas).",
                                dataId=data_id,
                                buyer=buyer,
                                count=rot_count,
                                limit=max_rotations_per_hour,
                            )
                            continue
                        emit_log(
                            json_logs,
                            "info",
                            "key_rotation_detected",
                            f"    [+] Phat hien xoay khoa RSA cho dataId={data_id}, buyer={buyer[:10]}... -> dong goi lai capsule!",
                            dataId=data_id,
                            buyer=buyer,
                        )

                    # F-02: Respect exponential backoff timestamp when waiting for Gateway `safe` finality catch-up
                    # (clamped against NTP clock step-back / corrupt far-future checkpoint timestamps)
                    existing_pending_rec = pending_orders.get(order_key)
                    if isinstance(existing_pending_rec, dict):
                        retry_after_ts = _parse_optional_int(existing_pending_rec.get("nextRetryAfter"), min_value=1)
                        if retry_after_ts is not None:
                            now_check_ts = time.time()
                            max_backoff_cap = max(60.0, gateway_finality_backoff_sec * 16.0)
                            effective_retry_after = min(float(retry_after_ts), now_check_ts + max_backoff_cap)
                            if now_check_ts < effective_retry_after:
                                skipped_count += 1
                                continue

                    # DISP-01 & DISP-02: Unwrap DEK(s) on-demand into zeroable buffers, stream-verify full-file
                    # SHA-256 + AES-GCM/GNC2 decryption for BOTH raw and summary BEFORE wrapping or sending TX!
                    try:
                        with vault_store.checkout_ephemeral_keys(data_id) as (raw_dek_buf, sum_dek_buf):
                            if verify_ipfs_artifacts:
                                verify_dataset_artifacts_before_delivery(
                                    registry=registry,
                                    registry_abi=registry_abi,
                                    data_id=data_id,
                                    data_fields=data_fields,
                                    data_item=data_item,
                                    raw_dek_buf=raw_dek_buf,
                                    summary_dek_buf=sum_dek_buf,
                                    chain_id=chain_id,
                                    registry_address=registry_address,
                                    ipfs_gateway_url=ipfs_gateway_url,
                                    siwe_domain=siwe_domain,
                                    kubo_rpc_url=kubo_rpc_url,
                                    private_key=resolved_private_key,
                                )
                                if isinstance(existing_pending_rec, dict):
                                    for _fin_k in ("gatewayFinalityRetries", "gatewayFinalityFirstAt", "nextRetryAfter"):
                                        existing_pending_rec.pop(_fin_k, None)
                            capsule_json = package_rsa_capsule(
                                raw_dek_buf,
                                buyer_pubkey,
                                buyer,
                                dataset_owner,
                                summary_key_hex=sum_dek_buf,
                            )
                    except ArtifactVerificationError as art_err:
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                            "pubkeyHash": pubkey_hash,
                            "reason": f"artifact_verification_failed: {art_err}"[:240],
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                        emit_log(
                            json_logs,
                            "error",
                            "artifact_verification_halted",
                            f"    [HALT] Dung giao capsule dataId={data_id}, buyer={buyer[:10]}... (0 gas, KHONG goi storeTransformedCapsule): {art_err}",
                            dataId=data_id,
                            buyer=buyer,
                            error=str(art_err)[:240],
                        )
                        continue
                    except urllib.error.HTTPError as http_err:
                        http_code = int(getattr(http_err, "code", 0) or 0)
                        if http_code in (401, 403, 404):
                            still_open, latest_state = _check_order_still_open_at_latest(
                                registry, registry_abi, data_id, buyer, worker_account
                            )
                            if latest_state == "already_delivered":
                                pending_orders.pop(order_key, None)
                                skipped_count += 1
                                continue
                            now_fin_ts = int(time.time())
                            prev_p = pending_orders.get(order_key) if isinstance(pending_orders.get(order_key), dict) else {}
                            prev_fin_retries = _parse_optional_int(prev_p.get("gatewayFinalityRetries"), min_value=0) or 0
                            first_fin_at = _parse_optional_int(prev_p.get("gatewayFinalityFirstAt"), min_value=1) or now_fin_ts
                            fin_age_sec = max(0, now_fin_ts - first_fin_at)
                            next_fin_retries = prev_fin_retries + 1
                            within_budget = (
                                still_open
                                and next_fin_retries <= gateway_finality_max_retries
                                and fin_age_sec <= gateway_finality_window_sec
                            )
                            if within_budget:
                                backoff_delay = (
                                    int(min(60.0, gateway_finality_backoff_sec * (2 ** min(prev_fin_retries, 4))))
                                    if gateway_finality_backoff_sec > 0
                                    else 0
                                )
                                deferred_entry = mark_pending_order(
                                    pending_orders,
                                    order_key,
                                    data_id,
                                    buyer,
                                    is_pending_escrow,
                                    redact_sensitive_url_text(
                                        f"gateway_finality_lag_http_{http_code} ({next_fin_retries}/{gateway_finality_max_retries}, state={latest_state}): {http_err}"
                                    ),
                                    preserve_finality=True,
                                )
                                deferred_entry["gatewayFinalityRetries"] = next_fin_retries
                                deferred_entry["gatewayFinalityFirstAt"] = first_fin_at
                                if backoff_delay > 0:
                                    deferred_entry["nextRetryAfter"] = now_fin_ts + backoff_delay
                                else:
                                    deferred_entry.pop("nextRetryAfter", None)
                                skipped_count += 1
                                emit_log(
                                    json_logs,
                                    "warn",
                                    "gateway_finality_lag_deferred",
                                    f"    [FINALITY-WAIT] Gateway HTTP {http_code} khi don van mo o latest ({latest_state}, thu {next_fin_retries}/{gateway_finality_max_retries}) -> luu pendingOrders (0 gas).",
                                    dataId=data_id,
                                    buyer=buyer,
                                    statusCode=http_code,
                                    retry=next_fin_retries,
                                    maxRetries=gateway_finality_max_retries,
                                )
                                continue
                            quarantine_prefix = (
                                f"gateway_finality_budget_exhausted_http_{http_code}"
                                if still_open
                                else f"gateway_artifact_access_denied_http_{http_code}"
                            )
                            quarantined[order_key] = {
                                "dataId": data_id,
                                "buyer": buyer,
                                "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                                "pubkeyHash": pubkey_hash,
                                "reason": f"{quarantine_prefix} ({latest_state}): {redact_sensitive_url_text(http_err)}"[:240],
                                "timestamp": now_fin_ts,
                            }
                            pending_orders.pop(order_key, None)
                            quarantined_count += 1
                            emit_log(
                                json_logs,
                                "error",
                                "gateway_artifact_access_denied",
                                f"    [HALT] Gateway tu choi doc artifact HTTP {http_code} ({quarantine_prefix}, {latest_state}) cho dataId={data_id}, buyer={buyer[:10]}... (0 gas).",
                                dataId=data_id,
                                buyer=buyer,
                                statusCode=http_code,
                                state=latest_state,
                            )
                            continue
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            redact_sensitive_url_text(f"ipfs_artifact_fetch_transient: {http_err}"),
                        )
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "ipfs_artifact_fetch_transient",
                            f"    [!] Loi tam thoi khi tai artifact IPFS dataId={data_id}, buyer={buyer[:10]}... -> luu pendingOrders (0 gas): {redact_sensitive_url_text(http_err)}",
                            dataId=data_id,
                            buyer=buyer,
                        )
                        continue
                    except (ArtifactMetadataUnavailableError, urllib.error.URLError, TimeoutError, ConnectionError, OSError) as net_err:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            redact_sensitive_url_text(f"ipfs_artifact_network_error: {net_err}"),
                        )
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "ipfs_artifact_network_error",
                            f"    [!] Loi ket noi IPFS/Gateway khi xac minh artifact dataId={data_id}, buyer={buyer[:10]}... -> luu pendingOrders (0 gas): {redact_sensitive_url_text(net_err)}",
                            dataId=data_id,
                            buyer=buyer,
                        )
                        continue
                    except Exception as wrap_err:
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                            "pubkeyHash": pubkey_hash,
                            "reason": str(wrap_err)[:240],
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "capsule_wrap_quarantined",
                            f"    [QUARANTINE] Tu choi dong goi dataId={data_id}, buyer={buyer[:10]}... (0 gas): {wrap_err}",
                            dataId=data_id,
                            buyer=buyer,
                            error=str(wrap_err)[:240],
                        )
                        continue

                    # Read-only on-chain capsule format check BEFORE estimate_gas / sending
                    if nft is not None and hasattr(nft.functions, "validateCapsule"):
                        try:
                            is_valid_cap = bool(nft.functions.validateCapsule(capsule_json).call())
                        except Exception as val_err:
                            if _is_contract_revert_error(val_err, error_selector_map):
                                is_valid_cap = False
                                emit_log(
                                    json_logs,
                                    "warn",
                                    "validate_capsule_reverted",
                                    f"    [!] validateCapsule bi revert cho dataId={data_id}: {val_err}",
                                    dataId=data_id,
                                    buyer=buyer,
                                    error=str(val_err)[:240],
                                )
                            else:
                                mark_pending_order(
                                    pending_orders,
                                    order_key,
                                    data_id,
                                    buyer,
                                    is_pending_escrow,
                                    redact_sensitive_url_text(f"validateCapsule_rpc_error: {val_err}"),
                                )
                                skipped_count += 1
                                emit_log(
                                    json_logs,
                                    "warn",
                                    "validate_capsule_rpc_error",
                                    f"    [!] Loi RPC tam thoi khi goi validateCapsule cho dataId={data_id}, "
                                    f"buyer={buyer[:10]}... -> luu pendingOrders (KHONG cach ly): {val_err}",
                                    dataId=data_id,
                                    buyer=buyer,
                                    error=str(val_err)[:240],
                                )
                                continue
                        if not is_valid_cap:
                            quarantined[order_key] = {
                                "dataId": data_id,
                                "buyer": buyer,
                                "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                                "pubkeyHash": pubkey_hash,
                                "reason": "GenomicNFT.validateCapsule() returned false",
                                "timestamp": int(time.time()),
                            }
                            pending_orders.pop(order_key, None)
                            quarantined_count += 1
                            emit_log(
                                json_logs,
                                "warn",
                                "validate_capsule_quarantined",
                                f"    [QUARANTINE] Capsule khong dat validateCapsule() cho dataId={data_id}, "
                                f"buyer={buyer[:10]}... (0 gas).",
                                dataId=data_id,
                                buyer=buyer,
                            )
                            continue

                    # Mandatory dry-run estimate_gas preflight: decode 4-byte custom error selectors!
                    tx_fn = registry.functions.storeTransformedCapsule(data_id, buyer, capsule_json)
                    try:
                        estimated_gas = tx_fn.estimate_gas({"from": worker_account})
                    except Exception as est_err:
                        err_str = redact_sensitive_url_text(est_err)
                        est_action, decoded_err = classify_store_capsule_error(
                            est_err, error_selector_map, quarantine_unknown_revert=False
                        )
                        if est_action == "already_delivered":
                            dispatched_keys[order_key] = {
                                "dataId": data_id,
                                "buyer": buyer,
                                "isEscrow": is_pending_escrow,
                                "pubkeyHash": pubkey_hash,
                                "dispatchedAt": int(time.time()),
                            }
                            pending_orders.pop(order_key, None)
                            quarantined.pop(order_key, None)
                            skipped_count += 1
                            emit_log(
                                json_logs,
                                "info",
                                "already_delivered",
                                f"    [-] Bo qua dataId={data_id}, buyer={buyer[:10]}... "
                                "(CapsuleAlreadyDelivered cho cung Public Key - 0 gas)",
                                dataId=data_id,
                                buyer=buyer,
                            )
                            continue
                        if est_action == "prune":
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                            skipped_count += 1
                            emit_log(
                                json_logs,
                                "info",
                                "order_pruned",
                                f"    [-] Don hang da het han/khong con hieu luc ({decoded_err or 'expired'}) cho "
                                f"dataId={data_id}, buyer={buyer[:10]}... -> don sach checkpoint (0 gas)",
                                dataId=data_id,
                                buyer=buyer,
                                reason=decoded_err or "expired",
                            )
                            continue
                        if est_action == "transient":
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                is_pending_escrow,
                                f"estimate_gas_transient ({decoded_err or 'rpc_error'}): {err_str[:160]}",
                            )
                            skipped_count += 1
                            emit_log(
                                json_logs,
                                "warn",
                                "estimate_gas_transient",
                                f"    [!] Tam bo qua dataId={data_id}, buyer={buyer[:10]}... "
                                f"(luu pendingOrders, khong cach ly - {decoded_err or 'loi tam thoi/quyen worker'}): {err_str[:160]}",
                                dataId=data_id,
                                buyer=buyer,
                                reason=decoded_err or "rpc_error",
                                error=err_str[:160],
                            )
                            continue
                        quarantined[order_key] = {
                            "dataId": data_id,
                            "buyer": buyer,
                            "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                            "pubkeyHash": pubkey_hash,
                            "reason": f"estimate_gas reverted ({decoded_err or 'unknown'}): {err_str[:180]}",
                            "timestamp": int(time.time()),
                        }
                        pending_orders.pop(order_key, None)
                        quarantined_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "estimate_gas_quarantined",
                            f"    [QUARANTINE] Preflight estimate_gas bi revert ({decoded_err or 'revert'}) cho "
                            f"dataId={data_id}, buyer={buyer[:10]}... -> KHONG gui giao dich (0 gas): {err_str[:160]}",
                            dataId=data_id,
                            buyer=buyer,
                            reason=decoded_err or "revert",
                            error=err_str[:160],
                        )
                        continue

                    # M-09: Enforce hard --max-gas-limit ceiling (never clamp below estimated_gas; refuse at 0 gas)
                    gas_ok, gas_limit, gas_msg = check_gas_limit_ceiling(estimated_gas, max_gas_limit)
                    if not gas_ok:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            gas_msg,
                        )
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "gas_limit_exceeded",
                            f"    [!] Tu choi gui giao dich dataId={data_id}, buyer={buyer[:10]}... (0 gas): {gas_msg}",
                            dataId=data_id,
                            buyer=buyer,
                            estimatedGas=int(estimated_gas),
                            maxGasLimit=int(max_gas_limit),
                        )
                        continue

                    fee_params = build_fee_params(
                        w3, bump_factor=1.0, base_fee_override=latest_base_fee, max_fee_wei=max_fee_wei
                    )
                    fee_ok, fee_msg = validate_fee_params_ceiling(fee_params, max_fee_wei)
                    if not fee_ok:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            fee_msg,
                        )
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "fee_cap_exceeded",
                            f"    [!] Tu choi gui giao dich dataId={data_id}, buyer={buyer[:10]}... (0 gas): {fee_msg}",
                            dataId=data_id,
                            buyer=buyer,
                            maxFeeGwei=max_fee_gwei,
                        )
                        continue

                    # DISP-02: Enforce cumulative gas budget ceiling across the daemon lifetime
                    tx_fee_per_gas_wei = int(
                        fee_params.get("maxFeePerGas") or fee_params.get("gasPrice") or 0
                    )
                    projected_tx_wei = int(gas_limit) * max(0, tx_fee_per_gas_wei)
                    spent_gas_wei = int(checkpoint.get("cumulativeGasWeiSpent", 0) or 0)
                    if max_cumulative_gas_wei > 0 and (spent_gas_wei + projected_tx_wei) > max_cumulative_gas_wei:
                        budget_msg = (
                            f"cumulative_gas_budget_exceeded: spent={spent_gas_wei} + projected={projected_tx_wei} "
                            f"> budget={max_cumulative_gas_wei} wei ({max_cumulative_gas_eth} ETH)"
                        )
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            budget_msg,
                        )
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "error",
                            "cumulative_gas_budget_exceeded",
                            f"    [HALT] Vuot ngan sach gas tich luy cho dataId={data_id}, buyer={buyer[:10]}... (0 gas): {budget_msg}",
                            dataId=data_id,
                            buyer=buyer,
                            spentWei=spent_gas_wei,
                            projectedWei=projected_tx_wei,
                            budgetWei=max_cumulative_gas_wei,
                        )
                        continue

                    # Bidirectional nonce reconciliation against pending pool before signing/sending
                    next_nonce = w3.eth.get_transaction_count(worker_account, "pending")

                    emit_log(
                        json_logs,
                        "info",
                        "sending_capsule_tx",
                        f"    [+] Worker {worker_account[:10]}... dang ghi RSA-OAEP capsule cho dataId={data_id}, "
                        f"buyer={buyer[:10]}... (nonce={next_nonce}, gasLimit={gas_limit})",
                        dataId=data_id,
                        buyer=buyer,
                        worker=worker_account,
                        nonce=int(next_nonce),
                        gasLimit=int(gas_limit),
                    )

                    tx_params = {
                        "from": worker_account,
                        "nonce": next_nonce,
                        "gas": gas_limit,
                        **fee_params,
                    }
                    if chain_id is not None:
                        tx_params["chainId"] = int(chain_id)
                    tx_dict = tx_fn.build_transaction(tx_params)

                    try:
                        tx_hash = _send_signed_or_unlocked(w3, tx_dict, resolved_private_key)
                    except Exception as send_err:
                        if _is_underpriced_or_fee_too_low_error(str(send_err)):
                            bumped_fees = build_fee_params(
                                w3, bump_factor=1.25, base_fee_override=latest_base_fee, max_fee_wei=max_fee_wei
                            )
                            bumped_ok, bumped_msg = validate_fee_params_ceiling(bumped_fees, max_fee_wei)
                            if not bumped_ok:
                                mark_pending_order(
                                    pending_orders,
                                    order_key,
                                    data_id,
                                    buyer,
                                    is_pending_escrow,
                                    f"retry_{bumped_msg}",
                                )
                                skipped_count += 1
                                emit_log(
                                    json_logs,
                                    "warn",
                                    "retry_fee_cap_exceeded",
                                    f"    [!] Tu choi tang phi 1.25x cho dataId={data_id}, buyer={buyer[:10]}... (0 gas): {bumped_msg}",
                                    dataId=data_id,
                                    buyer=buyer,
                                    maxFeeGwei=max_fee_gwei,
                                )
                                continue
                            bumped_params = {
                                "from": worker_account,
                                "nonce": next_nonce,
                                "gas": gas_limit,
                                **bumped_fees,
                            }
                            if chain_id is not None:
                                bumped_params["chainId"] = int(chain_id)
                            tx_dict = tx_fn.build_transaction(bumped_params)
                            tx_hash = _send_signed_or_unlocked(w3, tx_dict, resolved_private_key)
                        else:
                            try:
                                next_nonce = w3.eth.get_transaction_count(worker_account, "pending")
                            except Exception:
                                pass
                            raise

                    # M-10: Persist inFlightTxHash + inFlightNonce + fees to checkpoint IMMEDIATELY before waiting
                    sent_tx_hex = Web3.to_hex(tx_hash)
                    record_inflight_tx(
                        pending_orders,
                        order_key,
                        data_id,
                        buyer,
                        is_pending_escrow,
                        sent_tx_hex,
                        tx_dict,
                        pubkey_hash,
                        is_key_rotation,
                        rbf_attempts=0,
                        reason="inflight_tx_sent",
                    )
                    try:
                        save_checkpoint(checkpoint_file, checkpoint, saved_block)
                    except Exception:
                        pass

                    next_nonce += 1
                    try:
                        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=receipt_timeout)
                    except Exception as wait_err:
                        try:
                            next_nonce = w3.eth.get_transaction_count(worker_account, "pending")
                        except Exception:
                            pass
                        # Keep inFlightTxHash + inFlightNonce persisted for next cycle's same-nonce RBF!
                        has_unresolved_inflight_nonce = True
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            is_pending_escrow,
                            redact_sensitive_url_text(f"receipt_timeout_pending_rbf: {wait_err}"),
                            clear_inflight=False,
                        )
                        try:
                            save_checkpoint(checkpoint_file, checkpoint, saved_block)
                        except Exception:
                            pass
                        skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "receipt_timeout_inflight_saved",
                            f"    [!] Qua han cho bien lai ({receipt_timeout}s) cho dataId={data_id}, buyer={buyer[:10]}... "
                            f"-> da luu inFlightTxHash={sent_tx_hex} (nonce={tx_dict['nonce']}) de RBF cung nonce!",
                            dataId=data_id,
                            buyer=buyer,
                            txHash=sent_tx_hex,
                            nonce=int(tx_dict["nonce"]),
                        )
                        continue
                    eff_gas_price_wei = int(
                        getattr(receipt, "effectiveGasPrice", None)
                        or (receipt.get("effectiveGasPrice") if isinstance(receipt, dict) else 0)
                        or tx_dict.get("maxFeePerGas")
                        or tx_dict.get("gasPrice")
                        or 0
                    )
                    checkpoint["cumulativeGasWeiSpent"] = int(checkpoint.get("cumulativeGasWeiSpent", 0) or 0) + (
                        int(receipt.gasUsed) * max(0, eff_gas_price_wei)
                    )

                    if receipt.status != 1:
                        try:
                            next_nonce = w3.eth.get_transaction_count(worker_account, "pending")
                        except Exception:
                            pass
                        rev_action, rev_reason = classify_mined_revert(
                            tx_fn, worker_account, receipt, gas_limit, error_selector_map
                        )
                        tx_hex = Web3.to_hex(receipt.transactionHash)
                        if rev_action == "already_delivered":
                            dispatched_keys[order_key] = {
                                "dataId": data_id,
                                "buyer": buyer,
                                "isEscrow": is_pending_escrow,
                                "pubkeyHash": pubkey_hash,
                                "dispatchedAt": int(time.time()),
                            }
                            pending_orders.pop(order_key, None)
                            quarantined.pop(order_key, None)
                            skipped_count += 1
                        elif rev_action == "prune":
                            prune_order_state(pending_orders, dispatched_keys, quarantined, order_key)
                            skipped_count += 1
                        elif rev_action == "quarantine":
                            quarantined[order_key] = {
                                "dataId": data_id,
                                "buyer": buyer,
                                "isEscrow": bool(is_pending_escrow or task.get("isEscrow", False)),
                                "pubkeyHash": pubkey_hash,
                                "reason": f"On-chain tx reverted ({rev_reason or 'invalid_capsule'}, tx={tx_hex})",
                                "timestamp": int(time.time()),
                            }
                            pending_orders.pop(order_key, None)
                            quarantined_count += 1
                        else:
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                is_pending_escrow,
                                f"mined_revert_transient ({rev_reason or 'race'}): tx={tx_hex}",
                                clear_inflight=True,
                            )
                            skipped_count += 1
                        emit_log(
                            json_logs,
                            "warn",
                            "capsule_tx_reverted",
                            f"    [!] Giao dich storeTransformedCapsule bi REVERT (status={receipt.status}, "
                            f"action={rev_action}, reason={rev_reason}, gasUsed={receipt.gasUsed}, TxHash={tx_hex})",
                            dataId=data_id,
                            buyer=buyer,
                            action=rev_action,
                            reason=rev_reason,
                            gasUsed=int(receipt.gasUsed),
                            txHash=tx_hex,
                        )
                        continue

                    if required_confirmations > 1:
                        mined_blk = int(receipt.blockNumber)
                        conf_deadline = time.monotonic() + receipt_timeout
                        while not stop_event.is_set():
                            cur_head = int(w3.eth.block_number)
                            if (cur_head - mined_blk + 1) >= required_confirmations:
                                break
                            if time.monotonic() >= conf_deadline:
                                break
                            stop_event.wait(min(0.5, max(0.05, conf_deadline - time.monotonic())))
                        cur_head = int(w3.eth.block_number)
                        if (cur_head - mined_blk + 1) < required_confirmations:
                            has_unresolved_inflight_nonce = True
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                is_pending_escrow,
                                f"awaiting_confirmations ({cur_head - mined_blk + 1}/{required_confirmations})",
                                clear_inflight=False,
                            )
                            try:
                                save_checkpoint(checkpoint_file, checkpoint, saved_block)
                            except Exception:
                                pass
                            skipped_count += 1
                            emit_log(
                                json_logs,
                                "warn",
                                "awaiting_confirmations",
                                f"    [!] Giao dich da mine tai block #{mined_blk} nhung chua du {required_confirmations} confirmations "
                                f"(hien tai {cur_head - mined_blk + 1}/{required_confirmations}) -> giu inFlightTxHash.",
                                dataId=data_id,
                                buyer=buyer,
                                confirmations=cur_head - mined_blk + 1,
                                requiredConfirmations=required_confirmations,
                            )
                            continue
                        receipt = w3.eth.get_transaction_receipt(tx_hash)
                        if receipt is None or int(receipt.status) != 1:
                            mark_pending_order(
                                pending_orders,
                                order_key,
                                data_id,
                                buyer,
                                is_pending_escrow,
                                "reorg_or_reverted_after_confirmations",
                                clear_inflight=True,
                            )
                            skipped_count += 1
                            continue

                    dispatched_count += 1
                    if is_key_rotation:
                        check_and_record_rotation_rate_limit(
                            rotation_history, buyer, max_rotations_per_hour, record=True
                        )
                    pending_orders.pop(order_key, None)
                    quarantined.pop(order_key, None)
                    dispatched_keys[order_key] = {
                        "dataId": data_id,
                        "buyer": buyer,
                        "isEscrow": is_pending_escrow,
                        "pubkeyHash": pubkey_hash,
                        "dispatchedAt": int(time.time()),
                    }
                    emit_log(
                        json_logs,
                        "info",
                        "capsule_dispatched",
                        f"    [+] Da luu Capsule thanh cong! TxHash: {w3.to_hex(receipt.transactionHash)} (gasUsed={receipt.gasUsed})",
                        dataId=data_id,
                        buyer=buyer,
                        txHash=w3.to_hex(receipt.transactionHash),
                        gasUsed=int(receipt.gasUsed),
                        isKeyRotation=is_key_rotation,
                    )
                    if is_pending_escrow and not json_logs:
                        print(
                            "        -> Da giao khoa tren chuoi; cho nguoi mua xac nhan (Confirm Release) "
                            "hoac het han tranh chap."
                        )
                except Exception as item_err:
                    try:
                        next_nonce = w3.eth.get_transaction_count(worker_account, "pending")
                    except Exception:
                        pass
                    emit_log(
                        json_logs,
                        "warn",
                        "task_error",
                        f"    [!] Loi xu ly task dataId={data_id}, buyer={buyer}: {item_err}",
                        dataId=data_id,
                        buyer=buyer,
                        error=str(item_err)[:240],
                    )
                    if task.get("confirmedOrder") and order_key not in quarantined:
                        mark_pending_order(
                            pending_orders,
                            order_key,
                            data_id,
                            buyer,
                            bool(task.get("isEscrow", False)),
                            redact_sensitive_url_text(f"task_exception: {item_err}"),
                        )
                    skipped_count += 1

            checkpoint_block = saved_block if (interrupted_mid_cycle or has_unresolved_inflight_nonce) else latest_block
            if checkpoint_block > 0:
                initial_start_block = None
                checkpoint["initialStartBlock"] = None
            else:
                checkpoint["initialStartBlock"] = initial_start_block
            emit_log(
                json_logs,
                "info",
                "cycle_summary",
                f"[+] Tong ket chu ky #{cycle_num}: dispatched={dispatched_count}, quarantined={quarantined_count}, "
                f"pending={len(pending_orders)}, activeDispatched={len(dispatched_keys)}, skipped={skipped_count}, "
                f"rateLimited={rotation_rate_limited_count}, interrupted={interrupted_mid_cycle}.",
                cycle=cycle_num,
                dispatched=dispatched_count,
                quarantined=quarantined_count,
                pending=len(pending_orders),
                activeDispatched=len(dispatched_keys),
                skipped=skipped_count,
                rotationRateLimited=rotation_rate_limited_count,
                interrupted=interrupted_mid_cycle,
                lastBlock=checkpoint_block,
            )

            with metrics_lock:
                metrics_state["rpcConnected"] = True
                metrics_state["chainId"] = chain_id
                metrics_state["lastBlock"] = int(checkpoint_block)
                metrics_state["cyclesTotal"] += 1
                metrics_state["dispatchedTotal"] += dispatched_count
                metrics_state["quarantinedTotal"] += quarantined_count
                metrics_state["skippedTotal"] += skipped_count
                metrics_state["rotationRateLimitedTotal"] += rotation_rate_limited_count
                metrics_state["pendingOrders"] = len(pending_orders)
                metrics_state["activeDispatched"] = len(dispatched_keys)
                metrics_state["quarantined"] = len(quarantined)
                metrics_state["updatedAt"] = int(time.time())

            try:
                prune_rotation_history(rotation_history)
                save_checkpoint(checkpoint_file, checkpoint, checkpoint_block)
            except Exception as cp_err:
                emit_log(json_logs, "warn", "checkpoint_save_error", f"    [!] Khong the luu checkpoint: {cp_err}", error=str(cp_err))

            consecutive_rpc_errors = 0
            if args.watch and not stop_event.is_set() and (max_cycles == 0 or cycle_num < max_cycles):
                stop_event.wait(poll_interval)

        except KeyboardInterrupt:
            emit_log(json_logs, "info", "shutdown", "\n[*] Nhan tin hieu dung (SIGINT) -> dong Automated Capsule Dispatcher sach.")
            break
        except Exception as e:
            consecutive_rpc_errors += 1
            with metrics_lock:
                metrics_state["rpcConnected"] = False
                metrics_state["rpcErrorsTotal"] += 1
                metrics_state["updatedAt"] = int(time.time())
            safe_err = redact_sensitive_url_text(e)
            emit_log(json_logs, "error", "cycle_error", f"[!] Loi chu ky #{cycle_num}: {safe_err}", cycle=cycle_num, error=safe_err[:240])
            if not args.watch:
                _shutdown_health_server()
                sys.exit(1)
            backoff_s = min(60.0, poll_interval * (2 ** min(consecutive_rpc_errors - 1, 5)))
            emit_log(json_logs, "info", "backoff", f"[*] Che do --watch: cho {backoff_s:.1f}s (exponential backoff) truoc khi thu lai...", backoffSeconds=backoff_s)
            if max_cycles != 0 and cycle_num >= max_cycles:
                _shutdown_health_server()
                sys.exit(1)
            stop_event.wait(backoff_s)

    if received_signal:
        sig_label = received_signal[-1]
        emit_log(
            json_logs,
            "info",
            "shutdown_signal",
            f"\n[*] Nhan tin hieu dung ({sig_label}) -> dong Automated Capsule Dispatcher sach.",
            signal=sig_label,
        )
    _shutdown_health_server()
    emit_log(json_logs, "info", "complete", "\n[+] Hoan tat chu trinh kiem tra Automated Capsule Dispatcher.")


if __name__ == "__main__":
    main()