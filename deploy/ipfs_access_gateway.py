"""
===========================================================================
GenoChain Protocol - Private IPFS Access-Control & GDPR Art. 17 Gateway
===========================================================================
Sits in front of a strictly isolated private Kubo IPFS daemon (internal Docker
network, LIBP2P_FORCE_PNET=1, Routing.Type=none) and enforces cryptographic +
on-chain authorization with zero full-payload RAM buffering:

1. Strict CIDv0 / CIDv1 format validation (blocks path traversal & SSRF).
2. Public Active Metadata vs Private Ciphertext Separation:
   - Unauthenticated GET /ipfs/<metadataCid> returns 200 ONLY when <metadataCid>
     belongs to an Active (status == 0) dataset and is NOT a rawCid/summaryCid
     of any dataset (enabling public Marketplace catalog browsing).
   - Private rawCid, summaryCid, and all other CIDs require valid EIP-191 SIWE
     headers + live on-chain owner or hasActiveAccess(dataId, signer) proof.
3. SIWE-Authenticated Donor Upload Route (POST /api/v0/upload):
   - Verifies EIP-191 GENOCHAIN_IPFS_GATEWAY_UPLOAD_V1 signature bound to
     (chainId, registry, contentSha256, address, timestamp, nonce), streams the
     bounded payload (<= 525 MiB GNC2-framed / 500 MiB plaintext) in 64 KiB
     chunks while verifying SHA-256, and pins directly to private Kubo
     /api/v0/add?pin=true&cid-version=1.
4. Persistent SQLite Replay & GDPR State (--state-db, WAL mode):
   - DEFAULT_NONCE_TTL_SEC = 2 * MAX_AUTH_SKEW_SEC + 60 (660s) with strict '<'
     expiry comparison (eliminating 1-second boundary replays).
   - Verifies cryptographic signature AND on-chain authorization BEFORE recording
     a nonce in NonceStore (eliminating pre-auth eviction DoS).
   - Ref-counted GDPR Art. 17 erasure reconciler with 5-block reorg lookback on
     every monotonic cycle: never unpins a CID still referenced by another
     non-revoked (Active/Paused) dataset.
5. True 64 KiB Chunked Streaming (up to 525 MiB GNC2-framed / 500 MiB plaintext) & Bounded Thread Concurrency:
   - BoundedThreadingHTTPServer enforces a hard worker semaphore ceiling.
6. Production Observability & Fail-Closed CORS:
   - /healthz (JSON) and /metrics (Prometheus 0.0.4).
   - Standalone CLI --cors-origin defaults to "" (never emits wildcard '*').
===========================================================================
"""

import os
import re
import sys
import json
import time
import base64
import selectors
import socket
import secrets
import signal
import hashlib
import sqlite3
import tempfile
import ipaddress
import threading
import http.client
import urllib.request
import urllib.parse
import urllib.error
from collections import OrderedDict, deque
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct

CID_V0_RE = re.compile(r"^Qm[1-9A-HJ-NP-Za-km-z]{44}\Z")
# F63: Strict CIDv1 parity with GenomicNFT.sol (lowercase multibase 'b' & codecs {0x55 raw, 0x70 dag-pb, 0x71 dag-cbor})
CID_V1_RE = re.compile(r"^b[a-z2-7]{32,128}\Z")
ALLOWED_CID_V1_CODECS = frozenset({0x55, 0x70, 0x71})
NONCE_RE = re.compile(r"^[A-Za-z0-9._:-]{16,128}\Z")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
SIG_65B_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{130}\Z")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
CHUNK_HEX_RE = re.compile(r"^[0-9A-Fa-f]{1,16}\Z")

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

MAX_UINT256 = (1 << 256) - 1
MAX_DATA_ID_DIGITS = 78
MAX_TS_DIGITS = 15
MAX_AUTH_SKEW_SEC = 300
DEFAULT_NONCE_TTL_SEC = 2 * MAX_AUTH_SKEW_SEC + 60  # 660s (strictly > 2 * 300s skew window)
DEFAULT_LOG_CHUNK_SIZE = 5000
MAX_STREAM_BYTES = 525 * 1024 * 1024  # 525 MiB (550,502,400 B; accommodates 500 MiB plaintext + GNC2 framing overhead)
MAX_UPLOAD_BYTES = 525 * 1024 * 1024  # 525 MiB bounded streaming upload cap matching Caddyfile max_size
STREAM_CHUNK_BYTES = 65_536     # 64 KiB streaming chunk size
EARLY_ABORT_DRAIN_MAX_BYTES = 8 * 1024 * 1024  # 8 MiB bounded drain cap on early-abort POST rejections (prevents TCP RST / WinError 10053)
EARLY_ABORT_DRAIN_TIMEOUT_SEC = 2.0            # Exported legacy constant for bounded early-abort drain ceiling
ELIGIBLE_EARLY_ABORT_DRAIN_TIMEOUT_SEC = 0.5   # Tight active drain budget ONLY after SIWE + upload eligibility succeed
UNAUTH_KERNEL_DRAIN_MAX_BYTES = 65_536         # 0ms non-blocking kernel buffer drain cap on unauth/ineligible POSTs
POST_ECRECOVER_HALF_CLOSE_GRACE_SEC = 0.05     # 50ms post-ecrecover-only half-close grace (> 15.6ms Windows tick; never used for unauth/429-cap)
CHUNK_QUOTA_BATCH_BYTES = 256 * 1024  # 256 KiB batched SQLite quota re-check interval for chunked uploads
DEFAULT_MAX_WORKERS = 64
REORG_LOOKBACK_BLOCKS = 5
DEFAULT_MAX_NONCES_PER_ADDRESS = 1000
DEFAULT_UPLOAD_MAX_NONCES_PER_ADDRESS = 500
DEFAULT_UNAUTH_GET_RATE_PER_MIN = 300
DEFAULT_AUTH_GET_RATE_PER_MIN = 120
DEFAULT_AUTH_GET_IP_RATE_PER_MIN = 300
DEFAULT_BAD_AUTH_RATE_PER_MIN = 30
DEFAULT_DENIED_GET_IP_RATE_PER_MIN = 30
DEFAULT_UPLOAD_IP_RATE_PER_MIN = 60
DEFAULT_INELIGIBLE_IP_RATE_PER_MIN = 15
DEFAULT_HEADER_READ_DEADLINE_SEC = 10.0
DEFAULT_UPLOAD_BODY_DEADLINE_SEC = 300.0
DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC = 15.0
DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC = 300.0
DEFAULT_KUBO_STREAM_TIMEOUT_SEC = 300.0  # F51: aligned with Caddyfile.example 300s read/write timeout
DEFAULT_RPC_CONNECT_RETRIES = 3
DEFAULT_RPC_CONNECT_BACKOFF_SEC = 0.25
DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP = 16
DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET = 4
DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP = 8
DEFAULT_HEALTH_CACHE_TTL_SEC = 5.0
DEFAULT_CATALOG_WAIT_TIMEOUT_SEC = 15.0
DEFAULT_INELIGIBLE_CACHE_TTL_SEC = 30.0
DEFAULT_INELIGIBLE_CACHE_MAX_ENTRIES = 10_000
DEFAULT_ZK_VERIFIER_CACHE_TTL_SEC = 60.0
DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC = 60.0
DEFAULT_RPC_TIMEOUT_SEC = 15
DEFAULT_MAX_UPLOADS_PER_HOUR = 60
DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR = 2 * 1024 * 1024 * 1024          # 2 GiB/hour per EOA
DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR = 60                            # F51: Per-IP hourly upload count cap (Sybil defense)
DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR = 2 * 1024 * 1024 * 1024   # F51: 2 GiB/hour per IP (5 Sybil EOAs from 1 IP cannot starve 10 GiB/hr)
DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR = 10 * 1024 * 1024 * 1024  # 10 GiB/hour global budget
DEFAULT_MAX_TOTAL_PINNED_BYTES = 50 * 1024 * 1024 * 1024            # 50 GiB global pinned storage cap
DEFAULT_MIN_UPLOAD_WEI = 10**15                                     # 0.001 ETH minimum balance for onchain-eligible
DEFAULT_MIN_UPLOAD_GENO = 10**18                                    # 1 GENO minimum balance for onchain-eligible
DEFAULT_ORPHAN_PIN_TTL_SEC = 3600                                   # 1 hour orphan-pin TTL before GC
VALID_UPLOAD_POLICIES = ("onchain-eligible", "allowlist", "open-dev")
DEFAULT_UPLOAD_POLICY = "onchain-eligible"

# F52 / V4-S2-L2 / BOOST-V5-L02: Redaction patterns for URL credentials (http/https/ws/wss), provider API keys (/v2/<key>, 2-seg & 3-seg hex tokens, root tokens), query tokens & Bearer headers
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
    """Redact credentials, API keys (/v2/<key>, 2-seg/3-seg provider tokens, wss:// tokens, root tokens, ?api_key=...), and auth tokens before logging (F52 / V4-S2-L2 / BOOST-V5-L02)."""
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


def _log_gateway_error(context: str, err) -> None:
    """Log redacted server-side upstream error details to stderr without ever exposing secrets to HTTP clients (F52)."""
    try:
        print(f"[WARN] {context}: {redact_sensitive_url_text(err)}", file=sys.stderr)
    except Exception:
        pass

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
    """Return True ONLY for genuine RPC block-range / log-result-size errors (never 429/rate-limit)."""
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


def _decode_base58btc(text: str) -> bytes:
    """Strictly decode a Base58btc string into raw bytes."""
    n = 0
    for ch in text:
        val = _BASE58_MAP.get(ch)
        if val is None:
            raise ValueError(f"Invalid Base58btc character: {ch!r}")
        n = n * 58 + val
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    leading_zeros = len(text) - len(text.lstrip("1"))
    return (b"\x00" * leading_zeros) + raw


def _read_uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    """Decode a canonical unsigned LEB128 varint (rejecting non-minimal/overflow encodings)."""
    val = 0
    shift = 0
    start = pos
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        if pos - start > 1 and b == 0:
            raise ValueError("Non-canonical overlong uvarint encoding in CID.")
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("uvarint overflow in CID.")
    raise ValueError("Truncated uvarint in CID.")


def _parse_cid_components(cid: str) -> tuple[int, str]:
    """
    Strictly parse CIDv0 (Base58btc dag-pb 0x70, 0x12 0x20 || 32B digest) OR CIDv1
    (lowercase RFC 4648 Base32 multibase 'b' + version 1 + allowed IPLD codec {0x55, 0x70, 0x71} + multihash)
    returning (codec_int, 'mh:<hash_func_code_hex>:<digest_len>:<digest_hex>').
    Matches GenomicNFT.sol validateCid allowlist strictly (F63) and exposes codec for F54 parity checks.
    """
    clean = str(cid or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        raise ValueError("Invalid CID: path separators or traversal sequences forbidden.")
    if CID_V0_RE.match(clean):
        raw = _decode_base58btc(clean)
        if len(raw) != 34 or raw[0] != 0x12 or raw[1] != 0x20:
            raise ValueError(f"Invalid CIDv0 multihash payload: '{clean[:64]}'")
        return 0x70, f"mh:12:32:{raw[2:].hex()}"
    if CID_V1_RE.match(clean):
        b32_body = clean[1:].upper()
        rem = len(b32_body) % 8
        if rem in (1, 3, 6):
            raise ValueError(f"Invalid CIDv1 Base32 length: '{clean[:64]}'")
        padded = b32_body + ("=" * ((8 - rem) % 8))
        try:
            raw = base64.b32decode(padded, casefold=False)
        except Exception as err:
            raise ValueError(f"Invalid CIDv1 Base32 encoding: '{clean[:64]}'") from err
        # Reject non-canonical trailing padding bits in Base32 encoding
        if base64.b32encode(raw).decode("ascii").rstrip("=") != b32_body:
            raise ValueError(f"Non-canonical CIDv1 Base32 trailing bits: '{clean[:64]}'")
        version, pos = _read_uvarint(raw, 0)
        if version != 1:
            raise ValueError(f"Unsupported CIDv1 version {version}: '{clean[:64]}'")
        codec, pos = _read_uvarint(raw, pos)
        if codec not in ALLOWED_CID_V1_CODECS:
            raise ValueError(
                f"Unsupported CIDv1 codec 0x{codec:x} (allowed: raw 0x55, dag-pb 0x70, dag-cbor 0x71): '{clean[:64]}'"
            )
        mh_code, pos = _read_uvarint(raw, pos)
        if mh_code <= 0:
            raise ValueError(f"Invalid CIDv1 multihash function code: '{clean[:64]}'")
        mh_len, pos = _read_uvarint(raw, pos)
        digest = raw[pos:]
        if mh_len < 16 or mh_len > 128 or len(digest) != mh_len:
            raise ValueError(f"Invalid CIDv1 multihash digest length ({len(digest)} != {mh_len}): '{clean[:64]}'")
        return codec, f"mh:{mh_code:x}:{mh_len}:{digest.hex()}"
    raise ValueError(f"Invalid IPFS CID format: '{clean[:64]}'")


def extract_canonical_multihash(cid: str) -> str:
    """
    Strictly decode CIDv0 (Base58btc 0x12 0x20 || 32B digest) OR CIDv1 (lowercase RFC 4648 Base32
    multibase 'b' + version 1 + allowed IPLD codec {0x55, 0x70, 0x71} + multihash) down to canonical
    'mh:<hash_func_code_hex>:<digest_len>:<digest_hex>'.
    Immune to CIDv0 <-> CIDv1 and IPLD codec (raw/dag-pb/dag-cbor) aliasing.
    """
    _, mh = _parse_cid_components(cid)
    return mh


def extract_cid_codec(cid: str) -> int:
    """Return IPLD codec integer (0x70 for CIDv0 or dag-pb CIDv1, 0x55 for raw, 0x71 for dag-cbor)."""
    codec, _ = _parse_cid_components(cid)
    return codec


def _try_canonical_multihash(cid: str | None) -> str | None:
    clean = str(cid or "").strip()
    if not clean:
        return None
    try:
        return extract_canonical_multihash(clean)
    except ValueError:
        return None


def _try_cid_mh_and_codec(cid: str | None) -> tuple[str, int] | None:
    clean = str(cid or "").strip()
    if not clean:
        return None
    try:
        codec, mh = _parse_cid_components(clean)
        return mh, codec
    except ValueError:
        return None


ZERO_SHA256_HEX = "0" * 64


def _normalize_sha256_hex(val) -> str:
    """Normalize a 32-byte SHA-256 hex digest (0x-prefixed str or bytes) to lowercase 64-hex, or '' if empty/zero/invalid."""
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        s = val.hex().lower()
    else:
        s = str(val).strip().lower()
        if s.startswith("0x"):
            s = s[2:]
    if len(s) == 64 and s != ZERO_SHA256_HEX and all(c in "0123456789abcdef" for c in s):
        return s
    return ""


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> bool:
    """Backward-compatible SQLite ALTER TABLE migration helper for upgraded persistent state DBs."""
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")
        return True
    return False


def _migrate_upload_provenance_sha_verified(conn: sqlite3.Connection) -> None:
    """
    Ensure upload_provenance.sha_verified exists (1 = cryptographically gateway-hashed bytes,
    0 = unverified on-chain backfill). When migrating legacy DBs, ONLY mark rows whose
    (multihash, sha256) already exist in tracked_pins or pending_uploads as sha_verified = 1.
    """
    added = _ensure_column(conn, "upload_provenance", "sha_verified", "INTEGER NOT NULL DEFAULT 0")
    if added:
        conn.execute(
            """
            UPDATE upload_provenance
            SET sha_verified = 1
            WHERE sha256 != ''
              AND (
                EXISTS (
                    SELECT 1 FROM tracked_pins tp
                    WHERE tp.multihash = upload_provenance.multihash
                      AND tp.sha256 = upload_provenance.sha256
                )
                OR EXISTS (
                    SELECT 1 FROM pending_uploads pu
                    WHERE pu.multihash = upload_provenance.multihash
                      AND pu.sha256 = upload_provenance.sha256
                )
              )
            """
        )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_upload_provenance_sha_verified "
        "ON upload_provenance(sha256, sha_verified, created_at)"
    )


def validate_cid(cid: str) -> str:
    """Strictly validate IPFS CIDv0/CIDv1 multihash string, rejecting path traversal or malformed encodings."""
    clean = str(cid or "").strip()
    extract_canonical_multihash(clean)
    return clean


def sanitize_upload_filename(raw_name: str | None) -> str:
    """Sanitize optional upload filename header into a safe single basename."""
    base = os.path.basename(str(raw_name or "").strip()).replace("\r", "").replace("\n", "")
    if base and SAFE_FILENAME_RE.match(base) and base not in (".", ".."):
        return base
    return "payload.enc"


def prepare_upload_spool_dir(state_db_path: str | None) -> str | None:
    """
    Create and sanitize a disk-backed upload spool directory alongside --state-db so large
    uploads (up to 525 MiB GNC2-framed / 500 MiB plaintext) never spill into RAM-backed /tmp tmpfs and trigger container OOM kills.
    Returns None for :memory: test instances.
    """
    target = str(state_db_path or "").strip()
    if not target or target == ":memory:":
        return None
    parent = os.path.dirname(os.path.abspath(target))
    if not parent:
        return None
    spool_dir = os.path.join(parent, "spool")
    os.makedirs(spool_dir, mode=0o700, exist_ok=True)
    try:
        for entry in os.scandir(spool_dir):
            if entry.is_file(follow_symlinks=False):
                try:
                    os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass
    return spool_dir


def parse_trusted_proxy_cidrs(
    raw: str | list[str] | tuple[str, ...] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma-separated CIDRs or single IPs for trusted reverse proxies."""
    if not raw:
        return []
    tokens = raw.split(",") if isinstance(raw, str) else list(raw)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in tokens:
        clean = str(tok or "").strip()
        if not clean:
            continue
        nets.append(ipaddress.ip_network(clean, strict=False))
    return nets


def _parse_ip_address(raw: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket > 1:
            text = text[1:end_bracket]
    elif text.count(":") == 1 and "." in text:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            text = host_part
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _ip_in_networks(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if addr is None or not networks:
        return False
    for net in networks:
        if addr.version == net.version and addr in net:
            return True
    return False


def resolve_client_ip(
    peer_ip: str,
    headers,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    """
    Resolve effective client IP.
    ONLY honors X-Forwarded-For (rightmost untrusted hop) or X-Real-IP when peer_ip
    lies within configured trusted_networks; otherwise ignores all proxy headers.
    """
    peer_addr = _parse_ip_address(peer_ip)
    normalized_peer = str(peer_addr) if peer_addr is not None else str(peer_ip or "unknown").strip() or "unknown"
    if not trusted_networks or not _ip_in_networks(peer_addr, trusted_networks):
        return normalized_peer

    # 1. Rightmost untrusted hop of X-Forwarded-For (immune to left-side client spoofing
    #    and immune to pass-through X-Real-IP spoofing when proxy only appends XFF).
    xff_values = headers.get_all("X-Forwarded-For") if hasattr(headers, "get_all") else None
    if xff_values is None:
        single_xff = headers.get("X-Forwarded-For") if headers is not None else None
        xff_values = [single_xff] if single_xff else []
    xff_hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for header_val in xff_values:
        for tok in str(header_val or "").split(","):
            parsed = _parse_ip_address(tok)
            if parsed is not None:
                xff_hops.append(parsed)
    if xff_hops:
        for hop in reversed(xff_hops):
            if not _ip_in_networks(hop, trusted_networks):
                return str(hop)

    # 2. Fallback to X-Real-IP when X-Forwarded-For is absent or contains only trusted proxy hops
    raw_real_ip = headers.get("X-Real-IP", "") if headers is not None else ""
    parsed_real = _parse_ip_address(raw_real_ip)
    if parsed_real is not None:
        return str(parsed_real)
    if xff_hops:
        return str(xff_hops[0])
    return normalized_peer


class SlidingWindowRateLimiter:
    """
    Thread-safe bounded sliding-window rate limiter with O(1) LRU eviction of oldest idle keys
    to guarantee bounded memory under arbitrary IP / key churn.
    """

    def __init__(
        self,
        max_requests: int,
        window_sec: float = 60.0,
        *,
        max_keys: int = 10_000,
        now_fn=None,
    ):
        self._max_requests = max(0, int(max_requests))
        self._window_sec = max(0.1, float(window_sec))
        self._max_keys = max(16, int(max_keys))
        self._now_fn = now_fn or time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict_if_full_locked(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        # First drop up to 32 expired oldest entries before evicting an active LRU key.
        expired_keys: list[str] = []
        for idx, (k, dq) in enumerate(self._buckets.items()):
            if idx >= 32:
                break
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                expired_keys.append(k)
        for k in expired_keys:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def is_exceeded(self, key: str) -> bool:
        """Check whether key has already reached its window ceiling without recording a hit."""
        if self._max_requests <= 0:
            return False
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = str(key or "unknown")
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(k, None)
                return False
            return len(dq) >= self._max_requests

    def record(self, key: str) -> int:
        """Record a hit for key and return the current sliding-window count."""
        if self._max_requests <= 0:
            return 0
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = str(key or "unknown")
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                self._evict_if_full_locked(cutoff)
                dq = deque()
                self._buckets[k] = dq
            else:
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                self._buckets.move_to_end(k)
            dq.append(now)
            return len(dq)

    def allow(self, key: str) -> bool:
        """Atomically check and consume 1 request slot for key. Returns False if rate-limited."""
        if self._max_requests <= 0:
            return True
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = str(key or "unknown")
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                self._evict_if_full_locked(cutoff)
                dq = deque()
                self._buckets[k] = dq
            else:
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                self._buckets.move_to_end(k)
            if len(dq) >= self._max_requests:
                return False
            dq.append(now)
            return True


class _DeadlineRFile:
    """
    Per-recv monotonic wall-clock deadline wrapper around handler.rfile.
    Uses single-recv read1() + an internal bytearray buffer so C-level BufferedReader.readline()
    and BufferedReader.read() loops can NEVER bypass header/body deadlines via slow 1-byte drips,
    and partial upload bytes are returned immediately for H-08 bytes_spooled accounting.
    """

    def __init__(self, rfile, sock, deadline_mono: float | None = None, max_idle_sec: float | None = None):
        self._rfile = rfile
        self._sock = sock
        self._deadline: float | None = float(deadline_mono) if deadline_mono is not None else None
        self._max_idle_sec: float | None = float(max_idle_sec) if max_idle_sec is not None else None
        self._buf = bytearray()
        self._eof = False
        self.bytes_read = 0

    def set_deadline(self, deadline_mono: float | None, max_idle_sec: float | None = None) -> None:
        self._deadline = float(deadline_mono) if deadline_mono is not None else None
        self._max_idle_sec = float(max_idle_sec) if max_idle_sec is not None else None

    def drain_buffered(self, max_bytes: int) -> int:
        if max_bytes <= 0 or not self._buf:
            return 0
        take = min(len(self._buf), int(max_bytes))
        del self._buf[:take]
        return take

    def _apply_timeout(self) -> None:
        if self._deadline is None and self._max_idle_sec is None:
            return
        cap_sec = self._max_idle_sec if self._max_idle_sec is not None else 30.0
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("HTTP read deadline exceeded.")
            eff_timeout = min(cap_sec, max(0.02, remaining))
        else:
            eff_timeout = max(0.02, cap_sec)
        if self._sock is not None and hasattr(self._sock, "settimeout"):
            try:
                self._sock.settimeout(eff_timeout)
            except OSError:
                pass

    def _fill_once(self, max_bytes: int = STREAM_CHUNK_BYTES) -> bytes:
        if self._eof:
            return b""
        self._apply_timeout()
        read1_fn = getattr(self._rfile, "read1", self._rfile.read)
        chunk = read1_fn(max(1, int(max_bytes)))
        if not chunk:
            self._eof = True
            return b""
        self.bytes_read += len(chunk)
        return chunk

    def readline(self, limit: int = -1) -> bytes:
        has_limit = limit is not None and int(limit) >= 0
        lim = int(limit) if has_limit else -1
        if has_limit and lim == 0:
            return b""
        while True:
            search_end = min(len(self._buf), lim) if has_limit else len(self._buf)
            nl = self._buf.find(b"\n", 0, search_end)
            if nl != -1:
                out = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                return out
            if has_limit and len(self._buf) >= lim:
                out = bytes(self._buf[:lim])
                del self._buf[:lim]
                return out
            if self._deadline is not None and time.monotonic() > self._deadline:
                raise TimeoutError("HTTP read deadline exceeded.")
            want = min(4096, lim - len(self._buf)) if has_limit else 4096
            chunk = self._fill_once(want)
            if not chunk:
                out = bytes(self._buf)
                self._buf.clear()
                return out
            self._buf.extend(chunk)
            if self._deadline is not None and time.monotonic() > self._deadline:
                # Even if a byte just arrived, fail immediately if the monotonic wall-clock deadline expired
                # before the line completed (blocks 1-byte/tick single-header Slowloris).
                check_end = min(len(self._buf), lim) if has_limit else len(self._buf)
                if self._buf.find(b"\n", 0, check_end) == -1 and (not has_limit or len(self._buf) < lim):
                    raise TimeoutError("HTTP read deadline exceeded.")

    def read1(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if self._buf:
            if size is None or size < 0 or size >= len(self._buf):
                out = bytes(self._buf)
                self._buf.clear()
                return out
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        want = STREAM_CHUNK_BYTES if size is None or size < 0 else min(STREAM_CHUNK_BYTES, int(size))
        return self._fill_once(want)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size is None or size < 0:
            parts: list[bytes] = []
            while True:
                piece = self.read1(STREAM_CHUNK_BYTES)
                if not piece:
                    break
                parts.append(piece)
            return b"".join(parts)
        target = int(size)
        parts = []
        got = 0
        while got < target:
            piece = self.read1(target - got)
            if not piece:
                break
            parts.append(piece)
            got += len(piece)
        return b"".join(parts)

    def __getattr__(self, name: str):
        return getattr(self._rfile, name)


def _read_chunked_upload_body(
    rfile,
    spool,
    hasher,
    max_bytes: int,
    on_chunk_quota=None,
    *,
    deadline_mono: float | None = None,
    idle_timeout_sec: float | None = None,
    sock=None,
) -> tuple[int, int | None, str | None]:
    """
    Decode bounded HTTP/1.1 Transfer-Encoding: chunked request body directly into spool+hasher.
    Validates strict hex chunk size (`^[0-9A-Fa-f]{1,16}$`), enforces max_bytes, optional
    incremental quota callback, per-recv idle timeout, AND true per-recv monotonic wall-clock
    deadline BEFORE reading each packet so oversized/over-quota/stalled/slow-drip streams abort
    immediately and debit every spooled byte (H-08 / H-09 / R2-H2).
    Returns (total_bytes, error_status_or_None, error_message_or_None).
    """
    total = 0
    prev_timeout = None
    has_timeout_api = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
    has_deadline_api = hasattr(rfile, "set_deadline")
    prev_rfile_deadline = getattr(rfile, "_deadline", None) if has_deadline_api else None
    prev_rfile_idle = getattr(rfile, "_max_idle_sec", None) if has_deadline_api else None
    eff_idle = max(0.05, float(idle_timeout_sec)) if idle_timeout_sec is not None else 30.0
    read1_fn = getattr(rfile, "read1", rfile.read)

    def _check_deadline() -> bool:
        if deadline_mono is None:
            if has_timeout_api and idle_timeout_sec is not None:
                try:
                    sock.settimeout(eff_idle)
                except OSError:
                    pass
            return True
        remaining_sec = deadline_mono - time.monotonic()
        if remaining_sec <= 0.0:
            return False
        if has_timeout_api:
            try:
                sock.settimeout(min(eff_idle, max(0.02, remaining_sec)))
            except OSError:
                pass
        return True

    try:
        if has_timeout_api:
            try:
                prev_timeout = sock.gettimeout()
            except OSError:
                has_timeout_api = False
        if has_deadline_api and (deadline_mono is not None or idle_timeout_sec is not None):
            rfile.set_deadline(deadline_mono, max_idle_sec=eff_idle)

        while True:
            if not _check_deadline():
                return total, 408, "Upload body read deadline exceeded."
            try:
                size_line = rfile.readline(256)
            except (TimeoutError, socket.timeout):
                return total, 408, "Upload body read timed out."
            except OSError:
                return total, 400, "Incomplete chunked upload body (client disconnected early)."
            if not size_line:
                return total, 400, "Incomplete chunked upload body (missing chunk size line)."
            if not size_line.endswith(b"\n"):
                return total, 400, "Malformed chunked upload header line (too long)."
            raw_size_tok = size_line.split(b";", 1)[0].strip()
            if not raw_size_tok or not raw_size_tok.isascii():
                return total, 400, "Malformed chunked transfer-encoding chunk size."
            size_str = raw_size_tok.decode("ascii")
            if not CHUNK_HEX_RE.match(size_str):
                return total, 400, "Malformed chunked transfer-encoding chunk size (strict hex required)."
            chunk_size = int(size_str, 16)
            if chunk_size == 0:
                # Consume optional trailers up to terminating CRLF (strictly bounded, fail-closed)
                terminated = False
                for _ in range(32):
                    if not _check_deadline():
                        return total, 408, "Upload body read deadline exceeded."
                    try:
                        trailer = rfile.readline(4096)
                    except (TimeoutError, socket.timeout):
                        return total, 408, "Upload body read timed out."
                    except OSError:
                        return total, 400, "Incomplete chunked upload trailers (client disconnected early)."
                    if not trailer:
                        return total, 400, "Incomplete chunked upload trailers (missing terminating CRLF)."
                    if not trailer.endswith(b"\n"):
                        return total, 400, "Malformed chunked upload trailer line (too long)."
                    if trailer in (b"\r\n", b"\n"):
                        terminated = True
                        break
                if not terminated:
                    return total, 400, "Malformed chunked upload (too many trailer lines)."
                break
            if total + chunk_size > max_bytes:
                return total, 413, f"Upload exceeds maximum allowed size ({max_bytes} bytes)."
            if callable(on_chunk_quota):
                ok_q, q_msg = on_chunk_quota(chunk_size)
                if not ok_q:
                    return total, 429, q_msg
            remaining = chunk_size
            while remaining > 0:
                if not _check_deadline():
                    return total, 408, "Upload body read deadline exceeded."
                try:
                    piece = read1_fn(min(STREAM_CHUNK_BYTES, remaining))
                except (TimeoutError, socket.timeout):
                    return total, 408, "Upload body read timed out."
                except OSError:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                if not piece:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                hasher.update(piece)
                spool.write(piece)
                remaining -= len(piece)
                total += len(piece)
            crlf = b""
            while len(crlf) < 2:
                if not _check_deadline():
                    return total, 408, "Upload body read deadline exceeded."
                try:
                    c_piece = read1_fn(2 - len(crlf))
                except (TimeoutError, socket.timeout):
                    return total, 408, "Upload body read timed out."
                except OSError:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                if not c_piece:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                crlf += c_piece
            if crlf != b"\r\n":
                return total, 400, "Malformed chunked upload (missing trailing CRLF after chunk data)."
        if total <= 0:
            return 0, 400, "Upload payload must be non-empty."
        return total, None, None
    finally:
        if has_deadline_api:
            rfile.set_deadline(prev_rfile_deadline, max_idle_sec=prev_rfile_idle)
        if has_timeout_api and sock is not None:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass


def _read_pin_commit_generation(conn: sqlite3.Connection) -> int:
    """Read monotonic pin_commit_generation counter from shared SQLite gdpr_meta (SW-V7-S2-M02)."""
    row = conn.execute("SELECT v FROM gdpr_meta WHERE k = 'pin_commit_generation'").fetchone()
    if row and row[0] is not None and str(row[0]).lstrip("-").isdigit():
        return int(row[0])
    return 0


def _bump_pin_commit_generation(conn: sqlite3.Connection) -> int:
    """Atomically increment monotonic pin_commit_generation inside an active BEGIN IMMEDIATE transaction."""
    new_gen = _read_pin_commit_generation(conn) + 1
    conn.execute(
        "INSERT INTO gdpr_meta(k, v) VALUES('pin_commit_generation', ?) "
        "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        (str(new_gen),),
    )
    return new_gen


class UploadRateLimiter:
    """
    Thread-safe SQLite-persisted atomic upload quota, pinned-storage cap & orphan-pin tracker.
    - Tracks in-flight reservations atomically (reserve / add_streamed_bytes / commit / release)
      so concurrent uploads from the same EOA strictly stay <= 1x configured limits.
    - Enforces per-signer hourly count & byte caps, global hourly byte budget, and global pinned byte cap
      across BOTH pending AND anchored pins (using persistent tracked_pins + optional live Kubo repo/stat).
    - Persists pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at) for Orphan-Pin TTL GC.
    """

    def __init__(
        self,
        max_uploads_per_hour: int = DEFAULT_MAX_UPLOADS_PER_HOUR,
        max_bytes_per_hour: int = DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR,
        max_global_bytes_per_hour: int = DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR,
        max_total_pinned_bytes: int = DEFAULT_MAX_TOTAL_PINNED_BYTES,
        max_uploads_per_ip_per_hour: int | None = None,
        max_bytes_per_ip_per_hour: int | None = None,
        window_sec: int = 3600,
        max_tracked_addresses: int = 10000,
        db_path: str = ":memory:",
        kubo_adapter=None,
        first_registrant_lookup=None,
    ):
        self._max_uploads = max(1, int(max_uploads_per_hour))
        self._max_bytes = max(1024, int(max_bytes_per_hour))
        self._max_global_bytes = max(1024, int(max_global_bytes_per_hour))
        self._max_total_pinned = max(1024, int(max_total_pinned_bytes))
        self._max_uploads_per_ip = (
            max(1, int(max_uploads_per_ip_per_hour))
            if max_uploads_per_ip_per_hour is not None
            else None
        )
        self._max_bytes_per_ip = (
            max(1024, int(max_bytes_per_ip_per_hour))
            if max_bytes_per_ip_per_hour is not None
            else None
        )
        self._window = max(60, int(window_sec))
        self._max_addrs = max(100, int(max_tracked_addresses))
        self._db_path = str(db_path or ":memory:")
        self._kubo_adapter = kubo_adapter
        self._first_registrant_lookup = first_registrant_lookup
        self._repo_stat_bytes_cache: int | None = None
        self._repo_stat_mono: float = 0.0
        self._lock = threading.Lock()
        self._conn = _open_sqlite_db(self._db_path)
        self._inflight: dict[str, dict] = {}
        self._inflight_mh_claims: dict[str, tuple[str, set[str]]] = {}
        self._inflight_sha_claims: dict[str, tuple[str, set[str]]] = {}
        self._rollback_guards: dict[str, tuple[str, str]] = {}
        self._commit_rollback_verdict: dict[str, bool] = {}
        self._commit_reject_reason: dict[str, str] = {}
        self._deferred_rollback_cids: dict[str, set[str]] = {}
        self._token_deferred_rollbacks: dict[str, list[tuple[str, str]]] = {}
        self._is_sha_revoked_fn = None
        self._res_seq = 0
        self._quota_epoch = 0
        with self._lock, _sqlite_write_tx(self._conn):
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gdpr_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS upload_quota_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    address TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    ts INTEGER NOT NULL,
                    client_ip TEXT NOT NULL DEFAULT ''
                )
                """
            )
            _ensure_column(self._conn, "upload_quota_events", "client_ip", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_upload_quota_ts ON upload_quota_events(ts)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_upload_quota_addr_ts ON upload_quota_events(address, ts)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_upload_quota_ip_ts ON upload_quota_events(client_ip, ts)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_uploads (
                    cid TEXT PRIMARY KEY,
                    multihash TEXT NOT NULL,
                    uploader TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    uploaded_at INTEGER NOT NULL,
                    sha256 TEXT NOT NULL DEFAULT ''
                )
                """
            )
            _ensure_column(self._conn, "pending_uploads", "sha256", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pending_uploads_at ON pending_uploads(uploaded_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pending_uploads_sha256 ON pending_uploads(sha256)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tracked_pins (
                    cid TEXT PRIMARY KEY,
                    multihash TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    pinned_at INTEGER NOT NULL,
                    sha256 TEXT NOT NULL DEFAULT ''
                )
                """
            )
            _ensure_column(self._conn, "tracked_pins", "sha256", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_tracked_pins_mh ON tracked_pins(multihash)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_tracked_pins_sha256 ON tracked_pins(sha256)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS upload_provenance (
                    multihash TEXT PRIMARY KEY,
                    uploader TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    sha256 TEXT NOT NULL DEFAULT '',
                    sha_verified INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            _ensure_column(self._conn, "upload_provenance", "sha256", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_upload_provenance_sha256 ON upload_provenance(sha256)"
            )
            _migrate_upload_provenance_sha_verified(self._conn)
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_provenance_purges (
                    multihash TEXT PRIMARY KEY,
                    queued_at REAL NOT NULL,
                    leaf_only INTEGER NOT NULL DEFAULT 0,
                    owner_filter TEXT NOT NULL DEFAULT ''
                )
                """
            )
            _ensure_column(self._conn, "pending_provenance_purges", "leaf_only", "INTEGER NOT NULL DEFAULT 0")
            _ensure_column(self._conn, "pending_provenance_purges", "owner_filter", "TEXT NOT NULL DEFAULT ''")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gdpr_erased_shas (
                    sha256 TEXT PRIMARY KEY,
                    canonical_owner TEXT NOT NULL,
                    erased_at INTEGER NOT NULL,
                    erasure_rev INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            _ensure_column(self._conn, "gdpr_erased_shas", "erasure_rev", "INTEGER NOT NULL DEFAULT 1")

    def _prune_locked(self, cutoff: int) -> None:
        self._conn.execute("DELETE FROM upload_quota_events WHERE ts < ?", (int(cutoff),))

    def _get_kubo_repo_bytes(self) -> int:
        stat_fn = getattr(self._kubo_adapter, "repo_stat_bytes", None)
        if not callable(stat_fn):
            return 0
        now_m = time.monotonic()
        with self._lock:
            if self._repo_stat_bytes_cache is not None and (now_m - self._repo_stat_mono) < 5.0:
                return self._repo_stat_bytes_cache
        try:
            val = stat_fn()
            if val is not None and int(val) >= 0:
                parsed = int(val)
                with self._lock:
                    self._repo_stat_bytes_cache = parsed
                    self._repo_stat_mono = time.monotonic()
                return parsed
        except Exception:
            pass
        with self._lock:
            return self._repo_stat_bytes_cache or 0

    def invalidate_repo_stat_cache(self) -> None:
        with self._lock:
            self._repo_stat_mono = 0.0

    def _usage_locked(
        self,
        addr_key: str,
        cutoff: int,
        kubo_repo_bytes: int = 0,
        client_ip: str = "",
    ) -> tuple[int, int, int, int, int, int]:
        # Pure read-only SELECTs here (NEVER execute DELETE in read/reserve path so we never
        # hold an open SQLite write transaction across network I/O and block NonceStore).
        row_addr = self._conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM upload_quota_events WHERE address = ? AND ts >= ?",
            (addr_key, int(cutoff)),
        ).fetchone()
        addr_count = int(row_addr[0])
        addr_bytes = int(row_addr[1])
        ip_key = str(client_ip or "").strip().lower()
        track_ip = bool(ip_key and ip_key != "unknown")
        ip_count = 0
        ip_bytes = 0
        if track_ip and (self._max_uploads_per_ip is not None or self._max_bytes_per_ip is not None):
            row_ip = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM upload_quota_events WHERE client_ip = ? AND ts >= ?",
                (ip_key, int(cutoff)),
            ).fetchone()
            ip_count = int(row_ip[0])
            ip_bytes = int(row_ip[1])
        global_bytes = int(
            self._conn.execute(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM upload_quota_events WHERE ts >= ?",
                (int(cutoff),),
            ).fetchone()[0]
        )
        tracked_pinned_bytes = int(
            self._conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM tracked_pins").fetchone()[0]
        )
        pending_pinned_bytes = int(
            self._conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM pending_uploads").fetchone()[0]
        )
        pinned_bytes = max(tracked_pinned_bytes, pending_pinned_bytes, int(kubo_repo_bytes or 0))
        for info in self._inflight.values():
            r_bytes = int(info["bytes"])
            global_bytes += r_bytes
            pinned_bytes += r_bytes
            if info["address"] == addr_key:
                addr_count += 1
                addr_bytes += r_bytes
            if track_ip and info.get("client_ip") == ip_key:
                ip_count += 1
                ip_bytes += r_bytes
        return addr_count, addr_bytes, global_bytes, pinned_bytes, ip_count, ip_bytes

    def set_first_registrant_lookup(self, lookup_fn) -> None:
        with self._lock:
            self._first_registrant_lookup = lookup_fn

    def set_sha_revoked_lookup(self, lookup_fn) -> None:
        with self._lock:
            self._is_sha_revoked_fn = lookup_fn

    def pop_commit_reject_reason(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            return self._commit_reject_reason.pop(token, None)

    def _resolve_onchain_provenance_for_mh(self, mh: str, addr_key: str) -> tuple[bool, str | None, set[str]]:
        """
        Query on-chain First-Registrant Ownership (outside self._lock) before mutating upload_provenance.
        Returns (caller_allowed, canonical_provenance_owner_or_None, allowed_owner_set).
        """
        if not mh:
            return True, None, set()
        with self._lock:
            lookup = self._first_registrant_lookup
        if not callable(lookup):
            return True, None, set()
        owner_obj = getattr(lookup, "__self__", None)
        snap_fn = getattr(owner_obj, "get_upload_provenance_snapshot", None) if owner_obj is not None else None
        if callable(snap_fn):
            try:
                first_reg, _, _, snap_ok, snap_incomplete_dag = snap_fn(
                    mh, None, allow_authoritative_refresh=True
                )
            except Exception:
                return False, None, set()
            if not snap_ok or snap_incomplete_dag:
                return False, None, set()
            if not first_reg:
                return True, None, set()
        else:
            try:
                first_reg = lookup(mh, allow_authoritative_refresh=True)
            except TypeError:
                try:
                    first_reg = lookup(mh)
                except Exception:
                    return False, None, set()
            except Exception:
                return False, None, set()
            if not first_reg:
                last_ok_fn = getattr(owner_obj, "last_refresh_succeeded", None)
                if callable(last_ok_fn):
                    try:
                        if not last_ok_fn():
                            return False, None, set()
                    except Exception:
                        return False, None, set()
                incomp_fn = getattr(owner_obj, "has_incomplete_dag_refs", None)
                if callable(incomp_fn):
                    try:
                        if incomp_fn():
                            return False, None, set()
                    except Exception:
                        return False, None, set()
                return True, None, set()
        if len(first_reg) >= 3:
            _, earliest_owner, earliest_creator = first_reg[0], str(first_reg[1] or "").strip().lower(), str(first_reg[2] or "").strip().lower()
        else:
            _, earliest_owner = first_reg[0], str(first_reg[1] or "").strip().lower()
            earliest_creator = ""
        canonical_prov = earliest_creator or earliest_owner or None
        allowed = {a for a in (earliest_owner, earliest_creator) if a}
        caller_ok = (not allowed) or (addr_key in allowed)
        return caller_ok, canonical_prov, allowed

    def reserve(
        self,
        address: str,
        estimated_bytes: int,
        now_ts: int,
        *,
        client_ip: str = "",
    ) -> tuple[bool, str, str | None]:
        """Atomically check and reserve upload slot + estimated bytes for an in-flight upload (per-signer, per-IP & global)."""
        addr_key = str(address).lower()
        ip_key = str(client_ip or "").strip().lower()
        if ip_key == "unknown":
            ip_key = ""
        est = max(0, int(estimated_bytes))
        cutoff = int(now_ts) - self._window
        kubo_repo_bytes = self._get_kubo_repo_bytes()
        with self._lock:
            addr_count, addr_bytes, global_bytes, pinned_bytes, ip_count, ip_bytes = self._usage_locked(
                addr_key, cutoff, kubo_repo_bytes=kubo_repo_bytes, client_ip=ip_key
            )
            if addr_count + 1 > self._max_uploads:
                return False, f"Upload rate limit exceeded ({self._max_uploads} uploads/hour per signer).", None
            if addr_bytes + est > self._max_bytes:
                return False, f"Hourly upload byte quota exceeded ({self._max_bytes} bytes/hour per signer).", None
            if ip_key and self._max_uploads_per_ip is not None and ip_count + 1 > self._max_uploads_per_ip:
                return False, f"Per-IP hourly upload count quota exceeded ({self._max_uploads_per_ip} uploads/hour per IP).", None
            if ip_key and self._max_bytes_per_ip is not None and ip_bytes + est > self._max_bytes_per_ip:
                return False, f"Per-IP hourly upload byte quota exceeded ({self._max_bytes_per_ip} bytes/hour per IP).", None
            if global_bytes + est > self._max_global_bytes:
                return False, f"Global hourly upload byte budget exceeded ({self._max_global_bytes} bytes/hour).", None
            if pinned_bytes + est > self._max_total_pinned:
                return False, f"Global pinned storage byte cap exceeded ({self._max_total_pinned} bytes).", None
            self._res_seq += 1
            self._quota_epoch += 1
            token = f"res_{self._res_seq}"
            headrooms = [
                self._max_bytes - (addr_bytes + est),
                self._max_global_bytes - (global_bytes + est),
                self._max_total_pinned - (pinned_bytes + est),
            ]
            if ip_key and self._max_bytes_per_ip is not None:
                headrooms.append(self._max_bytes_per_ip - (ip_bytes + est))
            remaining_headroom = min(headrooms)
            self._inflight[token] = {
                "address": addr_key,
                "client_ip": ip_key,
                "bytes": est,
                "db_checked_epoch": self._quota_epoch,
                "db_batch_remaining": min(CHUNK_QUOTA_BATCH_BYTES, max(0, remaining_headroom)),
                "unverified_batch_bytes": 0,
            }
            return True, "ok", token

    def add_streamed_bytes(
        self,
        token: str,
        delta_bytes: int,
        now_ts: int,
        *,
        force_check: bool = False,
    ) -> tuple[bool, str]:
        """
        Atomically expand an in-flight chunked upload reservation before spooling the next chunk.
        Uses epoch-invalidated in-memory headroom batching (every >= 256 KiB) to avoid firing
        4 SQLite SELECT queries on every tiny HTTP chunk while preserving exact atomic caps.
        """
        delta = max(0, int(delta_bytes))
        if delta == 0 and not force_check:
            return True, "ok"
        with self._lock:
            info = self._inflight.get(token)
            if info is None:
                return False, "Upload reservation expired or invalid."
            if (
                not force_check
                and delta > 0
                and info.get("db_checked_epoch") == self._quota_epoch
                and info.get("db_batch_remaining", 0) >= delta
                and (info.get("unverified_batch_bytes", 0) + delta) < CHUNK_QUOTA_BATCH_BYTES
            ):
                info["bytes"] += delta
                info["db_batch_remaining"] -= delta
                info["unverified_batch_bytes"] += delta
                return True, "ok"

        cutoff = int(now_ts) - self._window
        kubo_repo_bytes = self._get_kubo_repo_bytes()
        with self._lock:
            info = self._inflight.get(token)
            if info is None:
                return False, "Upload reservation expired or invalid."
            addr_key = info["address"]
            ip_key = str(info.get("client_ip") or "")
            _, addr_bytes, global_bytes, pinned_bytes, _, ip_bytes = self._usage_locked(
                addr_key, cutoff, kubo_repo_bytes=kubo_repo_bytes, client_ip=ip_key
            )
            if addr_bytes + delta > self._max_bytes:
                return False, f"Hourly upload byte quota exceeded ({self._max_bytes} bytes/hour per signer)."
            if ip_key and self._max_bytes_per_ip is not None and ip_bytes + delta > self._max_bytes_per_ip:
                return False, f"Per-IP hourly upload byte quota exceeded ({self._max_bytes_per_ip} bytes/hour per IP)."
            if global_bytes + delta > self._max_global_bytes:
                return False, f"Global hourly upload byte budget exceeded ({self._max_global_bytes} bytes/hour)."
            if pinned_bytes + delta > self._max_total_pinned:
                return False, f"Global pinned storage byte cap exceeded ({self._max_total_pinned} bytes)."
            info["bytes"] += delta
            if len(self._inflight) > 1:
                self._quota_epoch += 1
            headrooms = [
                self._max_bytes - (addr_bytes + delta),
                self._max_global_bytes - (global_bytes + delta),
                self._max_total_pinned - (pinned_bytes + delta),
            ]
            if ip_key and self._max_bytes_per_ip is not None:
                headrooms.append(self._max_bytes_per_ip - (ip_bytes + delta))
            remaining_headroom = min(headrooms)
            info["db_batch_remaining"] = min(CHUNK_QUOTA_BATCH_BYTES, max(0, remaining_headroom))
            info["unverified_batch_bytes"] = 0
            info["db_checked_epoch"] = self._quota_epoch
            return True, "ok"

    def verify_streamed_quota(self, token: str, now_ts: int) -> tuple[bool, str]:
        """Run an authoritative final SQLite + Kubo quota verification before committing a chunked upload."""
        return self.add_streamed_bytes(token, 0, now_ts, force_check=True)

    def _release_mh_claim_locked(self, token: str | None) -> None:
        if not token:
            return
        empty_mhs = []
        for mh_key, (owner_l, tokens) in self._inflight_mh_claims.items():
            if token in tokens:
                tokens.discard(token)
                if not tokens:
                    empty_mhs.append(mh_key)
        for mh_key in empty_mhs:
            self._inflight_mh_claims.pop(mh_key, None)
        empty_shas = []
        for sha_key, (owner_l, tokens) in self._inflight_sha_claims.items():
            if token in tokens:
                tokens.discard(token)
                if not tokens:
                    empty_shas.append(sha_key)
        for sha_key in empty_shas:
            self._inflight_sha_claims.pop(sha_key, None)

    def _is_new_unshared_claim_locked(self, token: str, multihash: str | None) -> bool:
        mh = str(multihash or "").strip()
        info = self._inflight.get(token)
        if info is None or not bool(info.get("is_new_pin_claim", False)):
            return False
        if mh:
            claim = self._inflight_mh_claims.get(mh)
            if claim is not None and len(claim[1] - {token}) > 0:
                return False
        return True

    def mark_gc_pending(self) -> None:
        """Persist gc_pending='1' and increment monotonic gc_generation in shared SQLite gdpr_meta."""
        with self._lock, _sqlite_write_tx(self._conn):
            row = self._conn.execute(
                "SELECT v FROM gdpr_meta WHERE k = 'gc_generation'"
            ).fetchone()
            cur_gen = int(row[0]) if row and str(row[0]).lstrip("-").isdigit() else 0
            new_gen = cur_gen + 1
            self._conn.executemany(
                "INSERT INTO gdpr_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                [("gc_pending", "1"), ("gc_generation", str(new_gen))],
            )

    def is_new_unshared_claim(self, token: str, multihash: str | None) -> bool:
        """
        Return True ONLY if `token` acquired a brand-new, unanchored, untracked, non-concurrent
        claim for `multihash` (so a post-pin commit fault may safely roll back its own new pin
        without ever unpinning an active on-chain dataset, previously committed upload, or
        same-owner concurrent upload).
        """
        with self._lock:
            return self._is_new_unshared_claim_locked(token, multihash)

    def has_inflight_mh(self, multihash: str | None) -> bool:
        """Return True if any upload reservation or rollback guard is currently in-flight for `multihash`."""
        mh = str(multihash or "").strip()
        if not mh:
            return False
        with self._lock:
            claim = self._inflight_mh_claims.get(mh)
            return bool(claim is not None and len(claim[1]) > 0)

    def _collect_emptying_deferred_locked(self, token: str | None) -> list[tuple[str, str]]:
        """
        Collect deferred GDPR rollback (multihash, cid) pairs for every multihash where `token`
        is the LAST active holder in `_inflight_mh_claims`, plus any pairs already staged for `token`.
        """
        if not token:
            return []
        collected: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for pair in self._token_deferred_rollbacks.pop(token, []):
            if pair not in seen:
                seen.add(pair)
                collected.append(pair)
        for mh_key, (_owner_l, tokens) in self._inflight_mh_claims.items():
            if token in tokens and len(tokens - {token}) == 0:
                cids_set = self._deferred_rollback_cids.pop(mh_key, None)
                if cids_set:
                    for c in sorted(cids_set):
                        pair = (mh_key, c)
                        if pair not in seen:
                            seen.add(pair)
                            collected.append(pair)
        return collected

    def drain_deferred_rollbacks(self, token: str | None) -> list[tuple[str, str]]:
        """
        Atomically pop any deferred GDPR rollback (multihash, cid) pairs owed when `token` is the
        last holder exiting `_inflight_mh_claims`, keeping a rollback guard active on `token`
        until `release_rollback_guard(token)` completes.
        """
        if not token:
            return []
        with self._lock:
            pending = self._collect_emptying_deferred_locked(token)
            if pending and token not in self._rollback_guards:
                info = self._inflight.get(token)
                sha = str(info.get("content_sha256") or "") if isinstance(info, dict) else ""
                self._rollback_guards[token] = (pending[0][0], sha)
            return pending

    def acquire_rollback_eligibility(self, token: str, multihash: str | None) -> bool:
        """
        Atomically resolve whether `token` is permitted to roll back a Kubo pin after a commit()
        fault, while keeping the per-multihash rollback guard active until release_rollback_guard().
        Eliminates both the pre-commit snapshot TOCTOU race and premature claim release before unpin.
        """
        mh = str(multihash or "").strip()
        with self._lock:
            if token in self._commit_rollback_verdict:
                return bool(self._commit_rollback_verdict.pop(token))
            can_rb = self._is_new_unshared_claim_locked(token, mh)
            info = self._inflight.pop(token, None)
            sha = str(info.get("content_sha256") or "") if isinstance(info, dict) else ""
            deferred = self._collect_emptying_deferred_locked(token)
            if deferred:
                self._token_deferred_rollbacks[token] = deferred
            if (can_rb or deferred) and (mh or sha or deferred):
                self._rollback_guards[token] = (mh or (deferred[0][0] if deferred else ""), sha)
            else:
                self._release_mh_claim_locked(token)
            self._quota_epoch += 1
            return can_rb

    def release_rollback_guard(self, token: str | None) -> None:
        """Release any active rollback guard and in-flight multihash/sha claims after unpin finishes."""
        if not token:
            return
        with self._lock:
            self._commit_rollback_verdict.pop(token, None)
            self._commit_reject_reason.pop(token, None)
            self._token_deferred_rollbacks.pop(token, None)
            if token in self._rollback_guards:
                self._rollback_guards.pop(token, None)
                self._release_mh_claim_locked(token)
                self._quota_epoch += 1

    def has_persisted_pin(self, multihash: str | None) -> bool | None:
        """
        Check whether `multihash` currently has a persisted active pin row in tracked_pins or pending_uploads.
        Returns True if persisted, False if absent, or None if SQLite could not be queried (fail-closed).
        """
        mh = str(multihash or "").strip()
        if not mh:
            return False
        try:
            with self._lock:
                t_row = self._conn.execute(
                    "SELECT 1 FROM tracked_pins WHERE multihash = ? LIMIT 1",
                    (mh,),
                ).fetchone()
                if t_row is not None:
                    return True
                p_row = self._conn.execute(
                    "SELECT 1 FROM pending_uploads WHERE multihash = ? LIMIT 1",
                    (mh,),
                ).fetchone()
                return p_row is not None
        except Exception:
            return None

    def has_persisted_provenance_or_pin(self, multihash: str | None) -> bool | None:
        """
        Check whether `multihash` already has a persisted row in upload_provenance or tracked_pins.
        Returns True if persisted, False if absent, or None if SQLite could not be queried.
        """
        mh = str(multihash or "").strip()
        if not mh:
            return False
        try:
            with self._lock:
                p_row = self._conn.execute(
                    "SELECT 1 FROM upload_provenance WHERE multihash = ? AND sha_verified > 0 LIMIT 1",
                    (mh,),
                ).fetchone()
                if p_row is not None:
                    return True
                t_row = self._conn.execute(
                    "SELECT 1 FROM tracked_pins WHERE multihash = ? LIMIT 1",
                    (mh,),
                ).fetchone()
                return t_row is not None
        except Exception:
            return None

    def try_claim_upload_provenance(
        self,
        token: str,
        multihash: str,
        caller_address: str,
        *,
        first_info: tuple[int, str, str] | None = None,
        content_sha256: str | None = None,
        first_sha_info: tuple[int, str, str, int] | None = None,
        sha_revoked: bool = False,
        now_ts: int,
    ) -> tuple[bool, int, str, str | None, set[str]]:
        """
        Atomically verify on-chain + SQLite upload provenance against BOTH canonical multihash AND
        codec-independent content SHA-256, and acquire in-flight claims BEFORE writing any block to
        Kubo. Prevents dual-200 concurrent duplicate races, cross-codec (dag-pb CIDv0 vs raw-leaves
        CIDv1) provenance hijacks, and GDPR Art. 17 pin-retention bypasses.
        Returns (allowed, http_status, reason, canonical_prov, allowed_owners).
        """
        mh = str(multihash or "").strip()
        sha = _normalize_sha256_hex(content_sha256)
        caller_l = str(caller_address or "").strip().lower()
        if not mh and not sha:
            return True, 200, "ok", None, set()

        if sha and sha_revoked:
            return (
                False,
                403,
                "Content SHA-256 matches a GDPR-revoked dataset; cross-codec re-upload rejected.",
                None,
                set(),
            )

        canonical_prov: str | None = None
        allowed_owners: set[str] = set()
        if first_info is not None:
            if len(first_info) >= 3:
                earliest_owner = str(first_info[1] or "").strip().lower()
                earliest_creator = str(first_info[2] or "").strip().lower()
            else:
                earliest_owner = str(first_info[1] or "").strip().lower()
                earliest_creator = ""
            canonical_prov = earliest_creator or earliest_owner or None
            allowed_owners = {a for a in (earliest_owner, earliest_creator) if a}

        sha_canonical_prov: str | None = None
        sha_allowed_owners: set[str] = set()
        if first_sha_info is not None:
            s_owner = str(first_sha_info[1] or "").strip().lower()
            s_creator = str(first_sha_info[2] or "").strip().lower() if len(first_sha_info) >= 3 else ""
            sha_canonical_prov = s_creator or s_owner or None
            sha_allowed_owners = {a for a in (s_owner, s_creator) if a}

        with self._lock:
            # Guard against racing with an active Kubo unpin rollback on the same multihash or sha256
            if mh:
                ex_mh_claim = self._inflight_mh_claims.get(mh)
                if ex_mh_claim is not None and any(t in self._rollback_guards for t in ex_mh_claim[1]):
                    return (
                        False,
                        503,
                        "CID rollback in progress; retry upload shortly.",
                        ex_mh_claim[0],
                        {ex_mh_claim[0]},
                    )
            if sha:
                ex_sha_claim = self._inflight_sha_claims.get(sha)
                if ex_sha_claim is not None and any(t in self._rollback_guards for t in ex_sha_claim[1]):
                    return (
                        False,
                        503,
                        "Content rollback in progress; retry upload shortly.",
                        ex_sha_claim[0],
                        {ex_sha_claim[0]},
                    )

            # 1. Cross-codec content SHA-256 provenance & GDPR tombstone enforcement
            # (blocks dag-pb CIDv0 <-> raw-leaves CIDv1 bypass, V2B unverified backfill poisoning,
            #  and post-GC front-runner resurrection)
            pre_stream_erased_at: int | None = None
            pre_stream_erasure_rev: int | None = None
            earliest_verified_sha_owner: str | None = None
            if sha:
                erased_row = self._conn.execute(
                    "SELECT canonical_owner, erased_at, erasure_rev FROM gdpr_erased_shas WHERE sha256 = ?",
                    (sha,),
                ).fetchone()
                if erased_row is not None:
                    erased_owner = str(erased_row[0] or "").strip().lower()
                    has_active_owner_ds = bool(
                        first_sha_info is not None
                        and int(first_sha_info[3]) != 2
                        and (not erased_owner or erased_owner in sha_allowed_owners)
                    )
                    if not has_active_owner_ds:
                        return (
                            False,
                            403,
                            "Content SHA-256 was permanently erased under GDPR Art. 17; re-upload rejected.",
                            erased_owner or None,
                            set(),
                        )
                    pre_stream_erased_at = int(erased_row[1]) if erased_row[1] is not None else 0
                    pre_stream_erasure_rev = int(erased_row[2]) if len(erased_row) > 2 and erased_row[2] is not None else 1
                # BOOST-H01 defense: ONLY consult cryptographically gateway-verified (sha_verified = 1)
                # rows ordered earliest-first; NEVER union unverified on-chain backfills into eff_sha_allowed!
                sha_rows = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
                    "ORDER BY created_at ASC, rowid ASC",
                    (sha,),
                ).fetchall()
                verified_sha_uploaders = [str(r[0]).strip().lower() for r in sha_rows if r and r[0]]
                earliest_verified_sha_owner = verified_sha_uploaders[0] if verified_sha_uploaders else None
                if first_sha_info is not None:
                    if earliest_verified_sha_owner is not None:
                        if earliest_verified_sha_owner in sha_allowed_owners:
                            eff_sha_allowed = {a for a in (sha_canonical_prov, *sha_allowed_owners) if a}
                        else:
                            # Gateway-verified uploader strictly beats unverified on-chain hash claims
                            eff_sha_allowed = {earliest_verified_sha_owner}
                    else:
                        eff_sha_allowed = {a for a in (sha_canonical_prov, *sha_allowed_owners) if a}
                    if eff_sha_allowed and caller_l not in eff_sha_allowed:
                        return (
                            False,
                            403,
                            "Content SHA-256 is already anchored on-chain by another dataset owner (cross-codec provenance hijack rejected).",
                            earliest_verified_sha_owner or sha_canonical_prov,
                            eff_sha_allowed,
                        )
                elif earliest_verified_sha_owner is not None and caller_l != earliest_verified_sha_owner:
                    return (
                        False,
                        403,
                        "Content SHA-256 upload provenance already belongs to another authenticated uploader (cross-codec hijack rejected).",
                        earliest_verified_sha_owner,
                        {earliest_verified_sha_owner},
                    )
                existing_sha_claim = self._inflight_sha_claims.get(sha)
                if existing_sha_claim is not None and existing_sha_claim[0] != caller_l:
                    return (
                        False,
                        403,
                        "Content SHA-256 upload provenance is currently claimed by another concurrent uploader.",
                        existing_sha_claim[0],
                        {existing_sha_claim[0]},
                    )

            # 2. Canonical multihash provenance enforcement (strictly sha_verified > 0; ignore unverified backfills!)
            existing_prov = None
            already_tracked = False
            if mh:
                row = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0",
                    (mh,),
                ).fetchone()
                existing_prov = str(row[0]).strip().lower() if row and row[0] else None

                if first_info is not None:
                    if existing_prov is not None:
                        if existing_prov in allowed_owners:
                            eff_allowed = {a for a in (canonical_prov, *allowed_owners) if a}
                        else:
                            # Gateway-authenticated provenance strictly beats unverified on-chain claims
                            eff_allowed = {existing_prov}
                    else:
                        eff_allowed = {a for a in (canonical_prov, *allowed_owners) if a}
                    if eff_allowed and caller_l not in eff_allowed:
                        return (
                            False,
                            403,
                            "CID multihash is already anchored on-chain by another dataset owner (post-anchor provenance hijack rejected).",
                            existing_prov or canonical_prov,
                            eff_allowed,
                        )
                elif existing_prov and caller_l != existing_prov:
                    return (
                        False,
                        403,
                        "CID multihash upload provenance already belongs to another authenticated uploader.",
                        existing_prov,
                        {existing_prov},
                    )

                already_tracked = (
                    self._conn.execute(
                        "SELECT 1 FROM tracked_pins WHERE multihash = ? LIMIT 1",
                        (mh,),
                    ).fetchone()
                    is not None
                )

                existing_claim = self._inflight_mh_claims.get(mh)
                if existing_claim is not None:
                    claim_owner, claim_tokens = existing_claim
                    if claim_owner != caller_l:
                        return (
                            False,
                            403,
                            "CID multihash upload provenance is currently claimed by another concurrent uploader.",
                            claim_owner,
                            {claim_owner},
                        )
                    claim_tokens.add(token)
                    # Shared concurrent same-owner upload: neither token may roll back the shared pin
                    for tok in claim_tokens:
                        tok_info = self._inflight.get(tok)
                        if tok_info is not None:
                            tok_info["is_new_pin_claim"] = False
                    is_new_pin_claim = False
                else:
                    self._inflight_mh_claims[mh] = (caller_l, {token})
                    is_new_pin_claim = (
                        first_info is None
                        and existing_prov is None
                        and not already_tracked
                    )
            else:
                is_new_pin_claim = True

            if sha:
                existing_sha_claim = self._inflight_sha_claims.get(sha)
                if existing_sha_claim is not None:
                    existing_sha_claim[1].add(token)
                else:
                    self._inflight_sha_claims[sha] = (caller_l, {token})

            eff_canonical_prov = canonical_prov or sha_canonical_prov
            eff_allowed_owners = allowed_owners | sha_allowed_owners

            cur_info = self._inflight.get(token)
            if cur_info is not None:
                cur_info["is_new_pin_claim"] = is_new_pin_claim
                cur_info["content_sha256"] = sha
                cur_info["pre_stream_erased_at"] = pre_stream_erased_at
                cur_info["pre_stream_erasure_rev"] = pre_stream_erasure_rev

            return True, 200, "ok", eff_canonical_prov, eff_allowed_owners

    def commit(
        self,
        token: str,
        actual_bytes: int,
        now_ts: int,
        *,
        cid: str | None = None,
        multihash: str | None = None,
        child_multihashes: set[str] | frozenset[str] | None = None,
        content_sha256: str | None = None,
        verified_onchain_provenance: tuple[bool, str | None, set[str]] | None = None,
        fallback_address: str | None = None,
        fallback_client_ip: str | None = None,
    ) -> bool:
        """
        Finalize an in-flight reservation into persistent SQLite quota history, tracked_pins &
        pending_uploads. Returns True when committed (including quota-only cid=None commits),
        or False when cid provenance was rejected under SQLite BEGIN IMMEDIATE isolation.
        On SQLite/write exceptions, computes rollback eligibility atomically under self._lock
        and retains the per-multihash rollback guard until release_rollback_guard() completes.
        """
        now = int(now_ts)
        actual = max(0, int(actual_bytes))
        cutoff = now - self._window
        with self._lock:
            info = self._inflight.get(token)
            if info is not None and info.get("address"):
                addr_key = info["address"]
            elif fallback_address:
                addr_key = str(fallback_address).strip().lower() or "unknown"
            else:
                addr_key = "unknown"
            ip_key = str(
                (info.get("client_ip") if info is not None else "")
                or fallback_client_ip
                or ""
            ).strip().lower()
            if ip_key == "unknown":
                ip_key = ""
            sha = _normalize_sha256_hex(
                content_sha256 if content_sha256 is not None else (info.get("content_sha256") if info else "")
            )
            pre_stream_erased_at = info.get("pre_stream_erased_at") if isinstance(info, dict) else None
            pre_stream_erasure_rev = info.get("pre_stream_erasure_rev") if isinstance(info, dict) else None
            sha_rev_lookup = self._is_sha_revoked_fn
        mh = (multihash or (_try_canonical_multihash(cid) if cid else "") or "").strip()
        can_claim_cid = True
        canonical_prov: str | None = None
        allowed_owners: set[str] = set()
        if cid and mh:
            if verified_onchain_provenance is not None:
                can_claim_cid, canonical_prov, allowed_owners = verified_onchain_provenance
            else:
                can_claim_cid, canonical_prov, allowed_owners = self._resolve_onchain_provenance_for_mh(mh, addr_key)

        # Check live in-memory revoked_shas outside self._lock (0 extra RPCs, zero lock-order inversion)
        sha_revoked_midstream = False
        if cid and sha and callable(sha_rev_lookup):
            try:
                sha_revoked_midstream = bool(sha_rev_lookup(sha))
            except Exception:
                sha_revoked_midstream = False

        cid_committed = True
        sha_erased_blocked = False
        with self._lock:
            try:
                with _sqlite_write_tx(self._conn):
                    self._prune_locked(cutoff)
                    self._conn.execute(
                        "INSERT INTO upload_quota_events(address, size_bytes, ts, client_ip) VALUES(?, ?, ?, ?)",
                        (addr_key, actual, now, ip_key),
                    )
                    if cid:
                        existing_prov = None
                        if mh:
                            row = self._conn.execute(
                                "SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0",
                                (mh,),
                            ).fetchone()
                            if row and row[0]:
                                existing_prov = str(row[0]).strip().lower()
                        earliest_verified_sha: str | None = None
                        if sha:
                            s_rows = self._conn.execute(
                                "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
                                "ORDER BY created_at ASC, rowid ASC",
                                (sha,),
                            ).fetchall()
                            verified_sha_owners = [str(r[0]).strip().lower() for r in s_rows if r and r[0]]
                            earliest_verified_sha = verified_sha_owners[0] if verified_sha_owners else None
                            er_row = self._conn.execute(
                                "SELECT canonical_owner, erased_at, erasure_rev FROM gdpr_erased_shas WHERE sha256 = ?",
                                (sha,),
                            ).fetchone()
                            if sha_revoked_midstream:
                                sha_erased_blocked = True
                            elif er_row is not None:
                                cur_erased_at = int(er_row[1]) if er_row[1] is not None else 0
                                cur_erasure_rev = int(er_row[2]) if len(er_row) > 2 and er_row[2] is not None else 1
                                # Never bypass a newly recorded mid-stream GDPR tombstone (even in the same wall-clock second!)
                                if (
                                    pre_stream_erased_at is None
                                    or cur_erased_at > int(pre_stream_erased_at)
                                    or pre_stream_erasure_rev is None
                                    or cur_erasure_rev > int(pre_stream_erasure_rev)
                                ):
                                    sha_erased_blocked = True
                        sha_allows_caller = (
                            (not sha_erased_blocked)
                            and (
                                (earliest_verified_sha is None)
                                or (addr_key == earliest_verified_sha)
                                or (
                                    bool(allowed_owners)
                                    and earliest_verified_sha in allowed_owners
                                    and addr_key in allowed_owners
                                )
                            )
                        )
                        prov_allows_caller = (
                            can_claim_cid
                            and sha_allows_caller
                            and (
                                existing_prov is None
                                or existing_prov == addr_key
                                or (
                                    bool(allowed_owners)
                                    and existing_prov in allowed_owners
                                    and addr_key in allowed_owners
                                )
                            )
                        )
                        if prov_allows_caller:
                            self._conn.execute(
                                """
                                INSERT INTO pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at, sha256)
                                VALUES(?, ?, ?, ?, ?, ?)
                                ON CONFLICT(cid) DO UPDATE SET
                                    multihash = excluded.multihash,
                                    size_bytes = excluded.size_bytes,
                                    uploaded_at = excluded.uploaded_at,
                                    sha256 = CASE
                                        WHEN excluded.sha256 != '' THEN excluded.sha256
                                        ELSE pending_uploads.sha256
                                    END
                                """,
                                (cid, mh, addr_key, actual, now, sha),
                            )
                            self._conn.execute(
                                """
                                INSERT INTO tracked_pins(cid, multihash, size_bytes, pinned_at, sha256)
                                VALUES(?, ?, ?, ?, ?)
                                ON CONFLICT(cid) DO UPDATE SET
                                    multihash = excluded.multihash,
                                    size_bytes = excluded.size_bytes,
                                    pinned_at = excluded.pinned_at,
                                    sha256 = CASE
                                        WHEN excluded.sha256 != '' THEN excluded.sha256
                                        ELSE tracked_pins.sha256
                                    END
                                """,
                                (cid, mh, actual, now, sha),
                            )
                            eff_prov_owner = canonical_prov or (addr_key if addr_key and addr_key != "unknown" else "")
                            if mh and eff_prov_owner:
                                self._conn.execute(
                                    """
                                    INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified)
                                    VALUES(?, ?, ?, ?, ?)
                                    ON CONFLICT(multihash) DO UPDATE SET
                                        uploader = CASE
                                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.uploader
                                            ELSE upload_provenance.uploader
                                        END,
                                        created_at = CASE
                                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.created_at
                                            ELSE MAX(upload_provenance.created_at, excluded.created_at)
                                        END,
                                        sha256 = CASE
                                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.sha256
                                            WHEN excluded.sha_verified = 1 AND excluded.sha256 != '' THEN excluded.sha256
                                            WHEN upload_provenance.sha256 = '' AND excluded.sha256 != '' THEN excluded.sha256
                                            ELSE upload_provenance.sha256
                                        END,
                                        sha_verified = CASE
                                            WHEN upload_provenance.sha_verified = 1 OR excluded.sha_verified = 1 THEN 1
                                            WHEN upload_provenance.sha_verified = 2 OR excluded.sha_verified = 2 THEN 2
                                            ELSE 0
                                        END
                                    """,
                                    (mh, eff_prov_owner, float(now), sha, 1 if sha else 2),
                                )
                            if mh:
                                self._conn.execute(
                                    "DELETE FROM pending_provenance_purges WHERE multihash = ?",
                                    (mh,),
                                )
                            # V4-S2-M1 / V5-S2-M1 / Wave 7 / SW-V7-S2-M02: Bind UnixFS DAG-PB child leaf multihashes to the
                            # uploader's gateway-authenticated provenance (`sha_verified = 2`: SIWE-authenticated DAG child leaf,
                            # distinct from `0` unverified on-chain backfills and `1` full-bytes SHA-256 verified rows).
                            # Overwrites stale unverified `sha_verified = 0` backfills AND atomically transfers ownership when
                            # an existing `sha_verified = 2` leaf row is queued for leaf_only provenance purge by its prior revoked
                            # owner (closing T4b sequential cross-owner leaf corruption), while preserving active `1` / `2` rows.
                            if child_multihashes and eff_prov_owner:
                                for cmh in child_multihashes:
                                    clean_cmh = str(cmh or "").strip()
                                    if clean_cmh and clean_cmh != mh:
                                        existing_cmh = self._conn.execute(
                                            "SELECT uploader, sha_verified FROM upload_provenance WHERE multihash = ?",
                                            (clean_cmh,),
                                        ).fetchone()
                                        if existing_cmh is not None:
                                            ex_up = str(existing_cmh[0] or "").strip().lower()
                                            ex_ver = int(existing_cmh[1] or 0)
                                            if ex_ver == 2 and ex_up != eff_prov_owner:
                                                pq_row = self._conn.execute(
                                                    "SELECT leaf_only, owner_filter FROM pending_provenance_purges WHERE multihash = ?",
                                                    (clean_cmh,),
                                                ).fetchone()
                                                if pq_row is not None and int(pq_row[0] or 0) == 1:
                                                    pq_owners = {
                                                        o.strip().lower()
                                                        for o in str(pq_row[1] or "").split(",")
                                                        if o.strip()
                                                    }
                                                    if (not pq_owners) or (ex_up in pq_owners):
                                                        self._conn.execute(
                                                            "UPDATE upload_provenance SET uploader = ?, created_at = ?, sha256 = '', sha_verified = 2 WHERE multihash = ?",
                                                            (eff_prov_owner, float(now), clean_cmh),
                                                        )
                                                        self._conn.execute(
                                                            "DELETE FROM pending_provenance_purges WHERE multihash = ?",
                                                            (clean_cmh,),
                                                        )
                                        self._conn.execute(
                                            """
                                            INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified)
                                            VALUES(?, ?, ?, '', 2)
                                            ON CONFLICT(multihash) DO UPDATE SET
                                                uploader = CASE
                                                    WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.uploader
                                                    ELSE upload_provenance.uploader
                                                END,
                                                created_at = CASE
                                                    WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.created_at
                                                    WHEN upload_provenance.uploader = excluded.uploader THEN MAX(upload_provenance.created_at, excluded.created_at)
                                                    ELSE upload_provenance.created_at
                                                END,
                                                sha256 = CASE
                                                    WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.sha256
                                                    ELSE upload_provenance.sha256
                                                END,
                                                sha_verified = CASE
                                                    WHEN upload_provenance.sha_verified = 1 OR excluded.sha_verified = 1 THEN 1
                                                    WHEN upload_provenance.sha_verified = 2 OR excluded.sha_verified = 2 THEN 2
                                                    ELSE 0
                                                END
                                            """,
                                            (clean_cmh, eff_prov_owner, float(now)),
                                        )
                                        cmh_row = self._conn.execute(
                                            "SELECT uploader FROM upload_provenance WHERE multihash = ?",
                                            (clean_cmh,),
                                        ).fetchone()
                                        if cmh_row and str(cmh_row[0] or "").strip().lower() == eff_prov_owner:
                                            self._conn.execute(
                                                "DELETE FROM pending_provenance_purges WHERE multihash = ?",
                                                (clean_cmh,),
                                            )
                            _bump_pin_commit_generation(self._conn)
                        else:
                            cid_committed = False
            except Exception:
                can_rb = self._is_new_unshared_claim_locked(token, mh)
                self._commit_rollback_verdict[token] = can_rb
                self._inflight.pop(token, None)
                deferred = self._collect_emptying_deferred_locked(token)
                if deferred:
                    self._token_deferred_rollbacks[token] = deferred
                if (can_rb or deferred) and (mh or sha or deferred):
                    self._rollback_guards[token] = (mh or (deferred[0][0] if deferred else ""), sha)
                else:
                    self._release_mh_claim_locked(token)
                self._quota_epoch += 1
                self._repo_stat_mono = 0.0
                raise
            else:
                if cid_committed and cid and mh:
                    # Legitimate active commit supersedes any stale deferred rollback for this multihash
                    self._deferred_rollback_cids.pop(mh, None)
                if (not cid_committed) and sha_erased_blocked:
                    ex_claim = self._inflight_mh_claims.get(mh) if mh else None
                    has_other_tok = bool(ex_claim is not None and len(ex_claim[1] - {token}) > 0)
                    can_rb_gdpr = not has_other_tok
                    self._commit_rollback_verdict[token] = can_rb_gdpr
                    self._commit_reject_reason[token] = "gdpr_erased"
                    self._inflight.pop(token, None)
                    if has_other_tok:
                        # BOOST-L3 / Swarm L3-F02: peer token still holds mh; record cid for deferred
                        # rollback when the last holder exits via release() or commit() failure!
                        if mh and cid:
                            self._deferred_rollback_cids.setdefault(mh, set()).add(cid)
                        self._release_mh_claim_locked(token)
                    else:
                        deferred = self._collect_emptying_deferred_locked(token)
                        if deferred:
                            self._token_deferred_rollbacks[token] = deferred
                        if mh or sha or deferred:
                            self._rollback_guards[token] = (mh or (deferred[0][0] if deferred else ""), sha)
                        else:
                            self._release_mh_claim_locked(token)
                else:
                    self._inflight.pop(token, None)
                    if cid is None and token in self._rollback_guards:
                        # Quota-only debit after acquire_rollback_eligibility(): keep active rollback guard,
                        # deferred rollbacks & multihash claim intact until release_rollback_guard(token) completes.
                        pass
                    else:
                        deferred = self._collect_emptying_deferred_locked(token)
                        if deferred:
                            self._token_deferred_rollbacks[token] = deferred
                            self._rollback_guards[token] = (mh or deferred[0][0], sha)
                        else:
                            self._release_mh_claim_locked(token)
                self._quota_epoch += 1
                self._repo_stat_mono = 0.0
        return cid_committed

    def release(self, token: str | None) -> list[str]:
        """
        Release an uncommitted in-flight reservation and any per-multihash/sha claim on error or abort.
        If `token` is the last holder exiting a multihash with deferred GDPR rollbacks from a peer
        token, unpins those deferred CIDs under rollback guard so zero Kubo pins are ever stranded.
        Returns the list of deferred CIDs rolled back (empty list when none).
        """
        if not token:
            return []
        with self._lock:
            self._commit_rollback_verdict.pop(token, None)
            self._commit_reject_reason.pop(token, None)
            self._inflight.pop(token, None)
            deferred = self._collect_emptying_deferred_locked(token)
            if deferred:
                self._rollback_guards[token] = (deferred[0][0], "")
            else:
                self._rollback_guards.pop(token, None)
                self._release_mh_claim_locked(token)
                self._quota_epoch += 1
                return []

        rolled_back: list[str] = []
        try:
            unpin_fn = getattr(self._kubo_adapter, "unpin_cid", None)
            for d_mh, d_cid in deferred:
                if (not d_mh) or self.has_persisted_pin(d_mh) is False:
                    rolled_back.append(d_cid)
                    if callable(unpin_fn):
                        try:
                            unpin_fn(d_cid)
                        except Exception:
                            pass
                    try:
                        self.mark_gc_pending()
                    except Exception:
                        pass
        finally:
            with self._lock:
                self._rollback_guards.pop(token, None)
                self._token_deferred_rollbacks.pop(token, None)
                self._release_mh_claim_locked(token)
                self._quota_epoch += 1
        return rolled_back

    def check_allowed(self, address: str, pending_bytes: int, now_ts: int, client_ip: str = "") -> tuple[bool, str]:
        addr_key = str(address).lower()
        ip_key = str(client_ip or "").strip().lower()
        if ip_key == "unknown":
            ip_key = ""
        est = max(0, int(pending_bytes))
        cutoff = int(now_ts) - self._window
        kubo_repo_bytes = self._get_kubo_repo_bytes()
        with self._lock:
            addr_count, addr_bytes, global_bytes, pinned_bytes, ip_count, ip_bytes = self._usage_locked(
                addr_key, cutoff, kubo_repo_bytes=kubo_repo_bytes, client_ip=ip_key
            )
            if addr_count >= self._max_uploads:
                return False, f"Upload rate limit exceeded ({self._max_uploads} uploads/hour per signer)."
            if addr_bytes + est > self._max_bytes:
                return False, f"Hourly upload byte quota exceeded ({self._max_bytes} bytes/hour per signer)."
            if ip_key and self._max_uploads_per_ip is not None and ip_count >= self._max_uploads_per_ip:
                return False, f"Per-IP upload rate limit exceeded ({self._max_uploads_per_ip} uploads/hour per IP)."
            if ip_key and self._max_bytes_per_ip is not None and ip_bytes + est > self._max_bytes_per_ip:
                return False, f"Per-IP hourly upload byte quota exceeded ({self._max_bytes_per_ip} bytes/hour per IP)."
            if global_bytes + est > self._max_global_bytes:
                return False, f"Global hourly upload byte budget exceeded ({self._max_global_bytes} bytes/hour)."
            if pinned_bytes + est > self._max_total_pinned:
                return False, f"Global pinned storage byte cap exceeded ({self._max_total_pinned} bytes)."
            return True, "ok"

    def record(self, address: str, actual_bytes: int, now_ts: int) -> None:
        addr_key = str(address).lower()
        now = int(now_ts)
        cutoff = now - self._window
        with self._lock, _sqlite_write_tx(self._conn):
            self._prune_locked(cutoff)
            self._conn.execute(
                "INSERT INTO upload_quota_events(address, size_bytes, ts) VALUES(?, ?, ?)",
                (addr_key, max(0, int(actual_bytes)), now),
            )
            self._quota_epoch += 1

    def record_pending_upload(
        self,
        cid: str,
        uploader: str,
        size_bytes: int,
        uploaded_at: int,
        *,
        content_sha256: str | None = None,
    ) -> bool:
        mh = _try_canonical_multihash(cid) or ""
        up_l = str(uploader or "").strip().lower()
        sz = max(0, int(size_bytes))
        ts = int(uploaded_at)
        sha = _normalize_sha256_hex(content_sha256)
        can_claim_cid, canonical_prov, allowed_owners = self._resolve_onchain_provenance_for_mh(mh, up_l)
        with self._lock, _sqlite_write_tx(self._conn):
            existing_prov = None
            if mh:
                row = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0",
                    (mh,),
                ).fetchone()
                if row and row[0]:
                    existing_prov = str(row[0]).strip().lower()
            earliest_verified_sha: str | None = None
            sha_erased_blocked = False
            if sha:
                s_rows = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
                    "ORDER BY created_at ASC, rowid ASC",
                    (sha,),
                ).fetchall()
                verified_sha_owners = [str(r[0]).strip().lower() for r in s_rows if r and r[0]]
                earliest_verified_sha = verified_sha_owners[0] if verified_sha_owners else None
                er_row = self._conn.execute(
                    "SELECT canonical_owner FROM gdpr_erased_shas WHERE sha256 = ?",
                    (sha,),
                ).fetchone()
                if er_row is not None:
                    sha_erased_blocked = True
            sha_allows = (
                (not sha_erased_blocked)
                and (
                    (earliest_verified_sha is None)
                    or (up_l == earliest_verified_sha)
                    or (
                        bool(allowed_owners)
                        and earliest_verified_sha in allowed_owners
                        and up_l in allowed_owners
                    )
                )
            )
            prov_allows_caller = (
                can_claim_cid
                and sha_allows
                and (
                    existing_prov is None
                    or existing_prov == up_l
                    or (
                        bool(allowed_owners)
                        and existing_prov in allowed_owners
                        and up_l in allowed_owners
                    )
                )
            )
            if not prov_allows_caller:
                return False
            self._conn.execute(
                """
                INSERT INTO pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at, sha256)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(cid) DO UPDATE SET
                    multihash = excluded.multihash,
                    size_bytes = excluded.size_bytes,
                    uploaded_at = excluded.uploaded_at,
                    sha256 = CASE
                        WHEN excluded.sha256 != '' THEN excluded.sha256
                        ELSE pending_uploads.sha256
                    END
                """,
                (cid, mh, up_l, sz, ts, sha),
            )
            self._conn.execute(
                """
                INSERT INTO tracked_pins(cid, multihash, size_bytes, pinned_at, sha256)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(cid) DO UPDATE SET
                    multihash = excluded.multihash,
                    size_bytes = excluded.size_bytes,
                    pinned_at = excluded.pinned_at,
                    sha256 = CASE
                        WHEN excluded.sha256 != '' THEN excluded.sha256
                        ELSE tracked_pins.sha256
                    END
                """,
                (cid, mh, sz, ts, sha),
            )
            eff_prov_owner = canonical_prov or up_l
            if mh and eff_prov_owner:
                self._conn.execute(
                    """
                    INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified)
                    VALUES(?, ?, ?, ?, ?)
                    ON CONFLICT(multihash) DO UPDATE SET
                        uploader = CASE
                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.uploader
                            ELSE upload_provenance.uploader
                        END,
                        created_at = CASE
                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.created_at
                            ELSE MAX(upload_provenance.created_at, excluded.created_at)
                        END,
                        sha256 = CASE
                            WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.sha256
                            WHEN excluded.sha_verified = 1 AND excluded.sha256 != '' THEN excluded.sha256
                            WHEN upload_provenance.sha256 = '' AND excluded.sha256 != '' THEN excluded.sha256
                            ELSE upload_provenance.sha256
                        END,
                        sha_verified = CASE
                            WHEN upload_provenance.sha_verified = 1 OR excluded.sha_verified = 1 THEN 1
                            WHEN upload_provenance.sha_verified = 2 OR excluded.sha_verified = 2 THEN 2
                            ELSE 0
                        END
                    """,
                    (mh, eff_prov_owner, float(ts), sha, 1 if sha else 2),
                )
            if mh:
                self._conn.execute(
                    "DELETE FROM pending_provenance_purges WHERE multihash = ?",
                    (mh,),
                )
            _bump_pin_commit_generation(self._conn)
            self._quota_epoch += 1
        return True

    def backfill_upload_provenance(self, entries: list[tuple], created_at: float | None = None) -> None:
        if not entries:
            return
        ts = float(time.time() if created_at is None else created_at)
        rows = []
        seen: dict[str, tuple[str, str]] = {}
        for item in entries:
            mh_s = str(item[0] or "").strip() if len(item) >= 1 else ""
            up_s = str(item[1] or "").strip().lower() if len(item) >= 2 else ""
            sha_s = _normalize_sha256_hex(item[2]) if len(item) >= 3 else ""
            if mh_s and up_s:
                if mh_s not in seen:
                    seen[mh_s] = (up_s, sha_s)
                elif not seen[mh_s][1] and sha_s:
                    seen[mh_s] = (seen[mh_s][0], sha_s)
        for mh_s, (up_s, sha_s) in seen.items():
            # BOOST-H01: on-chain metadata backfills are ALWAYS sha_verified = 0!
            rows.append((mh_s, up_s, ts, sha_s, 0))
        if not rows:
            return
        with self._lock, _sqlite_write_tx(self._conn):
            self._conn.executemany(
                """
                INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(multihash) DO UPDATE SET
                    sha256 = CASE
                        WHEN upload_provenance.sha_verified = 0 AND upload_provenance.sha256 = '' AND excluded.sha256 != '' THEN excluded.sha256
                        ELSE upload_provenance.sha256
                    END
                """,
                rows,
            )

    def record_upload_provenance(
        self,
        multihash: str,
        uploader: str,
        created_at: float | None = None,
        *,
        content_sha256: str | None = None,
        sha_verified: bool | int = True,
    ) -> None:
        mh = str(multihash or "").strip()
        up = str(uploader or "").strip().lower()
        sha = _normalize_sha256_hex(content_sha256)
        if not mh or not up:
            return
        ts = float(time.time() if created_at is None else created_at)
        if isinstance(sha_verified, bool):
            sha_v = (1 if sha else 2) if sha_verified else 0
        else:
            raw_v = int(sha_verified)
            if raw_v <= 0:
                sha_v = 0
            elif raw_v == 2 or not sha:
                sha_v = 2
            else:
                sha_v = 1
        with self._lock, _sqlite_write_tx(self._conn):
            self._conn.execute(
                """
                INSERT INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(multihash) DO UPDATE SET
                    uploader = CASE
                        WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.uploader
                        ELSE upload_provenance.uploader
                    END,
                    created_at = CASE
                        WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.created_at
                        WHEN upload_provenance.uploader = excluded.uploader THEN MAX(upload_provenance.created_at, excluded.created_at)
                        ELSE upload_provenance.created_at
                    END,
                    sha256 = CASE
                        WHEN upload_provenance.sha_verified = 0 AND excluded.sha_verified > 0 THEN excluded.sha256
                        WHEN excluded.sha_verified = 1 AND excluded.sha256 != '' THEN excluded.sha256
                        WHEN upload_provenance.sha256 = '' AND excluded.sha256 != '' THEN excluded.sha256
                        ELSE upload_provenance.sha256
                    END,
                    sha_verified = CASE
                        WHEN upload_provenance.sha_verified = 1 OR excluded.sha_verified = 1 THEN 1
                        WHEN upload_provenance.sha_verified = 2 OR excluded.sha_verified = 2 THEN 2
                        ELSE 0
                    END
                """,
                (mh, up, ts, sha, sha_v),
            )

    def get_upload_provenance(self, multihash: str) -> str | None:
        """Return gateway-verified (sha_verified > 0) uploader address for multihash, ignoring unverified on-chain backfills (SW-V7-S2-L02)."""
        mh = str(multihash or "").strip()
        if not mh:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0",
                (mh,),
            ).fetchone()
        if row and row[0]:
            return str(row[0]).strip().lower()
        return None

    def get_upload_provenance_with_verified(self, multihash: str) -> tuple[str, bool] | None:
        """Return (uploader_lower, is_gateway_sha_verified) so callers distinguish SIWE uploads (sha_verified=1) from on-chain backfills (sha_verified=0) (V5-S2-M1)."""
        mh = str(multihash or "").strip()
        if not mh:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT uploader, sha_verified FROM upload_provenance WHERE multihash = ?",
                (mh,),
            ).fetchone()
        if row and row[0]:
            return str(row[0]).strip().lower(), bool(row[1])
        return None

    def get_upload_provenance_by_sha(self, sha256_hex: str) -> str | None:
        """Return earliest cryptographically gateway-verified (sha_verified = 1) uploader for sha256_hex."""
        sha = _normalize_sha256_hex(sha256_hex)
        if not sha:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
                "ORDER BY created_at ASC, rowid ASC LIMIT 1",
                (sha,),
            ).fetchone()
        if row and row[0]:
            return str(row[0]).strip().lower()
        return None

    def get_erased_sha_owner(self, sha256_hex: str) -> str | None:
        """Return canonical_owner recorded in gdpr_erased_shas tombstone (or '' if ownerless tombstone, None if absent)."""
        sha = _normalize_sha256_hex(sha256_hex)
        if not sha:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT canonical_owner FROM gdpr_erased_shas WHERE sha256 = ?",
                (sha,),
            ).fetchone()
        if row is not None:
            return str(row[0] or "").strip().lower()
        return None

    def list_pending_uploads(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cid, multihash, uploader, size_bytes, uploaded_at, sha256 FROM pending_uploads ORDER BY uploaded_at ASC"
            ).fetchall()
        return [
            {
                "cid": str(r[0]),
                "multihash": str(r[1]),
                "uploader": str(r[2]),
                "sizeBytes": int(r[3]),
                "uploadedAt": int(r[4]),
                "sha256": str(r[5] or ""),
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass


def _open_sqlite_db(db_path: str) -> sqlite3.Connection:
    """Open a thread-safe SQLite connection in WAL autocommit mode so explicit BEGIN IMMEDIATE honors busy_timeout."""
    target = str(db_path or ":memory:").strip() or ":memory:"
    if target != ":memory:":
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=10.0, isolation_level=None)
    if target != ":memory:":
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def _sqlite_write_tx(conn: sqlite3.Connection):
    """Execute SQLite mutations inside BEGIN IMMEDIATE so multi-connection WAL writes honor busy_timeout."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


SIWE_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")


def _validate_siwe_domain_and_uri(
    claimed_domain: str | None,
    claimed_uri: str | None,
    *,
    expected_domain: str | None = None,
    expected_path: str | None = None,
    expected_base_path: str | None = None,
    require_binding: bool = False,
) -> tuple[bool, str, str | None, str | None]:
    """
    Validate optional/required SIWE domain and URI binding (F44 cross-gateway replay defense).
    Returns (ok, reason, normalized_domain, normalized_uri).
    """
    dom = str(claimed_domain or "").strip().lower()
    uri_val = str(claimed_uri or "").strip()
    exp_dom = str(expected_domain or "").strip().lower()
    has_claimed = bool(dom or uri_val)
    if not has_claimed and not require_binding and not exp_dom:
        return True, "ok", None, None

    if not dom:
        return False, "Missing X-GenoChain-Domain header required for SIWE domain binding.", None, None
    if SIWE_CTRL_RE.search(dom) or len(dom) > 255:
        return False, "Invalid X-GenoChain-Domain header.", None, None
    if exp_dom and dom != exp_dom:
        return False, f"SIWE domain mismatch (claimed '{dom}', expected '{exp_dom}').", None, None

    norm_uri: str | None = None
    if uri_val or require_binding:
        if not uri_val or SIWE_CTRL_RE.search(uri_val) or len(uri_val) > 1024:
            return False, "Invalid or missing X-GenoChain-Uri header.", None, None
        parsed = urllib.parse.urlsplit(uri_val)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False, "Invalid X-GenoChain-Uri scheme or host.", None, None
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False, "Invalid X-GenoChain-Uri: credentials, query strings, and fragments are prohibited.", None, None
        if parsed.netloc.lower() != dom:
            return False, "SIWE X-GenoChain-Uri host does not match X-GenoChain-Domain.", None, None
        req_path = parsed.path or "/"
        if "//" in req_path or any(seg in (".", "..") for seg in req_path.split("/")):
            return False, "Invalid X-GenoChain-Uri: dot segments or double slashes are prohibited.", None, None
        if expected_path:
            base_prefix = str(expected_base_path or "").strip().rstrip("/")
            if base_prefix and not base_prefix.startswith("/"):
                base_prefix = "/" + base_prefix
            valid_path = f"{base_prefix}{expected_path}" if base_prefix else expected_path
            if req_path != valid_path:
                return False, f"SIWE X-GenoChain-Uri path mismatch (got '{req_path}', expected '{valid_path}').", None, None
        norm_uri = uri_val

    return True, "ok", dom, norm_uri


def build_siwe_auth_message(
    chain_id: int,
    registry_address: str,
    data_id: int,
    cid: str,
    address: str,
    timestamp: int,
    nonce: str,
    domain: str | None = None,
    uri: str | None = None,
) -> str:
    """Build canonical domain-bound EIP-191 authorization message for private IPFS ciphertext fetch."""
    norm_domain = str(domain or "").strip().lower()
    norm_uri = str(uri or "").strip()
    if (norm_domain and SIWE_CTRL_RE.search(norm_domain)) or (norm_uri and SIWE_CTRL_RE.search(norm_uri)):
        raise ValueError("Invalid SIWE domain/uri: control characters are prohibited.")
    use_v2 = bool(norm_domain or norm_uri)
    lines = ["GENOCHAIN_IPFS_GATEWAY_AUTH_V2" if use_v2 else "GENOCHAIN_IPFS_GATEWAY_AUTH_V1"]
    if norm_domain:
        lines.append(f"domain:{norm_domain}")
    if norm_uri:
        lines.append(f"uri:{norm_uri}")
    lines.extend(
        [
            f"chainId:{int(chain_id)}",
            f"registry:{str(registry_address).lower()}",
            f"dataId:{int(data_id)}",
            f"cid:{str(cid)}",
            f"address:{str(address).lower()}",
            f"timestamp:{int(timestamp)}",
            f"nonce:{str(nonce)}",
        ]
    )
    return "\n".join(lines)


def build_siwe_upload_message(
    chain_id: int,
    registry_address: str,
    content_sha256: str,
    address: str,
    timestamp: int,
    nonce: str,
    domain: str | None = None,
    uri: str | None = None,
) -> str:
    """Build canonical domain-bound EIP-191 authorization message for authenticated IPFS upload."""
    clean_sha = str(content_sha256 or "").strip().lower()
    if clean_sha.startswith("0x"):
        clean_sha = clean_sha[2:]
    norm_domain = str(domain or "").strip().lower()
    norm_uri = str(uri or "").strip()
    if (norm_domain and SIWE_CTRL_RE.search(norm_domain)) or (norm_uri and SIWE_CTRL_RE.search(norm_uri)):
        raise ValueError("Invalid SIWE domain/uri: control characters are prohibited.")
    use_v2 = bool(norm_domain or norm_uri)
    lines = ["GENOCHAIN_IPFS_GATEWAY_UPLOAD_V2" if use_v2 else "GENOCHAIN_IPFS_GATEWAY_UPLOAD_V1"]
    if norm_domain:
        lines.append(f"domain:{norm_domain}")
    if norm_uri:
        lines.append(f"uri:{norm_uri}")
    lines.extend(
        [
            f"chainId:{int(chain_id)}",
            f"registry:{str(registry_address).lower()}",
            f"contentSha256:{clean_sha}",
            f"address:{str(address).lower()}",
            f"timestamp:{int(timestamp)}",
            f"nonce:{str(nonce)}",
        ]
    )
    return "\n".join(lines)


class NonceStore:
    """
    Thread-safe SQLite-persisted bounded TTL single-use nonce store with isolated namespaces
    ('download' vs 'upload') AND independent per-wallet ceilings so a single abusive signer
    can NEVER exhaust the shared bucket for other wallets or evict unexpired entries.
    Saturated buckets fail closed with 'wallet_saturated' or 'saturated' (HTTP 429).
    """

    def __init__(
        self,
        ttl_sec: int = DEFAULT_NONCE_TTL_SEC,
        max_entries: int = 100000,
        db_path: str = ":memory:",
        upload_max_entries: int | None = None,
        max_entries_per_address: int = DEFAULT_MAX_NONCES_PER_ADDRESS,
        upload_max_entries_per_address: int = DEFAULT_UPLOAD_MAX_NONCES_PER_ADDRESS,
    ):
        self._ttl = max(60, int(ttl_sec))
        self._max_entries = max(1, int(max_entries))
        self._upload_max_entries = (
            max(1, int(upload_max_entries))
            if upload_max_entries is not None
            else max(1, self._max_entries // 2)
        )
        self._max_entries_per_address = max(1, int(max_entries_per_address))
        self._upload_max_entries_per_address = max(1, int(upload_max_entries_per_address))
        self._db_path = str(db_path or ":memory:")
        self._lock = threading.Lock()
        self._conn = _open_sqlite_db(self._db_path)
        with self._lock, _sqlite_write_tx(self._conn):
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS nonces (
                    key TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL DEFAULT 'download',
                    address TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER NOT NULL
                )
                """
            )
            _ensure_column(self._conn, "nonces", "namespace", "TEXT NOT NULL DEFAULT 'download'")
            _ensure_column(self._conn, "nonces", "address", "TEXT NOT NULL DEFAULT ''")
            # Backfill legacy rows where address was not yet stored explicitly (`ns:addr:nonce`)
            legacy_rows = self._conn.execute(
                "SELECT key FROM nonces WHERE address = '' OR address IS NULL"
            ).fetchall()
            if legacy_rows:
                updates = []
                for (raw_key,) in legacy_rows:
                    parts = str(raw_key or "").split(":", 2)
                    addr_val = parts[1].strip().lower() if len(parts) >= 3 else ""
                    if addr_val:
                        updates.append((addr_val, raw_key))
                if updates:
                    self._conn.executemany(
                        "UPDATE nonces SET address = ? WHERE key = ?",
                        updates,
                    )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nonces_expires_at ON nonces(expires_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nonces_ns_exp ON nonces(namespace, expires_at)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nonces_ns_addr_exp ON nonces(namespace, address, expires_at)"
            )

    def _prune_expired_locked(self, now: int) -> None:
        # Strictly '< now' (never '<= now') so boundary timestamp T + TTL is still protected.
        self._conn.execute("DELETE FROM nonces WHERE expires_at < ?", (now,))

    @staticmethod
    def _make_key(address: str, nonce: str, namespace: str) -> str:
        ns = str(namespace or "download").strip().lower() or "download"
        return f"{ns}:{str(address).lower()}:{nonce}"

    def is_used(
        self,
        address: str,
        nonce: str,
        now_ts: int | None = None,
        *,
        namespace: str = "download",
    ) -> bool:
        """Check whether (namespace, address, nonce) is currently recorded and unexpired without mutating state."""
        now = int(time.time() if now_ts is None else now_ts)
        key = self._make_key(address, nonce, namespace)
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at FROM nonces WHERE key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return False
            return int(row[0]) >= now

    def check_capacity(
        self,
        address: str,
        now_ts: int | None = None,
        *,
        namespace: str = "download",
    ) -> str:
        """
        Strictly READ-ONLY check of unexpired nonce capacity for (namespace, address).
        Returns 'ok', 'wallet_saturated', or 'saturated' without mutating SQLite or WAL state.
        Filters `expires_at >= now` (matching `_prune_expired_locked`'s strict `< now`) so
        expired nonces never lock out a wallet pre-ecrecover.
        """
        now = int(time.time() if now_ts is None else now_ts)
        ns = str(namespace or "download").strip().lower() or "download"
        addr_l = str(address or "").strip().lower()
        bucket_cap = self._upload_max_entries if ns == "upload" else self._max_entries
        raw_wallet_cap = (
            self._upload_max_entries_per_address if ns == "upload" else self._max_entries_per_address
        )
        wallet_cap = min(bucket_cap, raw_wallet_cap)
        with self._lock:
            addr_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND address = ? AND expires_at >= ?",
                    (ns, addr_l, now),
                ).fetchone()[0]
            )
            if addr_count >= wallet_cap:
                return "wallet_saturated"
            ns_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND expires_at >= ?",
                    (ns, now),
                ).fetchone()[0]
            )
            if ns_count >= bucket_cap:
                return "saturated"
            return "ok"

    def consume_checked(
        self,
        address: str,
        nonce: str,
        now_ts: int | None = None,
        *,
        namespace: str = "download",
    ) -> str:
        """
        Atomically record (namespace, address, nonce).
        Returns 'ok', 'replay', 'wallet_saturated', or 'saturated'.
        """
        now = int(time.time() if now_ts is None else now_ts)
        ns = str(namespace or "download").strip().lower() or "download"
        addr_l = str(address or "").strip().lower()
        key = self._make_key(addr_l, nonce, ns)
        expires_at = now + self._ttl
        with self._lock, _sqlite_write_tx(self._conn):
            self._prune_expired_locked(now)
            existing = self._conn.execute(
                "SELECT 1 FROM nonces WHERE key = ?",
                (key,),
            ).fetchone()
            if existing is not None:
                return "replay"
            bucket_cap = self._upload_max_entries if ns == "upload" else self._max_entries
            raw_wallet_cap = (
                self._upload_max_entries_per_address if ns == "upload" else self._max_entries_per_address
            )
            wallet_cap = min(bucket_cap, raw_wallet_cap)
            addr_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND address = ?",
                    (ns, addr_l),
                ).fetchone()[0]
            )
            if addr_count >= wallet_cap:
                return "wallet_saturated"
            ns_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ?",
                    (ns,),
                ).fetchone()[0]
            )
            if ns_count >= bucket_cap:
                return "saturated"
            self._conn.execute(
                "INSERT INTO nonces(key, namespace, address, expires_at) VALUES(?, ?, ?, ?)",
                (key, ns, addr_l, expires_at),
            )
            return "ok"

    def consume(
        self,
        address: str,
        nonce: str,
        now_ts: int | None = None,
        *,
        namespace: str = "download",
    ) -> bool:
        """Atomically record (namespace, address, nonce). Returns True if fresh, False if replayed/saturated."""
        return self.consume_checked(address, nonce, now_ts=now_ts, namespace=namespace) == "ok"

    def count(self, namespace: str | None = None, address: str | None = None) -> int:
        with self._lock:
            if namespace is not None and address is not None:
                ns = str(namespace).strip().lower()
                addr_l = str(address).strip().lower()
                return int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND address = ?",
                        (ns, addr_l),
                    ).fetchone()[0]
                )
            if namespace is not None:
                ns = str(namespace).strip().lower()
                return int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM nonces WHERE namespace = ?",
                        (ns,),
                    ).fetchone()[0]
                )
            return int(self._conn.execute("SELECT COUNT(*) FROM nonces").fetchone()[0])

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass


def verify_siwe_request(
    *,
    chain_id: int,
    registry_address: str,
    data_id: int,
    cid: str,
    claimed_address: str,
    timestamp: int,
    nonce: str,
    signature: str,
    nonce_store: NonceStore,
    now_ts: int | None = None,
    max_skew_sec: int = MAX_AUTH_SKEW_SEC,
    consume_nonce: bool = True,
    claimed_domain: str | None = None,
    claimed_uri: str | None = None,
    expected_domain: str | None = None,
    expected_path: str | None = None,
    expected_base_path: str | None = None,
    require_domain_binding: bool = False,
) -> tuple[bool, str, str | None]:
    """
    Verify EIP-191 SIWE fetch auth headers (V2 domain/URI-bound or legacy V1 when domain binding not required).
    Returns (ok, error_or_ok_reason, recovered_checksum_address).
    When consume_nonce=False, checks replay status without inserting into NonceStore so
    callers can authorize on-chain BEFORE consuming the nonce (preventing eviction DoS).
    """
    try:
        validate_cid(cid)
    except ValueError as err:
        return False, str(err), None

    if isinstance(data_id, str) and len(data_id.strip()) > MAX_DATA_ID_DIGITS:
        return False, "Invalid dataId (exceeds uint256 range).", None
    try:
        parsed_data_id = int(data_id)
    except (TypeError, ValueError):
        return False, "Invalid dataId (must be positive integer).", None
    if parsed_data_id <= 0 or parsed_data_id > MAX_UINT256:
        return False, "Invalid dataId (must be positive uint256).", None

    if not claimed_address or not Web3.is_address(claimed_address):
        return False, "Invalid or missing X-GenoChain-Address.", None

    if not nonce or not NONCE_RE.match(str(nonce)):
        return False, "Invalid X-GenoChain-Nonce (must be 16-128 safe chars).", None

    now = int(time.time() if now_ts is None else now_ts)
    if isinstance(timestamp, str) and len(timestamp.strip()) > MAX_TS_DIGITS:
        return False, "Invalid X-GenoChain-Timestamp (out of range).", None
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False, "Invalid X-GenoChain-Timestamp (must be integer UNIX seconds).", None
    if abs(now - ts) > int(max_skew_sec):
        return False, f"Timestamp outside allowed +/-{max_skew_sec}s window (skew={abs(now - ts)}s).", None

    if not signature or not isinstance(signature, str):
        return False, "Missing X-GenoChain-Signature.", None

    ok_dom, dom_err, norm_dom, norm_uri = _validate_siwe_domain_and_uri(
        claimed_domain,
        claimed_uri,
        expected_domain=expected_domain,
        expected_path=expected_path,
        expected_base_path=expected_base_path,
        require_binding=require_domain_binding,
    )
    if not ok_dom:
        return False, dom_err, None

    canonical_msg = build_siwe_auth_message(
        chain_id=chain_id,
        registry_address=registry_address,
        data_id=parsed_data_id,
        cid=cid,
        address=claimed_address,
        timestamp=ts,
        nonce=nonce,
        domain=norm_dom,
        uri=norm_uri,
    )
    try:
        recovered = Account.recover_message(encode_defunct(text=canonical_msg), signature=signature)
    except Exception:
        return False, "Invalid EIP-191 signature.", None

    if recovered.lower() != claimed_address.lower():
        return False, "Recovered signer does not match X-GenoChain-Address.", None

    if consume_nonce:
        status_c = nonce_store.consume_checked(recovered, nonce, now_ts=now, namespace="download")
        if status_c != "ok":
            if status_c == "wallet_saturated":
                err_msg = "Per-wallet download nonce ceiling reached; retry shortly."
            elif status_c == "saturated":
                err_msg = "Download nonce bucket saturated; retry shortly."
            else:
                err_msg = "Nonce already used (replay rejected)."
            return False, err_msg, None
    elif nonce_store.is_used(recovered, nonce, now_ts=now, namespace="download"):
        return False, "Nonce already used (replay rejected).", None

    return True, "ok", Web3.to_checksum_address(recovered)


def verify_siwe_upload_request(
    *,
    chain_id: int,
    registry_address: str,
    content_sha256: str,
    claimed_address: str,
    timestamp: int,
    nonce: str,
    signature: str,
    nonce_store: NonceStore,
    now_ts: int | None = None,
    max_skew_sec: int = MAX_AUTH_SKEW_SEC,
    consume_nonce: bool = False,
    claimed_domain: str | None = None,
    claimed_uri: str | None = None,
    expected_domain: str | None = None,
    expected_path: str | None = None,
    expected_base_path: str | None = None,
    require_domain_binding: bool = False,
) -> tuple[bool, str, str | None, str | None]:
    """
    Verify EIP-191 SIWE upload auth headers bound to contentSha256 (and optional/required domain & URI).
    Returns (ok, reason, recovered_checksum_address, normalized_sha256_hex).
    """
    clean_sha = str(content_sha256 or "").strip().lower()
    if clean_sha.startswith("0x"):
        clean_sha = clean_sha[2:]
    if not SHA256_HEX_RE.match(clean_sha):
        return False, "Invalid or missing X-GenoChain-Content-Sha256 (expected 64 hex chars).", None, None

    if not claimed_address or not Web3.is_address(claimed_address):
        return False, "Invalid or missing X-GenoChain-Address.", None, None

    if not nonce or not NONCE_RE.match(str(nonce)):
        return False, "Invalid X-GenoChain-Nonce (must be 16-128 safe chars).", None, None

    now = int(time.time() if now_ts is None else now_ts)
    if isinstance(timestamp, str) and len(timestamp.strip()) > MAX_TS_DIGITS:
        return False, "Invalid X-GenoChain-Timestamp (out of range).", None, None
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False, "Invalid X-GenoChain-Timestamp (must be integer UNIX seconds).", None, None
    if abs(now - ts) > int(max_skew_sec):
        return False, f"Timestamp outside allowed +/-{max_skew_sec}s window (skew={abs(now - ts)}s).", None, None

    if not signature or not isinstance(signature, str):
        return False, "Missing X-GenoChain-Signature.", None, None

    ok_dom, dom_err, norm_dom, norm_uri = _validate_siwe_domain_and_uri(
        claimed_domain,
        claimed_uri,
        expected_domain=expected_domain,
        expected_path=expected_path,
        expected_base_path=expected_base_path,
        require_binding=require_domain_binding,
    )
    if not ok_dom:
        return False, dom_err, None, None

    canonical_msg = build_siwe_upload_message(
        chain_id=chain_id,
        registry_address=registry_address,
        content_sha256=clean_sha,
        address=claimed_address,
        timestamp=ts,
        nonce=nonce,
        domain=norm_dom,
        uri=norm_uri,
    )
    try:
        recovered = Account.recover_message(encode_defunct(text=canonical_msg), signature=signature)
    except Exception:
        return False, "Invalid EIP-191 upload signature.", None, None

    if recovered.lower() != claimed_address.lower():
        return False, "Recovered signer does not match X-GenoChain-Address.", None, None

    if consume_nonce:
        status_c = nonce_store.consume_checked(recovered, nonce, now_ts=now, namespace="upload")
        if status_c != "ok":
            if status_c == "wallet_saturated":
                err_msg = "Per-wallet upload nonce ceiling reached; retry shortly."
            elif status_c == "saturated":
                err_msg = "Upload nonce bucket saturated; retry shortly."
            else:
                err_msg = "Nonce already used (replay rejected)."
            return False, err_msg, None, None
    elif nonce_store.is_used(recovered, nonce, now_ts=now, namespace="upload"):
        return False, "Nonce already used (replay rejected).", None, None

    return True, "ok", Web3.to_checksum_address(recovered), clean_sha


def _unpack_genomic_data_tuple(raw) -> dict:
    """Unpack 12-field GenomicsRegistryStorage.GenomicData tuple with 0x-prefixed rawDataHash."""
    # [0]=dataId, [1]=tokenId, [2]=currentOwner, [3]=rawDataHash,
    # [4]=rawCiphertextCid, [5]=summaryCiphertextCid, [6]=metadataCid,
    # [7]=price, [8]=accessDuration, [9]=status, [10]=accessCount, [11]=registeredAt
    raw_hash = Web3.to_hex(raw[3]) if isinstance(raw[3], (bytes, bytearray)) else str(raw[3])
    return {
        "dataId": int(raw[0]),
        "tokenId": int(raw[1]),
        "currentOwner": str(raw[2]),
        "rawDataHash": raw_hash,
        "rawCid": str(raw[4]),
        "summaryCid": str(raw[5]),
        "metadataCid": str(raw[6]),
        "status": int(raw[9]),
    }


class Web3RegistryAdapter:
    """Production on-chain adapter querying GenomicsRegistry via Web3.py."""

    def __init__(
        self,
        w3: Web3,
        registry_address: str,
        registry_abi: list,
        *,
        zk_verifier_cache_ttl_sec: float = DEFAULT_ZK_VERIFIER_CACHE_TTL_SEC,
        max_creator_cache_entries: int = 100_000,
    ):
        self.w3 = w3
        self.registry_address = Web3.to_checksum_address(registry_address)
        self.registry = w3.eth.contract(address=self.registry_address, abi=registry_abi)
        self._abi = registry_abi
        self._cache_lock = threading.Lock()
        self._cached_payment_token: str | None = None
        self._cached_genomic_nft: str | None = None
        self._cached_zk_verifier: tuple[str, float] | None = None
        self._zk_verifier_cache_ttl = max(1.0, float(zk_verifier_cache_ttl_sec))
        self._max_creator_cache_entries = max(100, int(max_creator_cache_entries))
        self._artifact_hash_cache: dict[int, tuple[str, str]] = {}
        self._empty_artifact_hash_cache: dict[int, float] = {}
        self._empty_artifact_hash_ttl = float(DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC)
        self._original_creator_cache: dict[int, str] = {}

    def is_connected(self) -> bool:
        try:
            return bool(self.w3.is_connected())
        except Exception:
            return False

    def get_block_number(self) -> int:
        return int(self.w3.eth.block_number)

    def get_artifact_hashes(self, data_id: int) -> tuple[str, str, str] | None:
        """Query on-chain getArtifactHashes(dataId) -> normalized (rawDataHash, summaryHash, metadataHash)."""
        d_id = int(data_id)
        if d_id <= 0 or not hasattr(self.registry.functions, "getArtifactHashes"):
            return None
        raw_h, sum_h, meta_h = self.registry.functions.getArtifactHashes(d_id).call()
        return (
            _normalize_sha256_hex(raw_h),
            _normalize_sha256_hex(sum_h),
            _normalize_sha256_hex(meta_h),
        )

    def _attach_artifact_hashes(self, item: dict) -> dict:
        d_id = int(item.get("dataId", 0))
        if d_id <= 0 or not hasattr(self.registry.functions, "getArtifactHashes"):
            return item
        now_m = time.monotonic()
        with self._cache_lock:
            cached = self._artifact_hash_cache.get(d_id)
            empty_cached_at = self._empty_artifact_hash_cache.get(d_id)
        if cached is not None:
            item["summaryHash"] = cached[0]
            item["metadataHash"] = cached[1]
            return item
        if empty_cached_at is not None and (now_m - empty_cached_at) < self._empty_artifact_hash_ttl:
            item["summaryHash"] = ""
            item["metadataHash"] = ""
            return item
        hashes = self.get_artifact_hashes(d_id)
        if hashes is not None:
            _, sum_h, meta_h = hashes
            item["summaryHash"] = sum_h
            item["metadataHash"] = meta_h
            with self._cache_lock:
                if sum_h and meta_h:
                    self._empty_artifact_hash_cache.pop(d_id, None)
                    if len(self._artifact_hash_cache) < self._max_creator_cache_entries:
                        self._artifact_hash_cache[d_id] = (sum_h, meta_h)
                elif len(self._empty_artifact_hash_cache) < self._max_creator_cache_entries:
                    self._empty_artifact_hash_cache[d_id] = now_m
        return item

    def get_genomic_data(self, data_id: int) -> dict:
        raw = self.registry.functions.getGenomicData(int(data_id)).call()
        return self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw))

    def get_all_datasets(self, page_size: int = 100) -> list[dict]:
        """Paginate all on-chain GenomicData structs (getDataItemsPaginated-first, getAllDataItems fallback)."""
        items: list[dict] = []
        if hasattr(self.registry.functions, "getDataItemsPaginated"):
            safe_page = max(1, int(page_size))
            offset = 0
            total = None
            while total is None or offset < total:
                page_items, total_raw = self.registry.functions.getDataItemsPaginated(offset, safe_page).call()
                total = int(total_raw)
                if not page_items:
                    break
                for raw in page_items:
                    items.append(self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw)))
                offset += len(page_items)
            return items
        if hasattr(self.registry.functions, "getAllDataItems"):
            for raw in self.registry.functions.getAllDataItems().call():
                items.append(self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw)))
        return items

    def has_active_access(self, data_id: int, buyer: str) -> bool:
        return bool(self.registry.functions.hasActiveAccess(int(data_id), Web3.to_checksum_address(buyer)).call())

    def get_original_creator(self, token_id: int) -> str | None:
        """Query immutable GenomicNFT.originalCreatorOf(tokenId) with bounded permanent cache."""
        tid = int(token_id)
        if tid <= 0 or not hasattr(self.registry.functions, "genomicNFT"):
            return None
        with self._cache_lock:
            cached_creator = self._original_creator_cache.get(tid)
            if cached_creator:
                return cached_creator
            nft_addr = self._cached_genomic_nft
        try:
            if not nft_addr:
                raw_nft = self.registry.functions.genomicNFT().call()
                if raw_nft and int(raw_nft, 16) != 0:
                    nft_addr = Web3.to_checksum_address(raw_nft)
                    with self._cache_lock:
                        self._cached_genomic_nft = nft_addr
            if nft_addr and int(nft_addr, 16) != 0:
                nft = self.w3.eth.contract(
                    address=Web3.to_checksum_address(nft_addr),
                    abi=[
                        {
                            "inputs": [{"name": "tokenId", "type": "uint256"}],
                            "name": "originalCreatorOf",
                            "outputs": [{"name": "creator", "type": "address"}],
                            "stateMutability": "view",
                            "type": "function",
                        }
                    ],
                )
                creator = str(nft.functions.originalCreatorOf(tid).call() or "").strip()
                if creator and int(creator, 16) != 0:
                    creator_l = creator.lower()
                    with self._cache_lock:
                        if len(self._original_creator_cache) < self._max_creator_cache_entries:
                            self._original_creator_cache[tid] = creator_l
                    return creator_l
        except Exception:
            pass
        return None

    def check_uploader_eligibility_with_status(
        self,
        address: str,
        *,
        min_wei: int = DEFAULT_MIN_UPLOAD_WEI,
        min_geno: int = DEFAULT_MIN_UPLOAD_GENO,
    ) -> tuple[bool, str, bool]:
        """
        Check on-chain anti-Sybil upload eligibility for `address`.
        Returns (eligible, reason, had_rpc_error) so callers NEVER negative-cache transient RPC errors.
        """
        cs_addr = Web3.to_checksum_address(address)
        had_rpc_error = False
        if int(min_wei) > 0:
            try:
                if int(self.w3.eth.get_balance(cs_addr)) >= int(min_wei):
                    return True, "native_balance", False
            except Exception:
                had_rpc_error = True
        if int(min_geno) > 0 and hasattr(self.registry.functions, "paymentToken"):
            try:
                with self._cache_lock:
                    tok_addr = self._cached_payment_token
                if not tok_addr:
                    raw_tok = self.registry.functions.paymentToken().call()
                    if raw_tok and int(raw_tok, 16) != 0:
                        tok_addr = Web3.to_checksum_address(raw_tok)
                        with self._cache_lock:
                            self._cached_payment_token = tok_addr
                if tok_addr and int(tok_addr, 16) != 0:
                    tok = self.w3.eth.contract(
                        address=Web3.to_checksum_address(tok_addr),
                        abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "balanceOf", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}],
                    )
                    if int(tok.functions.balanceOf(cs_addr).call()) >= int(min_geno):
                        return True, "geno_balance", False
            except Exception:
                had_rpc_error = True
        if hasattr(self.registry.functions, "genomicNFT"):
            try:
                with self._cache_lock:
                    nft_addr = self._cached_genomic_nft
                if not nft_addr:
                    raw_nft = self.registry.functions.genomicNFT().call()
                    if raw_nft and int(raw_nft, 16) != 0:
                        nft_addr = Web3.to_checksum_address(raw_nft)
                        with self._cache_lock:
                            self._cached_genomic_nft = nft_addr
                if nft_addr and int(nft_addr, 16) != 0:
                    nft = self.w3.eth.contract(
                        address=Web3.to_checksum_address(nft_addr),
                        abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "balanceOf", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}],
                    )
                    if int(nft.functions.balanceOf(cs_addr).call()) > 0:
                        return True, "nft_owner", False
            except Exception:
                had_rpc_error = True
        if hasattr(self.registry.functions, "zkVerifier"):
            try:
                now_mono = time.monotonic()
                zk_addr = None
                with self._cache_lock:
                    if (
                        self._cached_zk_verifier is not None
                        and (now_mono - self._cached_zk_verifier[1]) < self._zk_verifier_cache_ttl
                    ):
                        zk_addr = self._cached_zk_verifier[0]
                if not zk_addr:
                    raw_zk = self.registry.functions.zkVerifier().call()
                    if raw_zk and int(raw_zk, 16) != 0:
                        zk_addr = Web3.to_checksum_address(raw_zk)
                        with self._cache_lock:
                            self._cached_zk_verifier = (zk_addr, time.monotonic())
                if zk_addr and int(zk_addr, 16) != 0:
                    zk = self.w3.eth.contract(
                        address=Web3.to_checksum_address(zk_addr),
                        abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "approvedLabAttestors", "outputs": [{"name": "", "type": "bool"}], "stateMutability": "view", "type": "function"}],
                    )
                    if bool(zk.functions.approvedLabAttestors(cs_addr).call()):
                        return True, "approved_lab_attestor", False
            except Exception:
                had_rpc_error = True
        return (
            False,
            "Signer does not satisfy on-chain upload eligibility (existing dataset/NFT owner, approved lab attestor, allowlist, or minimum ETH/$GENO balance).",
            had_rpc_error,
        )

    def check_uploader_eligibility(
        self,
        address: str,
        *,
        min_wei: int = DEFAULT_MIN_UPLOAD_WEI,
        min_geno: int = DEFAULT_MIN_UPLOAD_GENO,
    ) -> tuple[bool, str]:
        """
        Check on-chain anti-Sybil upload eligibility for `address`:
        eligible if signer holds >= min_wei native gas balance, >= min_geno $GENO balance,
        owns >= 1 GenomicNFT, OR is an approved sequencing lab attestor on GenomicZkVerifier.
        """
        ok, reason, _ = self.check_uploader_eligibility_with_status(
            address,
            min_wei=min_wei,
            min_geno=min_geno,
        )
        return ok, reason

    def _fetch_status_logs_window(self, start_blk: int, end_blk: int) -> list:
        try:
            return list(self.registry.events.DataStatusUpdated().get_logs(from_block=start_blk, to_block=end_blk))
        except Exception as err:
            if is_block_range_limit_error(err) and end_blk > start_blk:
                mid = (start_blk + end_blk) // 2
                return self._fetch_status_logs_window(start_blk, mid) + self._fetch_status_logs_window(mid + 1, end_blk)
            raise

    def get_status_updated_events(self, from_block: int, to_block: int) -> list[dict]:
        if from_block > to_block or not hasattr(self.registry.events, "DataStatusUpdated"):
            return []
        events = []
        cur = int(from_block)
        while cur <= int(to_block):
            end = min(cur + DEFAULT_LOG_CHUNK_SIZE - 1, int(to_block))
            logs = self._fetch_status_logs_window(cur, end)
            for ev in logs:
                events.append(
                    {
                        "dataId": int(ev.args.dataId),
                        "newStatus": int(ev.args.newStatus),
                        "blockNumber": int(ev.blockNumber),
                    }
                )
            cur = end + 1
        return events


class PublicMetadataCatalogIndex:
    """
    Thread-safe lock-free-RPC catalog index keyed by canonical multihash digest (NOT raw CID string).
    Security & DoS guarantees:
    1. Permanent Private-Dominance Rule: ANY canonical multihash registered as rawCid or summaryCid on
       ANY dataset (Active, Paused, OR Revoked) is permanently excluded from public metadataCid access,
       blocking CIDv0 <-> CIDv1 / codec-aliasing SIWE bypasses.
    2. First-Claimant Ownership Map: tracks (earliest_data_id, owner_lower) sorted by ascending dataId
       so later cross-owner dummy datasets reusing a victim's multihash cannot spoof ownership.
    3. Global Forced-Refresh Cooldown + Single-Flight Lock-Free RPC Scan: RPC get_all_datasets() runs
       strictly OUTSIDE self._lock with single-flight Event coalescing and a global minimum cooldown
       across ALL unseen CIDs (blocking random-CID RPC amplification & lock starvation).
    """

    def __init__(
        self,
        registry_adapter,
        refresh_ttl_sec: float = 10.0,
        min_forced_refresh_sec: float = 2.0,
        provenance_lookup=None,
        provenance_backfill=None,
        sha_provenance_lookup=None,
        erased_sha_lookup=None,
        refresh_wait_timeout_sec: float = DEFAULT_CATALOG_WAIT_TIMEOUT_SEC,
        on_owners_updated=None,
        kubo_adapter=None,
        max_dag_refs_cache_entries: int = 10_000,
        dag_refs_missing_ttl_sec: float = 30.0,
    ):
        self._registry = registry_adapter
        self._kubo_adapter = kubo_adapter
        self._refresh_ttl = max(1.0, float(refresh_ttl_sec))
        self._min_forced_refresh = max(0.25, float(min_forced_refresh_sec))
        self._refresh_wait_timeout = max(0.05, float(refresh_wait_timeout_sec))
        self._provenance_lookup = provenance_lookup
        self._provenance_backfill = provenance_backfill
        self._sha_provenance_lookup = sha_provenance_lookup
        self._erased_sha_lookup = erased_sha_lookup
        self._on_owners_updated = on_owners_updated
        self._max_dag_refs_cache_entries = max(100, int(max_dag_refs_cache_entries))
        self._dag_refs_missing_ttl = max(0.0, float(dag_refs_missing_ttl_sec))
        self._lock = threading.Lock()
        self._public_metadata_mhs: set[str] = set()
        self._private_mhs: set[str] = set()
        self._dag_child_mhs_cache: OrderedDict[str, frozenset[str]] = OrderedDict()
        self._dag_child_absent_cache: OrderedDict[str, float] = OrderedDict()
        self._dag_refs_missing_cache: OrderedDict[str, float] = OrderedDict()
        self._first_registrant_by_mh: dict[str, tuple[int, str]] = {}
        self._first_registrant_details_by_mh: dict[str, tuple[int, str, str]] = {}
        self._first_registrant_details_by_sha: dict[str, tuple[int, str, str, int]] = {}
        self._datasets_by_sha: dict[str, list[dict]] = {}
        self._revoked_shas: set[str] = set()
        self._known_owners: set[str] = set()
        self._last_refresh_mono: float = 0.0
        self._last_forced_refresh_mono: float = 0.0
        self._last_failed_refresh_mono: float = 0.0
        self._last_refresh_ok: bool = False
        self._first_incomplete_dag_data_id: int | None = None
        self._refresh_in_progress: bool = False
        self._refresh_seq: int = 0
        self._invalidation_epoch: int = 0
        self._invalidated_during_refresh: set[str] = set()
        self._inflight_private_mhs: dict[str, int] = {}
        self._refresh_event: threading.Event = threading.Event()
        self._refresh_event.set()
        self.rpc_refresh_count: int = 0

    def acquire_inflight_private_mhs(self, mhs) -> set[str]:
        """
        SW-V8-S2-L01 / BOOST-V8-S2-L01: Reference-count in-flight private root & DAG-PB child leaf
        multihashes BEFORE SQLite commit so concurrent catalog refreshes or unauthenticated GETs
        NEVER re-populate `_public_metadata_mhs` during the Kubo-pin -> SQLite-commit window.
        """
        targets: set[str] = set()
        for raw in (mhs or ()):
            s = str(raw or "").strip()
            if s:
                targets.add(_try_canonical_multihash(s) or s)
        if not targets:
            return set()
        with self._lock:
            for mh_key in targets:
                self._inflight_private_mhs[mh_key] = self._inflight_private_mhs.get(mh_key, 0) + 1
                self._public_metadata_mhs.discard(mh_key)
                self._dag_refs_missing_cache.pop(mh_key, None)
                self._dag_child_absent_cache.pop(mh_key, None)
            if self._refresh_in_progress:
                self._invalidated_during_refresh.update(targets)
                self._invalidation_epoch += 1
        return targets

    def release_inflight_private_mhs(self, mhs) -> None:
        """Release reference-counted in-flight private multihashes in `finally:` strictly AFTER commit/eviction."""
        if not mhs:
            return
        targets: set[str] = set()
        for raw in mhs:
            s = str(raw or "").strip()
            if s:
                targets.add(_try_canonical_multihash(s) or s)
        if not targets:
            return
        with self._lock:
            for mh_key in targets:
                rem = self._inflight_private_mhs.get(mh_key, 0) - 1
                if rem <= 0:
                    self._inflight_private_mhs.pop(mh_key, None)
                else:
                    self._inflight_private_mhs[mh_key] = rem
            if self._refresh_in_progress:
                self._invalidated_during_refresh.update(targets)
                self._invalidation_epoch += 1

    def invalidate_dag_refs_cache(
        self,
        root_mh: str | None = None,
        child_mhs=None,
        *,
        reset_refresh_ttl: bool = True,
    ) -> None:
        """
        Clear negative (missing/errored/absent) DAG-refs cache entries AND immediately evict
        newly pinned root + child leaf multihashes from `_public_metadata_mhs` (F54 / Wave 7 / SW-V7-S2-M01).
        Invalidates the catalog snapshot TTL whenever `reset_refresh_ttl=True` and any targeted multihash was
        cached as public or absent/missing, and tracks concurrent in-flight refresh evictions via `_invalidation_epoch`.
        """
        targets: set[str] = set()
        if root_mh:
            s_root = str(root_mh).strip()
            if s_root:
                targets.add(_try_canonical_multihash(s_root) or s_root)
        if child_mhs:
            for cmh in child_mhs:
                s_cmh = str(cmh or "").strip()
                if s_cmh:
                    targets.add(_try_canonical_multihash(s_cmh) or s_cmh)
        with self._lock:
            if targets:
                had_public = False
                had_negative = False
                for mh_key in targets:
                    if self._dag_refs_missing_cache.pop(mh_key, None) is not None:
                        had_negative = True
                    if self._dag_child_absent_cache.pop(mh_key, None) is not None:
                        had_negative = True
                    if mh_key in self._public_metadata_mhs or mh_key in self._inflight_private_mhs:
                        self._public_metadata_mhs.discard(mh_key)
                        had_public = True
                if reset_refresh_ttl and (had_public or had_negative):
                    self._last_refresh_mono = 0.0
                if self._refresh_in_progress:
                    self._invalidated_during_refresh.update(targets)
                    self._invalidation_epoch += 1
            elif root_mh is None and child_mhs is None:
                self._dag_refs_missing_cache.clear()
                self._dag_child_absent_cache.clear()

    def _resolve_dag_child_multihashes(self, cid: str | None, root_mh: str) -> tuple[frozenset[str], bool]:
        """
        F54 / V5-S2-M1 / Wave 7 (SW-V6-S2-H01 / TW-S2-W6-01 / BOOST-V6-S2-H1):
        Traverse UnixFS DAG-PB child links via Kubo /api/v0/refs?arg=<cid>&recursive=true&offline=true
        (bounded & permanently cached per verified content-addressed root multihash) returning `(child_mhs, refs_ok)`.
        Deterministic blockstore absence (`FileNotFoundError`: e.g. GDPR-erased & GC'd or unpinned on-chain CIDs)
        is cached in short-TTL `_dag_child_absent_cache` and returns `(frozenset(), True)` (NOT an outage taint).
        Genuine transient Kubo faults (connection/timeout/5xx) cache in `_dag_refs_missing_cache` and return
        `(frozenset(), False)` so the caller fails closed and skips SQLite provenance backfills on that refresh!
        """
        clean_cid = str(cid or "").strip()
        if not clean_cid or not root_mh:
            return frozenset(), True
        now_m = time.monotonic()
        with self._lock:
            cached = self._dag_child_mhs_cache.get(root_mh)
            if cached is not None:
                self._dag_child_mhs_cache.move_to_end(root_mh)
                return cached, True
            absent_exp = self._dag_child_absent_cache.get(root_mh)
            if absent_exp is not None:
                if now_m < absent_exp:
                    self._dag_child_absent_cache.move_to_end(root_mh)
                    return frozenset(), True
                self._dag_child_absent_cache.pop(root_mh, None)
            miss_ts = self._dag_refs_missing_cache.get(root_mh)
            if miss_ts is not None:
                if (now_m - miss_ts) < self._dag_refs_missing_ttl:
                    self._dag_refs_missing_cache.move_to_end(root_mh)
                    return frozenset(), False
                self._dag_refs_missing_cache.pop(root_mh, None)
        list_refs_fn = getattr(self._kubo_adapter, "list_dag_refs", None)
        if not callable(list_refs_fn):
            return frozenset(), True
        try:
            ref_cids = list_refs_fn(clean_cid)
        except FileNotFoundError:
            if self._dag_refs_missing_ttl > 0.0:
                with self._lock:
                    self._dag_refs_missing_cache.pop(root_mh, None)
                    if len(self._dag_child_absent_cache) >= self._max_dag_refs_cache_entries:
                        self._dag_child_absent_cache.popitem(last=False)
                    self._dag_child_absent_cache[root_mh] = time.monotonic() + self._dag_refs_missing_ttl
                    self._dag_child_absent_cache.move_to_end(root_mh)
            return frozenset(), True
        except Exception:
            if self._dag_refs_missing_ttl > 0.0:
                with self._lock:
                    if len(self._dag_refs_missing_cache) >= self._max_dag_refs_cache_entries:
                        self._dag_refs_missing_cache.popitem(last=False)
                    self._dag_refs_missing_cache[root_mh] = time.monotonic()
                    self._dag_refs_missing_cache.move_to_end(root_mh)
            return frozenset(), False
        if ref_cids is None:
            return frozenset(), False
        child_mhs: set[str] = set()
        for rc in ref_cids:
            cmh = _try_canonical_multihash(rc)
            if cmh and cmh != root_mh:
                child_mhs.add(cmh)
        frozen = frozenset(child_mhs)
        with self._lock:
            self._dag_refs_missing_cache.pop(root_mh, None)
            self._dag_child_absent_cache.pop(root_mh, None)
            if len(self._dag_child_mhs_cache) >= self._max_dag_refs_cache_entries:
                self._dag_child_mhs_cache.popitem(last=False)
            self._dag_child_mhs_cache[root_mh] = frozen
            self._dag_child_mhs_cache.move_to_end(root_mh)
        return frozen, True

    def _run_refresh_if_needed(
        self,
        *,
        force_unseen: bool = False,
        force_authoritative: bool = False,
        bypass_failure_backoff: bool = False,
    ) -> None:
        getter = getattr(self._registry, "get_all_datasets", None)
        if not callable(getter):
            with self._lock:
                self._public_metadata_mhs = set()
                self._private_mhs = set()
                self._first_registrant_by_mh = {}
                self._first_registrant_details_by_mh = {}
                self._first_registrant_details_by_sha = {}
                self._datasets_by_sha = {}
                self._revoked_shas = set()
                self._known_owners = set()
                self._last_refresh_mono = time.monotonic()
                self._last_refresh_ok = True
                self._first_incomplete_dag_data_id = None
            return

        # F53: Track monotonic wait deadline and minimum required scan sequence so
        # force_authoritative=True coalescing onto an older already-running scan NEVER
        # returns stale pre-request data (loops cleanly for a fresh authoritative scan).
        deadline_mono = time.monotonic() + self._refresh_wait_timeout
        min_required_seq: int | None = None

        while True:
            now_mono = time.monotonic()
            waited_seq = 0
            with self._lock:
                in_failure_backoff = (
                    not bypass_failure_backoff
                    and self._last_failed_refresh_mono > 0.0
                    and (now_mono - self._last_failed_refresh_mono) < self._min_forced_refresh
                )
                if in_failure_backoff:
                    return
                if force_authoritative and min_required_seq is None:
                    min_required_seq = self._refresh_seq + 1
                stale = self._last_refresh_mono == 0.0 or (now_mono - self._last_refresh_mono) >= self._refresh_ttl
                can_force = force_authoritative or (
                    force_unseen
                    and (
                        self._last_forced_refresh_mono == 0.0
                        or (now_mono - self._last_forced_refresh_mono) >= self._min_forced_refresh
                    )
                )
                if not stale and not can_force:
                    return
                if self._refresh_in_progress:
                    wait_ev = self._refresh_event
                    waited_seq = self._refresh_seq
                else:
                    self._refresh_in_progress = True
                    self._refresh_seq += 1
                    start_inv_epoch = self._invalidation_epoch
                    self._invalidated_during_refresh.clear()
                    wait_ev = threading.Event()
                    self._refresh_event = wait_ev
                    if not stale and force_unseen and not force_authoritative:
                        self._last_forced_refresh_mono = now_mono
                    break
            # Coalesce onto the single in-flight RPC refresh OUTSIDE self._lock
            rem_wait = deadline_mono - time.monotonic()
            if rem_wait <= 0.0:
                if stale or force_authoritative or force_unseen:
                    raise TimeoutError("Catalog refresh timed out")
                return
            signaled = wait_ev.wait(timeout=rem_wait)
            if not signaled and (stale or force_authoritative or force_unseen):
                raise TimeoutError("Catalog refresh timed out")
            # F53: If force_authoritative=True waited on an OLDER scan started before our call,
            # loop around to execute or join a fresh scan with seq >= min_required_seq!
            if force_authoritative and min_required_seq is not None and waited_seq < min_required_seq:
                continue
            return

        # Execute RPC scan & provenance checks strictly OUTSIDE self._lock so cached readers & workers are never blocked
        computed_snapshot = None
        rpc_ok = False
        try:
            datasets = getter() or []
            sorted_ds = sorted(
                [ds for ds in datasets if isinstance(ds, dict)],
                key=lambda d: int(d.get("dataId", 0)),
            )
            private_mhs: set[str] = set()
            active_meta_mhs: set[str] = set()
            first_reg: dict[str, tuple[int, str]] = {}
            first_reg_details: dict[str, tuple[int, str, str]] = {}
            first_reg_details_by_sha: dict[str, tuple[int, str, str, int]] = {}
            datasets_by_sha: dict[str, list[dict]] = {}
            revoked_shas: set[str] = set()
            known_owners: set[str] = set()
            backfill_pairs: list[tuple[str, str, str]] = []
            dag_refs_incomplete = False
            first_incomplete_dag_data_id: int | None = None
            prov_cache: dict[str, tuple[str | None, bool]] = {}
            sha_prov_cache: dict[str, str | None] = {}
            erased_sha_cache: dict[str, str | None] = {}
            orig_creator_cache: dict[int, str] = {}
            artifact_hash_getter = getattr(self._registry, "get_artifact_hashes", None)
            prov_lookup_fn = self._provenance_lookup
            if callable(prov_lookup_fn):
                prov_owner_obj = getattr(prov_lookup_fn, "__self__", None)
                if (
                    prov_owner_obj is not None
                    and getattr(prov_lookup_fn, "__name__", "") == "get_upload_provenance"
                ):
                    verified_upgrade = getattr(prov_owner_obj, "get_upload_provenance_with_verified", None)
                    if callable(verified_upgrade):
                        prov_lookup_fn = verified_upgrade

            def _lookup_prov_details(mh: str) -> tuple[str | None, bool]:
                if mh in prov_cache:
                    return prov_cache[mh]
                val: str | None = None
                verified = False
                if callable(prov_lookup_fn):
                    try:
                        raw_p = prov_lookup_fn(mh)
                        if isinstance(raw_p, tuple) and len(raw_p) >= 2:
                            if raw_p[0]:
                                val = str(raw_p[0]).strip().lower()
                                verified = bool(raw_p[1])
                        elif raw_p:
                            val = str(raw_p).strip().lower()
                            verified = True
                    except Exception:
                        val = None
                        verified = False
                res_pair = (val, verified)
                prov_cache[mh] = res_pair
                return res_pair

            def _lookup_prov(mh: str) -> str | None:
                return _lookup_prov_details(mh)[0]

            def _lookup_sha_prov(sha_hex: str) -> str | None:
                if sha_hex in sha_prov_cache:
                    return sha_prov_cache[sha_hex]
                val: str | None = None
                if callable(self._sha_provenance_lookup):
                    try:
                        raw_p = self._sha_provenance_lookup(sha_hex)
                        if raw_p:
                            val = str(raw_p).strip().lower()
                    except Exception:
                        val = None
                sha_prov_cache[sha_hex] = val
                return val

            def _lookup_erased_sha(sha_hex: str) -> str | None:
                if sha_hex in erased_sha_cache:
                    return erased_sha_cache[sha_hex]
                val: str | None = None
                if callable(self._erased_sha_lookup):
                    try:
                        raw_e = self._erased_sha_lookup(sha_hex)
                        if raw_e is not None:
                            val = str(raw_e).strip().lower()
                    except Exception:
                        val = None
                erased_sha_cache[sha_hex] = val
                return val

            def _get_orig_creator(ds_obj: dict, ds_id: int) -> str:
                if ds_id in orig_creator_cache:
                    return orig_creator_cache[ds_id]
                resolved = _resolve_item_original_creator(self._registry, ds_obj)
                orig_creator_cache[ds_id] = resolved
                return resolved

            def _is_ds_authorized_for_mh(ds_obj: dict, ds_id: int, owner_lower: str, mh: str) -> bool:
                prov_l, prov_verified = _lookup_prov_details(mh)
                if prov_l and prov_verified:
                    if owner_lower == prov_l:
                        return True
                    orig_c = _get_orig_creator(ds_obj, ds_id)
                    return bool(orig_c) and orig_c == prov_l
                existing = first_reg_details.get(mh)
                if existing is not None:
                    _, earliest_owner, earliest_creator = existing
                    allowed_owners = {a for a in (earliest_owner, earliest_creator) if a}
                    if allowed_owners:
                        if owner_lower in allowed_owners:
                            return True
                        orig_c = _get_orig_creator(ds_obj, ds_id)
                        return bool(orig_c) and orig_c in allowed_owners
                return True

            for ds in sorted_ds:
                d_id = int(ds.get("dataId", 0))
                status = int(ds.get("status", -1))
                owner_l = str(ds.get("currentOwner") or "").strip().lower()
                if owner_l:
                    known_owners.add(owner_l)
                raw_mh = _try_canonical_multihash(ds.get("rawCid"))
                sum_mh = _try_canonical_multihash(ds.get("summaryCid"))
                meta_mh = _try_canonical_multihash(ds.get("metadataCid"))

                raw_sha = _normalize_sha256_hex(ds.get("rawDataHash"))
                sum_sha = _normalize_sha256_hex(ds.get("summaryHash") or ds.get("summaryDataHash"))
                meta_sha = _normalize_sha256_hex(ds.get("metadataHash"))
                if (
                    d_id > 0
                    and "summaryHash" not in ds
                    and "summaryDataHash" not in ds
                    and callable(artifact_hash_getter)
                ):
                    ah_res = artifact_hash_getter(d_id)
                    if ah_res and len(ah_res) >= 3:
                        raw_sha = raw_sha or _normalize_sha256_hex(ah_res[0])
                        sum_sha = sum_sha or _normalize_sha256_hex(ah_res[1])
                        meta_sha = meta_sha or _normalize_sha256_hex(ah_res[2])

                # 1. Cross-codec SHA-256 content-hash provenance & GDPR revocation index FIRST
                #    so backfill_pairs below knows the authoritative first registrant for each SHA!
                orig_c_cached: str | None = None
                for field_kind, sha_val, field_cid, field_mh in (
                    ("raw", raw_sha, ds.get("rawCid"), raw_mh),
                    ("summary", sum_sha, ds.get("summaryCid"), sum_mh),
                    ("metadata", meta_sha, ds.get("metadataCid"), meta_mh),
                ):
                    if not sha_val:
                        continue
                    if orig_c_cached is None:
                        orig_c_cached = _get_orig_creator(ds, d_id)
                    field_mh_auth = (not field_mh) or _is_ds_authorized_for_mh(ds, d_id, owner_l, field_mh)
                    datasets_by_sha.setdefault(sha_val, []).append(
                        {
                            "dataId": d_id,
                            "owner": owner_l,
                            "originalCreator": orig_c_cached,
                            "status": status,
                            "cid": str(field_cid or "").strip(),
                            "kind": field_kind,
                            "mhAuthorized": field_mh_auth,
                        }
                    )
                    if field_mh_auth and sha_val not in first_reg_details_by_sha:
                        sha_prov_l = _lookup_sha_prov(sha_val)
                        erased_owner_l = _lookup_erased_sha(sha_val)
                        # A persistent GDPR erasure tombstone's canonical owner strictly overrides any
                        # stale/unauthorized pre-existing upload_provenance row for the same SHA-256.
                        auth_sha_prov = (erased_owner_l if erased_owner_l else None) or sha_prov_l
                        if not auth_sha_prov or owner_l == auth_sha_prov or (bool(orig_c_cached) and orig_c_cached == auth_sha_prov):
                            first_reg_details_by_sha[sha_val] = (d_id, owner_l, orig_c_cached, status)

                # 2. REV-02 + BOOST-H01 defense: only provenance/first-registrant-authorized datasets
                #    can classify rawCid/summaryCid into private_mhs or claim first_reg.
                #    backfill_pairs ALWAYS writes sha_verified=0, and ONLY attaches a SHA-256 when
                #    d_id IS the first registrant of that SHA AND no gateway-verified (sha_verified=1)
                #    provenance exists for that SHA (blocks V2A & V2B summaryHash backfill poisoning!).
                def _eligible_backfill_sha(sha_candidate: str) -> str:
                    if not sha_candidate:
                        return ""
                    if _lookup_sha_prov(sha_candidate) is not None:
                        return ""
                    first_s_hit = first_reg_details_by_sha.get(sha_candidate)
                    if first_s_hit is not None and first_s_hit[0] == d_id:
                        return sha_candidate
                    return ""

                for priv_cid, priv_mh, priv_sha in (
                    (ds.get("rawCid"), raw_mh, raw_sha),
                    (ds.get("summaryCid"), sum_mh, sum_sha),
                ):
                    if not priv_mh:
                        continue
                    if not _is_ds_authorized_for_mh(ds, d_id, owner_l, priv_mh):
                        continue
                    private_mhs.add(priv_mh)
                    # F54 / V4-S2-M1 / V5-S2-M1: Include all UnixFS DAG-PB child leaf multihashes (bounded & cached) in
                    # private_mhs AND index every child leaf under Victim's earliest (d_id, owner_l, orig_c) +
                    # upload_provenance backfill. If ANY dataset's DAG-refs lookup failed (`refs_ok == False`), mark
                    # `dag_refs_incomplete = True` so this refresh skips SQLite backfill (zero transient poisoning!).
                    child_mhs, refs_ok = self._resolve_dag_child_multihashes(priv_cid, priv_mh)
                    if not refs_ok:
                        dag_refs_incomplete = True
                        if first_incomplete_dag_data_id is None or d_id < first_incomplete_dag_data_id:
                            first_incomplete_dag_data_id = d_id
                    if child_mhs:
                        private_mhs.update(child_mhs)
                    orig_c: str | None = None
                    if priv_mh not in first_reg_details:
                        orig_c = orig_c_cached if orig_c_cached is not None else _get_orig_creator(ds, d_id)
                        first_reg_details[priv_mh] = (d_id, owner_l, orig_c)
                        first_reg[priv_mh] = (d_id, owner_l)
                        if status != 2:
                            canon_p = orig_c or owner_l
                            bf_sha = _eligible_backfill_sha(priv_sha)
                            if canon_p and (_lookup_prov(priv_mh) is None or bf_sha):
                                backfill_pairs.append((priv_mh, canon_p, bf_sha))
                    if child_mhs:
                        if orig_c is None:
                            orig_c = orig_c_cached if orig_c_cached is not None else _get_orig_creator(ds, d_id)
                        canon_child_p = orig_c or owner_l
                        for cmh in child_mhs:
                            if cmh not in first_reg_details:
                                first_reg_details[cmh] = (d_id, owner_l, orig_c)
                                first_reg[cmh] = (d_id, owner_l)
                            if status != 2 and canon_child_p and _lookup_prov(cmh) is None:
                                backfill_pairs.append((cmh, canon_child_p, ""))

                if meta_mh and _is_ds_authorized_for_mh(ds, d_id, owner_l, meta_mh):
                    if meta_mh not in first_reg_details:
                        orig_c = orig_c_cached if orig_c_cached is not None else _get_orig_creator(ds, d_id)
                        first_reg_details[meta_mh] = (d_id, owner_l, orig_c)
                        first_reg[meta_mh] = (d_id, owner_l)
                        if status != 2:
                            canon_p = orig_c or owner_l
                            bf_sha = _eligible_backfill_sha(meta_sha)
                            if canon_p and (_lookup_prov(meta_mh) is None or bf_sha):
                                backfill_pairs.append((meta_mh, canon_p, bf_sha))
                    if status == 0 and (
                        first_incomplete_dag_data_id is None or d_id <= first_incomplete_dag_data_id
                    ):
                        active_meta_mhs.add(meta_mh)

            for sha_val, ds_entries in datasets_by_sha.items():
                first_s = first_reg_details_by_sha.get(sha_val)
                erased_owner_l = _lookup_erased_sha(sha_val)
                sha_prov_l = _lookup_sha_prov(sha_val)
                if erased_owner_l:
                    auth_owners = {erased_owner_l}
                    if first_s is not None and erased_owner_l in {first_s[1], first_s[2]}:
                        auth_owners.update(a for a in (first_s[1], first_s[2]) if a)
                elif first_s is not None:
                    auth_owners = {a for a in (first_s[1], first_s[2]) if a}
                elif sha_prov_l:
                    # BOOST-H01 V1 defense: if a front-runner registered & revoked a dummy dataset
                    # BEFORE the verified SIWE uploader landed on-chain, first_s is None — anchoring
                    # auth_owners to {sha_prov_l} prevents poisoning revoked_shas against Victim!
                    auth_owners = {sha_prov_l}
                else:
                    auth_owners = set()
                has_revoked_auth = erased_owner_l is not None
                has_active_auth = False
                for ent in ds_entries:
                    if not ent.get("mhAuthorized", True):
                        continue
                    ent_owners = {a for a in (ent["owner"], ent["originalCreator"]) if a}
                    is_auth = (not auth_owners) or bool(ent_owners & auth_owners)
                    if not is_auth:
                        continue
                    if ent["status"] == 2:
                        has_revoked_auth = True
                    else:
                        has_active_auth = True
                if has_revoked_auth and not has_active_auth:
                    revoked_shas.add(sha_val)

            # REV-01 / V5-S2-M1 defense: backfill missing upload_provenance rows for already-anchored active/paused
            # datasets ONLY when every dataset's DAG-PB child-ref lookup succeeded (`not dag_refs_incomplete`),
            # preventing a transient Kubo blip from letting a later dataset poison SQLite provenance for a child leaf.
            if backfill_pairs and not dag_refs_incomplete and callable(self._provenance_backfill):
                try:
                    self._provenance_backfill(backfill_pairs)
                except Exception:
                    pass

            computed_snapshot = (
                private_mhs,
                active_meta_mhs - private_mhs,
                first_reg,
                first_reg_details,
                first_reg_details_by_sha,
                datasets_by_sha,
                revoked_shas,
                known_owners,
                first_incomplete_dag_data_id,
            )
            rpc_ok = True
        except Exception:
            rpc_ok = False
        finally:
            finish_mono = time.monotonic()
            with self._lock:
                self.rpc_refresh_count += 1
                self._last_refresh_ok = rpc_ok
                if rpc_ok and computed_snapshot is not None:
                    (
                        self._private_mhs,
                        new_public_mhs,
                        self._first_registrant_by_mh,
                        self._first_registrant_details_by_mh,
                        self._first_registrant_details_by_sha,
                        self._datasets_by_sha,
                        self._revoked_shas,
                        self._known_owners,
                        self._first_incomplete_dag_data_id,
                    ) = computed_snapshot
                    inflight_priv = set(self._inflight_private_mhs.keys())
                    if self._invalidation_epoch != start_inv_epoch:
                        self._public_metadata_mhs = (new_public_mhs - self._invalidated_during_refresh) - inflight_priv
                        self._last_refresh_mono = 0.0
                    else:
                        self._public_metadata_mhs = new_public_mhs - inflight_priv
                        self._last_refresh_mono = finish_mono
                    self._last_failed_refresh_mono = 0.0
                else:
                    self._last_failed_refresh_mono = finish_mono
                    # Fail closed on prolonged RPC outage so revoked datasets cannot stay cached indefinitely
                    if self._last_refresh_mono > 0.0 and (finish_mono - self._last_refresh_mono) >= 3.0 * self._refresh_ttl:
                        self._public_metadata_mhs = set()
                self._invalidated_during_refresh.clear()
                self._refresh_in_progress = False
                wait_ev.set()
            if rpc_ok and computed_snapshot is not None and callable(self._on_owners_updated):
                try:
                    self._on_owners_updated(computed_snapshot[7])
                except Exception:
                    pass

    def is_public_active_metadata_cid(self, cid: str) -> bool:
        mh = _try_canonical_multihash(cid)
        if not mh:
            return False
        # Non-blocking fast path for in-flight private uploads & already-known CIDs while a routine TTL refresh is in flight
        now_mono = time.monotonic()
        with self._lock:
            if mh in self._inflight_private_mhs:
                return False
            if (
                self._refresh_in_progress
                and self._last_refresh_mono > 0.0
                and (now_mono - self._last_refresh_mono) < 3.0 * self._refresh_ttl
            ):
                if mh in self._private_mhs:
                    return False
                if mh in self._public_metadata_mhs:
                    return True
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            if mh in self._inflight_private_mhs or mh in self._private_mhs:
                return False
            if mh in self._public_metadata_mhs:
                return True
        # Unseen multihash: subject to strict global forced-refresh cooldown (max 1 RPC per min_forced_refresh_sec)
        self._run_refresh_if_needed(force_unseen=True)
        with self._lock:
            return (
                mh in self._public_metadata_mhs
                and mh not in self._private_mhs
                and mh not in self._inflight_private_mhs
            )

    def get_first_registrant(
        self,
        multihash: str,
        *,
        allow_authoritative_refresh: bool = False,
    ) -> tuple[int, str] | None:
        if not multihash:
            return None
        now_m = time.monotonic()
        with self._lock:
            prev_count = self.rpc_refresh_count
            pre_entry = self._first_registrant_by_mh.get(multihash)
            incomplete_id = self._first_incomplete_dag_data_id
            entry_tainted = (
                incomplete_id is not None
                and pre_entry is not None
                and int(pre_entry[0]) > incomplete_id
            )
            is_fresh = (
                self._last_refresh_mono > 0.0
                and (now_m - self._last_refresh_mono) < self._refresh_ttl
                and not entry_tainted
            )
        if allow_authoritative_refresh:
            if is_fresh and pre_entry is not None:
                return pre_entry
            self._run_refresh_if_needed(force_authoritative=True)
            with self._lock:
                entry = self._first_registrant_by_mh.get(multihash)
                if (
                    entry is not None
                    and self._first_incomplete_dag_data_id is not None
                    and int(entry[0]) > self._first_incomplete_dag_data_id
                ):
                    return None
                return entry
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            entry = self._first_registrant_by_mh.get(multihash)
            incomplete_id = self._first_incomplete_dag_data_id
            if entry is not None and incomplete_id is not None and int(entry[0]) > incomplete_id:
                entry = None
            just_attempted_refresh = self.rpc_refresh_count > prev_count
            in_recent_failure = (
                not self._last_refresh_ok
                and self._last_failed_refresh_mono > 0.0
                and (time.monotonic() - self._last_failed_refresh_mono) < self._min_forced_refresh
            )
        if entry is None and not just_attempted_refresh and not in_recent_failure:
            self._run_refresh_if_needed(force_unseen=True)
            with self._lock:
                entry = self._first_registrant_by_mh.get(multihash)
                incomplete_id = self._first_incomplete_dag_data_id
                if entry is not None and incomplete_id is not None and int(entry[0]) > incomplete_id:
                    entry = None
        return entry

    def get_first_registrant_info(
        self,
        multihash: str,
        *,
        allow_authoritative_refresh: bool = False,
    ) -> tuple[int, str, str] | None:
        if not multihash:
            return None
        now_m = time.monotonic()
        with self._lock:
            prev_count = self.rpc_refresh_count
            pre_entry = (
                self._first_registrant_details_by_mh.get(multihash)
                if multihash in self._first_registrant_by_mh
                else None
            )
            incomplete_id = self._first_incomplete_dag_data_id
            entry_tainted = (
                incomplete_id is not None
                and pre_entry is not None
                and int(pre_entry[0]) > incomplete_id
            )
            is_fresh = (
                self._last_refresh_mono > 0.0
                and (now_m - self._last_refresh_mono) < self._refresh_ttl
                and not entry_tainted
            )
        if allow_authoritative_refresh:
            if is_fresh and pre_entry is not None:
                return pre_entry
            self._run_refresh_if_needed(force_authoritative=True)
            with self._lock:
                entry = (
                    self._first_registrant_details_by_mh.get(multihash)
                    if multihash in self._first_registrant_by_mh
                    else None
                )
                if (
                    entry is not None
                    and self._first_incomplete_dag_data_id is not None
                    and int(entry[0]) > self._first_incomplete_dag_data_id
                ):
                    return None
                return entry
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            entry = (
                self._first_registrant_details_by_mh.get(multihash)
                if multihash in self._first_registrant_by_mh
                else None
            )
            incomplete_id = self._first_incomplete_dag_data_id
            if entry is not None and incomplete_id is not None and int(entry[0]) > incomplete_id:
                entry = None
            just_attempted_refresh = self.rpc_refresh_count > prev_count
            in_recent_failure = (
                not self._last_refresh_ok
                and self._last_failed_refresh_mono > 0.0
                and (time.monotonic() - self._last_failed_refresh_mono) < self._min_forced_refresh
            )
        if entry is None and not just_attempted_refresh and not in_recent_failure:
            self._run_refresh_if_needed(force_unseen=True)
            with self._lock:
                entry = (
                    self._first_registrant_details_by_mh.get(multihash)
                    if multihash in self._first_registrant_by_mh
                    else None
                )
                incomplete_id = self._first_incomplete_dag_data_id
                if entry is not None and incomplete_id is not None and int(entry[0]) > incomplete_id:
                    entry = None
        return entry

    def get_first_registrant_by_sha(
        self,
        sha256_hex: str,
        *,
        allow_authoritative_refresh: bool = False,
    ) -> tuple[int, str, str, int] | None:
        sha_key = _normalize_sha256_hex(sha256_hex)
        if not sha_key:
            return None
        now_m = time.monotonic()
        with self._lock:
            prev_count = self.rpc_refresh_count
            pre_entry = self._first_registrant_details_by_sha.get(sha_key)
            is_fresh = self._last_refresh_mono > 0.0 and (now_m - self._last_refresh_mono) < self._refresh_ttl
        if allow_authoritative_refresh:
            if is_fresh and pre_entry is not None:
                return pre_entry
            self._run_refresh_if_needed(force_authoritative=True)
            with self._lock:
                return self._first_registrant_details_by_sha.get(sha_key)
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            entry = self._first_registrant_details_by_sha.get(sha_key)
            just_attempted_refresh = self.rpc_refresh_count > prev_count
            in_recent_failure = (
                not self._last_refresh_ok
                and self._last_failed_refresh_mono > 0.0
                and (time.monotonic() - self._last_failed_refresh_mono) < self._min_forced_refresh
            )
        if entry is None and not just_attempted_refresh and not in_recent_failure:
            self._run_refresh_if_needed(force_unseen=True)
            with self._lock:
                entry = self._first_registrant_details_by_sha.get(sha_key)
        return entry

    def get_upload_provenance_snapshot(
        self,
        multihash: str | None,
        sha256_hex: str | None,
        *,
        allow_authoritative_refresh: bool = False,
    ) -> tuple[tuple[int, str, str] | None, tuple[int, str, str, int] | None, bool, bool, bool]:
        """
        Single-RPC atomic catalog lookup returning
        `(first_info_by_mh, first_info_by_sha, is_sha_revoked, refresh_ok, incomplete_dag_refs)`
        captured under ONE `self._lock` acquisition (closes SW-V6-S2-M02 split-snapshot TOCTOU).
        """
        mh_key = str(multihash or "").strip()
        sha_key = _normalize_sha256_hex(sha256_hex)
        if allow_authoritative_refresh:
            # Always perform a single authoritative refresh (subject to failure backoff) so recent
            # GDPR revocations (status=2) or ERC-721 transfers are never masked by a warm TTL cache.
            self._run_refresh_if_needed(force_authoritative=True)
            with self._lock:
                mh_entry = self._first_registrant_details_by_mh.get(mh_key) if mh_key else None
                incomplete_id = self._first_incomplete_dag_data_id
                if mh_entry is not None and incomplete_id is not None and int(mh_entry[0]) > incomplete_id:
                    mh_entry = None
                sha_entry = self._first_registrant_details_by_sha.get(sha_key) if sha_key else None
                sha_revoked = bool(sha_key and sha_key in self._revoked_shas)
                refresh_ok = bool(self._last_refresh_ok)
                incomplete_dag = incomplete_id is not None
            return mh_entry, sha_entry, sha_revoked, refresh_ok, incomplete_dag
        with self._lock:
            prev_count = self.rpc_refresh_count
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            mh_entry = self._first_registrant_details_by_mh.get(mh_key) if mh_key else None
            incomplete_id = self._first_incomplete_dag_data_id
            if mh_entry is not None and incomplete_id is not None and int(mh_entry[0]) > incomplete_id:
                mh_entry = None
            sha_entry = self._first_registrant_details_by_sha.get(sha_key) if sha_key else None
            sha_revoked = bool(sha_key and sha_key in self._revoked_shas)
            refresh_ok = bool(self._last_refresh_ok)
            incomplete_dag = incomplete_id is not None
            just_attempted_refresh = self.rpc_refresh_count > prev_count
            in_recent_failure = (
                not self._last_refresh_ok
                and self._last_failed_refresh_mono > 0.0
                and (time.monotonic() - self._last_failed_refresh_mono) < self._min_forced_refresh
            )
        need_force = (
            (bool(mh_key) and mh_entry is None)
            or (bool(sha_key) and sha_entry is None and not sha_revoked)
        )
        if need_force and not just_attempted_refresh and not in_recent_failure:
            self._run_refresh_if_needed(force_unseen=True)
            with self._lock:
                mh_entry = self._first_registrant_details_by_mh.get(mh_key) if mh_key else None
                incomplete_id = self._first_incomplete_dag_data_id
                if mh_entry is not None and incomplete_id is not None and int(mh_entry[0]) > incomplete_id:
                    mh_entry = None
                sha_entry = self._first_registrant_details_by_sha.get(sha_key) if sha_key else None
                sha_revoked = bool(sha_key and sha_key in self._revoked_shas)
                refresh_ok = bool(self._last_refresh_ok)
                incomplete_dag = incomplete_id is not None
        return mh_entry, sha_entry, sha_revoked, refresh_ok, incomplete_dag

    def get_upload_provenance_info(
        self,
        multihash: str | None,
        sha256_hex: str | None,
        *,
        allow_authoritative_refresh: bool = False,
    ) -> tuple[tuple[int, str, str] | None, tuple[int, str, str, int] | None, bool]:
        """Single-RPC atomic catalog lookup returning (first_info_by_mh, first_info_by_sha, is_sha_revoked)."""
        mh_entry, sha_entry, sha_revoked, _, _ = self.get_upload_provenance_snapshot(
            multihash, sha256_hex, allow_authoritative_refresh=allow_authoritative_refresh
        )
        return mh_entry, sha_entry, sha_revoked

    def has_incomplete_dag_refs(self) -> bool:
        with self._lock:
            return self._first_incomplete_dag_data_id is not None

    def is_revoked_sha(self, sha256_hex: str) -> bool:
        sha_key = _normalize_sha256_hex(sha256_hex)
        if not sha_key:
            return False
        with self._lock:
            return sha_key in self._revoked_shas

    def get_datasets_by_sha(self, sha256_hex: str) -> list[dict]:
        sha_key = _normalize_sha256_hex(sha256_hex)
        if not sha_key:
            return []
        with self._lock:
            return list(self._datasets_by_sha.get(sha_key, []))

    def last_refresh_succeeded(self) -> bool:
        with self._lock:
            return bool(self._last_refresh_ok)

    def refresh_now(self) -> bool:
        try:
            self._run_refresh_if_needed(force_authoritative=True, bypass_failure_backoff=True)
        except TimeoutError:
            return False
        return self.last_refresh_succeeded()

    def is_known_dataset_owner(self, address: str) -> bool:
        addr_l = str(address or "").strip().lower()
        if not addr_l:
            return False
        self._run_refresh_if_needed(force_unseen=False)
        with self._lock:
            return addr_l in self._known_owners

    def invalidate(self) -> None:
        with self._lock:
            self._last_refresh_mono = 0.0
            self._last_forced_refresh_mono = 0.0
            self._last_failed_refresh_mono = 0.0


class KuboHttpAdapter:
    """Private internal Kubo RPC adapter with true 64 KiB streaming read & upload (zero full-RAM buffer)."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:5001",
        timeout_sec: float = 30.0,
        stream_timeout_sec: float = DEFAULT_KUBO_STREAM_TIMEOUT_SEC,
        gc_timeout_sec: float = 180.0,
        offline: bool = True,
    ):
        self.rpc_url = rpc_url.rstrip("/")
        self.timeout_sec = float(timeout_sec)
        # F51: Align large ciphertext stream/upload timeout (300s) with Caddyfile.example 300s read/write deadlines
        self.stream_timeout_sec = max(float(timeout_sec), float(stream_timeout_sec))
        self.gc_timeout_sec = max(float(timeout_sec), float(gc_timeout_sec))
        self.offline = bool(offline)

    def _open_post(self, path_and_query: str, *, timeout_sec: float | None = None):
        req = urllib.request.Request(f"{self.rpc_url}{path_and_query}", data=b"", method="POST")
        eff_timeout = self.timeout_sec if timeout_sec is None else float(timeout_sec)
        return urllib.request.urlopen(req, timeout=eff_timeout)

    def _post(
        self,
        path_and_query: str,
        *,
        timeout_sec: float | None = None,
        discard_body: bool = False,
    ) -> bytes:
        with self._open_post(path_and_query, timeout_sec=timeout_sec) as resp:
            if discard_body:
                while resp.read(STREAM_CHUNK_BYTES):
                    pass
                return b""
            chunks = []
            total = 0
            while True:
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    raise ValueError(f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes).")
                chunks.append(chunk)
            return b"".join(chunks)

    @staticmethod
    def _read_http_error(err: urllib.error.HTTPError) -> str:
        try:
            return err.read().decode("utf-8", errors="ignore").lower()
        finally:
            try:
                err.close()
            except Exception:
                pass

    def health_check(self) -> bool:
        try:
            self._post("/api/v0/version", timeout_sec=min(self.timeout_sec, 5.0))
            return True
        except Exception:
            return False

    def open_cid_stream(self, cid: str):
        """
        Open a live HTTP response stream to private Kubo for `cid` (/api/v0/cat?offline=true,
        falling back to /api/v0/block/get?offline=true for non-UnixFS codecs like DAG-CBOR).
        Caller is responsible for closing the returned response object.
        """
        clean = validate_cid(cid)
        params = {"arg": clean}
        if self.offline:
            params["offline"] = "true"
        q = urllib.parse.urlencode(params)
        try:
            return self._open_post(f"/api/v0/cat?{q}", timeout_sec=self.stream_timeout_sec)
        except urllib.error.HTTPError as err:
            body = self._read_http_error(err)
            if err.code == 404 or "not found" in body or "could not find" in body:
                raise FileNotFoundError(f"CID {clean} is not present in local private Kubo blockstore.") from err
            if (
                "unknown node type" in body
                or "unrecognized node type" in body
                or "expected protobuf" in body
                or "proto:" in body
                or "not a file" in body
                or "dag node is a directory" in body
                or "operation not supported" in body
            ):
                try:
                    return self._open_post(f"/api/v0/block/get?{q}", timeout_sec=self.stream_timeout_sec)
                except urllib.error.HTTPError as blk_err:
                    blk_body = self._read_http_error(blk_err)
                    if blk_err.code == 404 or "not found" in blk_body or "could not find" in blk_body:
                        raise FileNotFoundError(
                            f"CID {clean} is not present in local private Kubo blockstore."
                        ) from blk_err
                    raise
            raise

    def cat_cid(self, cid: str) -> bytes:
        resp = self.open_cid_stream(cid)
        try:
            chunks = []
            total = 0
            while True:
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    raise ValueError(f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes).")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            try:
                resp.close()
            except Exception:
                pass

    def add_stream(
        self,
        stream,
        filename: str,
        content_length: int,
        *,
        cid_version: int = 1,
        pin: bool = True,
        only_hash: bool = False,
        timeout_sec: float | None = None,
    ) -> dict:
        """
        Stream-upload a bounded file object to private Kubo /api/v0/add?pin=<bool>&cid-version=1
        (or only-hash=true for zero-block-write CID precomputation) in 64 KiB chunks.
        """
        safe_name = sanitize_upload_filename(filename)
        if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
            raise ValueError(f"Upload size {content_length} exceeds MAX_UPLOAD_BYTES ({MAX_UPLOAD_BYTES}).")
        parsed = urllib.parse.urlparse(self.rpc_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid Kubo RPC URL: {redact_sensitive_url_text(self.rpc_url)}")

        boundary = f"----GenoChainBoundary{secrets.token_hex(16)}"
        prefix = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        suffix = f"\r\n--{boundary}--\r\n".encode("utf-8")
        total_body_len = len(prefix) + int(content_length) + len(suffix)

        base_path = parsed.path.rstrip("/")
        params = {
            "pin": "true" if (pin and not only_hash) else "false",
            "cid-version": str(int(cid_version)),
        }
        if only_hash:
            params["only-hash"] = "true"
        q = urllib.parse.urlencode(params)
        target_path = f"{base_path}/api/v0/add?{q}"

        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        eff_add_timeout = self.stream_timeout_sec if timeout_sec is None else max(self.timeout_sec, float(timeout_sec))
        conn = conn_cls(parsed.hostname, port, timeout=eff_add_timeout)
        try:
            conn.putrequest("POST", target_path)
            conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            conn.putheader("Content-Length", str(total_body_len))
            conn.endheaders()
            conn.send(prefix)
            remaining = int(content_length)
            while remaining > 0:
                chunk = stream.read(min(STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    raise IOError("Unexpected EOF while streaming upload payload to Kubo.")
                conn.send(chunk)
                remaining -= len(chunk)
            conn.send(suffix)
            resp = conn.getresponse()
            raw_body = resp.read(65536).decode("utf-8", errors="replace")
            if resp.status != 200:
                raise RuntimeError(f"Kubo /api/v0/add failed (HTTP {resp.status}): {raw_body[:240]}")
            # Kubo may emit newline-delimited JSON objects; parse the last non-empty JSON line
            lines = [ln.strip() for ln in raw_body.splitlines() if ln.strip()]
            payload = json.loads(lines[-1]) if lines else {}
            cid = validate_cid(str(payload.get("Hash") or ""))
            size_val = int(payload.get("Size") or content_length)
            return {"cid": cid, "size": size_val}
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def pin_cid(self, cid: str) -> bool:
        """Recursively pin an already-added CID in private Kubo strictly after provenance authorization."""
        clean = validate_cid(cid)
        q = urllib.parse.urlencode({"arg": clean, "recursive": "true"})
        self._post(f"/api/v0/pin/add?{q}")
        return True

    def unpin_cid(self, cid: str) -> bool:
        clean = validate_cid(cid)
        q = urllib.parse.urlencode({"arg": clean})
        try:
            self._post(f"/api/v0/pin/rm?{q}")
            return True
        except urllib.error.HTTPError as err:
            body = self._read_http_error(err)
            if "not pinned" in body:
                return False
            raise

    def list_dag_refs(
        self,
        cid: str,
        *,
        max_refs: int = 4096,
        max_depth: int = 16,
        max_response_bytes: int = 4 * 1024 * 1024,
        timeout_sec: float | None = None,
    ) -> list[str]:
        """
        F54: Bounded UnixFS DAG-PB child link traversal via Kubo /api/v0/refs?arg=<cid>&recursive=true&offline=true.
        Returns child CID strings so PublicMetadataCatalogIndex indexes all > 256 KiB ciphertext child
        leaves into _private_mhs and blocks unauthenticated aliasing via fake metadataCid.
        Passes offline=true when self.offline is enabled (preventing 15s bitswap hang DoS on unpinned CIDs)
        and raises on Kubo NDJSON {"Err": "..."} payloads so missing/errored lookups never poison caches.
        """
        clean = validate_cid(cid)
        params = {
            "arg": clean,
            "recursive": "true",
            "unique": "true",
            "max-depth": str(max(1, int(max_depth))),
        }
        if self.offline:
            params["offline"] = "true"
        q = urllib.parse.urlencode(params)
        eff_timeout = min(self.timeout_sec, 15.0) if timeout_sec is None else float(timeout_sec)
        refs: list[str] = []
        seen: set[str] = set()
        total_bytes = 0
        try:
            resp_ctx = self._open_post(f"/api/v0/refs?{q}", timeout_sec=eff_timeout)
        except urllib.error.HTTPError as exc:
            err_body = self._read_http_error(exc)
            if (
                exc.code == 404
                or "not found" in err_body
                or "could not find" in err_body
                or "block was not found" in err_body
            ):
                raise FileNotFoundError(
                    f"CID {clean} is not present in local private Kubo blockstore."
                ) from exc
            raise
        with resp_ctx as resp:
            while len(refs) < max_refs and total_bytes < max_response_bytes:
                line = resp.readline(65_536)
                if not line:
                    break
                total_bytes += len(line)
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    entry = json.loads(text)
                except Exception:
                    continue
                if not isinstance(entry, dict):
                    continue
                err_msg = str(entry.get("Err") or "").strip()
                if err_msg:
                    err_l = err_msg.lower()
                    if not refs and ("not found" in err_l or "could not find" in err_l or "block was not found" in err_l):
                        raise FileNotFoundError(f"CID {clean} is not present in local private Kubo blockstore.")
                    raise RuntimeError(f"Kubo /api/v0/refs error for {clean}: {err_msg[:200]}")
                ref_cid = str(entry.get("Ref") or "").strip()
                if not ref_cid or ref_cid in seen:
                    continue
                if _try_canonical_multihash(ref_cid) is not None:
                    seen.add(ref_cid)
                    refs.append(ref_cid)
        return refs

    def list_recursive_pins(self) -> list[str]:
        """List all recursively pinned CIDs on private Kubo so multihash aliases can be unpinned together.
        Raises on transient Kubo HTTP/socket/JSON faults so GDPR erasure retries cleanly instead of marking erased."""
        raw = self._post("/api/v0/pin/ls?type=recursive", timeout_sec=min(self.timeout_sec, 15.0))
        payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        if not isinstance(payload, dict):
            raise RuntimeError("Unexpected non-object JSON payload from Kubo /api/v0/pin/ls.")
        keys = payload.get("Keys")
        if keys is None:
            return []
        if not isinstance(keys, dict):
            raise RuntimeError("Unexpected Keys field in Kubo /api/v0/pin/ls response.")
        return [str(k) for k in keys.keys()]

    def repo_stat_bytes(self) -> int | None:
        """Query live private Kubo repository disk size in bytes for global pinned cap enforcement."""
        try:
            raw = self._post("/api/v0/repo/stat?size-only=true", timeout_sec=min(self.timeout_sec, 5.0))
            payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
            if "RepoSize" in payload:
                return max(0, int(payload["RepoSize"]))
        except Exception:
            pass
        return None

    def run_gc(self) -> bool:
        self._post("/api/v0/repo/gc?quiet=true", timeout_sec=self.gc_timeout_sec, discard_body=True)
        return True


def _resolve_item_original_creator(registry_adapter, item: dict) -> str:
    explicit = str(item.get("originalCreator") or "").strip().lower()
    if explicit:
        return explicit
    token_id = int(item.get("tokenId") or item.get("dataId") or 0)
    getter = getattr(registry_adapter, "get_original_creator", None)
    if token_id > 0 and callable(getter):
        try:
            resolved = getter(token_id)
            if resolved:
                return str(resolved).strip().lower()
        except Exception:
            pass
    return ""


def authorize_cid_access(
    registry_adapter,
    data_id: int,
    cid: str,
    signer_address: str,
    catalog_index: PublicMetadataCatalogIndex | None = None,
    provenance_lookup=None,
) -> tuple[bool, int, str]:
    """
    Enforce on-chain authorization for (dataId, cid, signer_address) with canonical multihash
    matching, upload_provenance front-run protection, and First-Claimant Ownership protection
    against cross-owner CID aliasing/spoofing.
    Returns (allowed, http_status, reason).
    """
    try:
        clean_cid = validate_cid(cid)
        req_codec, req_mh = _parse_cid_components(clean_cid)
    except ValueError as err:
        return False, 400, str(err)

    try:
        item = registry_adapter.get_genomic_data(int(data_id))
    except Exception as err:
        err_l = str(err).lower()
        is_not_found = (
            "datanotfound" in err_l
            or "not found" in err_l
            or "execution reverted" in err_l
            or isinstance(err, KeyError)
        )
        if is_not_found:
            return False, 404, f"Dataset #{data_id} not found."
        _log_gateway_error(f"Dataset #{data_id} RPC lookup failed", err)
        return False, 502, "Upstream RPC unavailable while looking up dataset."

    # F73: Revoked (status == 2) or invalid statuses ALWAYS fail closed 403 (GDPR Art. 17).
    # Paused (status == 1) permits ONLY the authenticated live nftOwner after CID & provenance checks
    # below, while strictly returning 403 to all non-owner buyers.
    status = int(item.get("status", -1))
    if status not in (0, 1):
        status_label = {2: "Revoked"}.get(status, f"status={status}")
        return False, 403, f"Dataset #{data_id} is not Active ({status_label})."

    allowed_mh_codecs: set[tuple[str, int]] = set()
    allowed_mhs: set[str] = set()
    for field_name in ("rawCid", "summaryCid", "metadataCid"):
        parsed_pair = _try_cid_mh_and_codec(item.get(field_name))
        if parsed_pair is not None:
            allowed_mhs.add(parsed_pair[0])
            allowed_mh_codecs.add(parsed_pair)
    if req_mh not in allowed_mhs:
        return False, 403, f"Requested CID does not belong to dataset #{data_id}."
    # F54: Enforce IPLD codec parity alongside canonical multihash (CIDv0 Qm... and CIDv1 bafy... BOTH
    # share dag-pb 0x70, preserving CIDv0<->CIDv1 parity while blocking raw 0x55 protobuf link dumps).
    if (req_mh, req_codec) not in allowed_mh_codecs:
        return False, 403, f"Requested CID codec does not match anchored artifact codec for dataset #{data_id}."

    owner = str(item.get("currentOwner") or "").strip().lower()
    original_creator = _resolve_item_original_creator(registry_adapter, item)

    # Persistent Upload-Provenance First-Claimant Rule (L3-M1 front-run defense + V5-S2-M1):
    # When this gateway authenticated the initial SIWE /api/v0/upload for `req_mh` (sha_verified == 1),
    # the recorded uploader is the canonical First-Claimant owner even if a mempool front-runner registered
    # a dummy dataset at an earlier dataId=N before the victim's dataId=N+1 confirmed on-chain.
    # On-chain metadata backfills (sha_verified == 0) NEVER override authoritative on-chain first_reg_details!
    provenance_uploader = None
    provenance_verified = False
    if callable(provenance_lookup):
        try:
            owner_obj = getattr(provenance_lookup, "__self__", None)
            verified_fn = (
                getattr(owner_obj, "get_upload_provenance_with_verified", None)
                if owner_obj is not None and getattr(provenance_lookup, "__name__", "") == "get_upload_provenance"
                else None
            )
            raw_prov = verified_fn(req_mh) if callable(verified_fn) else provenance_lookup(req_mh)
            if isinstance(raw_prov, tuple) and len(raw_prov) >= 2:
                if raw_prov[0]:
                    provenance_uploader = str(raw_prov[0]).strip().lower()
                    provenance_verified = bool(raw_prov[1])
            elif raw_prov:
                provenance_uploader = str(raw_prov).strip().lower()
                provenance_verified = True
        except Exception:
            provenance_uploader = None
            provenance_verified = False

    if provenance_uploader and provenance_verified:
        is_provenance_backed = (owner == provenance_uploader) or (
            bool(original_creator) and original_creator == provenance_uploader
        )
        if not is_provenance_backed:
            return (
                False,
                403,
                "CID multihash upload provenance belongs to another authenticated uploader (front-run / cross-owner CID aliasing rejected).",
            )
    else:
        # On-chain First-Claimant verification (for CIDs pinned outside /api/v0/upload AND sha_verified == 0 backfills).
        # Because SIWE signature + live get_genomic_data(data_id) ALREADY succeeded, an authoritative
        # catalog refresh bypasses unauthenticated cooldowns AND fails closed (502) if unverifiable on dataId > 1.
        has_catalog_getter = callable(getattr(registry_adapter, "get_all_datasets", None))
        first_claim = None
        catalog_lookup_failed = False
        catalog_timed_out = False
        if catalog_index is not None:
            try:
                first_claim = catalog_index.get_first_registrant_info(req_mh, allow_authoritative_refresh=True)
            except TimeoutError:
                catalog_lookup_failed = True
                catalog_timed_out = True
                first_claim = None
        elif has_catalog_getter:
            try:
                all_ds = sorted(
                    [ds for ds in (registry_adapter.get_all_datasets() or []) if isinstance(ds, dict)],
                    key=lambda d: int(d.get("dataId", 0)),
                )
                for ds in all_ds:
                    ds_mhs = {
                        _try_canonical_multihash(ds.get("rawCid")),
                        _try_canonical_multihash(ds.get("summaryCid")),
                        _try_canonical_multihash(ds.get("metadataCid")),
                    }
                    if req_mh in ds_mhs:
                        first_claim = (
                            int(ds.get("dataId", 0)),
                            str(ds.get("currentOwner") or "").strip().lower(),
                            _resolve_item_original_creator(registry_adapter, ds),
                        )
                        break
            except Exception:
                catalog_lookup_failed = True
                first_claim = None

        if catalog_timed_out:
            return (
                False,
                502,
                f"Catalog refresh timed out while verifying canonical First-Claimant Ownership for dataset #{data_id}.",
            )

        if first_claim is None and has_catalog_getter and (catalog_lookup_failed or int(data_id) > 1):
            return (
                False,
                502,
                f"Unable to verify canonical First-Claimant Ownership for dataset #{data_id} (on-chain catalog unavailable).",
            )

        if first_claim is not None:
            if len(first_claim) >= 3:
                earliest_id, earliest_owner, earliest_creator = first_claim[0], first_claim[1], first_claim[2]
            else:
                earliest_id, earliest_owner = first_claim[0], first_claim[1]
                earliest_creator = ""
            allowed_first = {a for a in (earliest_owner, earliest_creator) if a}
            item_identities = {a for a in (owner, original_creator) if a}
            if int(data_id) != earliest_id and allowed_first and not (item_identities & allowed_first):
                return (
                    False,
                    403,
                    f"CID multihash is canonically owned by earlier dataset #{earliest_id} (cross-owner CID aliasing rejected).",
                )

    if signer_address.lower() == owner:
        return True, 200, "owner"

    # F73: Non-owner buyers are strictly denied on Paused (status == 1) datasets
    if status != 0:
        status_label = {1: "Paused", 2: "Revoked"}.get(status, f"status={status}")
        return False, 403, f"Dataset #{data_id} is not Active ({status_label})."

    try:
        has_access = bool(registry_adapter.has_active_access(int(data_id), signer_address))
    except Exception as err:
        _log_gateway_error(f"On-chain hasActiveAccess lookup failed for dataset #{data_id}", err)
        return False, 502, "Upstream RPC unavailable while verifying access license."

    if not has_access:
        return False, 403, f"Signer {signer_address} does not hold an active license for dataset #{data_id}."

    return True, 200, "licensed_buyer"


class GdprErasureReconciler:
    """
    Watches DataStatusUpdated(..., Revoked=2) events with a 5-block reorg lookback on every
    cycle, enforces owner-scoped canonical multihash ref-counting (blocking cross-owner
    pin-lock griefing while preserving same-owner shared references), unpins all CIDv0/CIDv1
    multihash aliases, runs automatic Orphan-Pin TTL GC for unanchored uploads, persists
    state in SQLite, and physically purges revoked/orphan blocks via repo/gc.
    """

    def __init__(
        self,
        registry_adapter,
        kubo_adapter,
        start_block: int = 0,
        db_path: str = ":memory:",
        orphan_pin_ttl_sec: int = DEFAULT_ORPHAN_PIN_TTL_SEC,
        now_fn=None,
        catalog_index: PublicMetadataCatalogIndex | None = None,
        upload_limiter: UploadRateLimiter | None = None,
        max_initial_lookback_blocks: int | None = None,
    ):
        self.registry_adapter = registry_adapter
        self.kubo_adapter = kubo_adapter
        self.catalog_index = catalog_index
        self.upload_limiter = upload_limiter
        self.deployed_block = max(0, int(start_block))
        self._max_initial_lookback_blocks = (
            max(1, int(max_initial_lookback_blocks))
            if max_initial_lookback_blocks is not None
            else None
        )
        self._db_path = str(db_path or ":memory:")
        self._orphan_ttl = max(0, int(orphan_pin_ttl_sec))
        self._now_fn = now_fn or time.time
        self._lock = threading.Lock()
        self._conn = _open_sqlite_db(self._db_path)
        self.last_block = self.deployed_block
        self.erased_data_ids: set[int] = set()
        self.unpinned_cids_total = 0
        self.erasures_total = 0
        self.orphan_unpinned_total = 0
        self._gc_pending = False
        self._gc_generation = 0
        self._init_and_load_state()

    def _init_and_load_state(self) -> None:
        with self._lock:
            with _sqlite_write_tx(self._conn):
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS gdpr_meta (
                        k TEXT PRIMARY KEY,
                        v TEXT NOT NULL
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS gdpr_erased_datasets (
                        data_id INTEGER PRIMARY KEY,
                        erased_at INTEGER NOT NULL
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS pending_uploads (
                        cid TEXT PRIMARY KEY,
                        multihash TEXT NOT NULL,
                        uploader TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        uploaded_at INTEGER NOT NULL,
                        sha256 TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                _ensure_column(self._conn, "pending_uploads", "sha256", "TEXT NOT NULL DEFAULT ''")
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_pending_uploads_sha256 ON pending_uploads(sha256)"
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tracked_pins (
                        cid TEXT PRIMARY KEY,
                        multihash TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        pinned_at INTEGER NOT NULL,
                        sha256 TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                _ensure_column(self._conn, "tracked_pins", "sha256", "TEXT NOT NULL DEFAULT ''")
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_tracked_pins_sha256 ON tracked_pins(sha256)"
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS upload_provenance (
                        multihash TEXT PRIMARY KEY,
                        uploader TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        sha256 TEXT NOT NULL DEFAULT '',
                        sha_verified INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                _ensure_column(self._conn, "upload_provenance", "sha256", "TEXT NOT NULL DEFAULT ''")
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_upload_provenance_sha256 ON upload_provenance(sha256)"
                )
                _migrate_upload_provenance_sha_verified(self._conn)
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS pending_provenance_purges (
                        multihash TEXT PRIMARY KEY,
                        queued_at REAL NOT NULL,
                        leaf_only INTEGER NOT NULL DEFAULT 0,
                        owner_filter TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                _ensure_column(self._conn, "pending_provenance_purges", "leaf_only", "INTEGER NOT NULL DEFAULT 0")
                _ensure_column(self._conn, "pending_provenance_purges", "owner_filter", "TEXT NOT NULL DEFAULT ''")
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS gdpr_erased_shas (
                        sha256 TEXT PRIMARY KEY,
                        canonical_owner TEXT NOT NULL,
                        erased_at INTEGER NOT NULL,
                        erasure_rev INTEGER NOT NULL DEFAULT 1
                    )
                    """
                )
                _ensure_column(self._conn, "gdpr_erased_shas", "erasure_rev", "INTEGER NOT NULL DEFAULT 1")
            meta = dict(self._conn.execute("SELECT k, v FROM gdpr_meta").fetchall())
            if "last_block" in meta:
                self.last_block = max(self.deployed_block, int(meta["last_block"]))
            if "gc_pending" in meta:
                self._gc_pending = meta["gc_pending"] == "1"
            if "gc_generation" in meta and str(meta["gc_generation"]).lstrip("-").isdigit():
                self._gc_generation = int(meta["gc_generation"])
            if "erasures_total" in meta:
                self.erasures_total = int(meta["erasures_total"])
            if "unpinned_cids_total" in meta:
                self.unpinned_cids_total = int(meta["unpinned_cids_total"])
            if "orphan_unpinned_total" in meta:
                self.orphan_unpinned_total = int(meta["orphan_unpinned_total"])
            rows = self._conn.execute("SELECT data_id FROM gdpr_erased_datasets").fetchall()
            self.erased_data_ids = {int(r[0]) for r in rows}

    def mark_gc_pending(self) -> int:
        """Atomically mark gc_pending='1' with monotonic gc_generation so in-flight run_gc() never clobbers it."""
        with self._lock, _sqlite_write_tx(self._conn):
            row = self._conn.execute(
                "SELECT v FROM gdpr_meta WHERE k = 'gc_generation'"
            ).fetchone()
            db_gen = int(row[0]) if row and str(row[0]).lstrip("-").isdigit() else 0
            new_gen = max(self._gc_generation, db_gen) + 1
            self._gc_generation = new_gen
            self._gc_pending = True
            self._conn.executemany(
                "INSERT INTO gdpr_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                [("gc_pending", "1"), ("gc_generation", str(new_gen))],
            )
            return new_gen

    def _read_gc_generation_locked(self) -> tuple[bool, int]:
        rows = dict(
            self._conn.execute(
                "SELECT k, v FROM gdpr_meta WHERE k IN ('gc_pending', 'gc_generation')"
            ).fetchall()
        )
        db_pending = rows.get("gc_pending") == "1"
        raw_gen = rows.get("gc_generation", "0")
        db_gen = int(raw_gen) if str(raw_gen).lstrip("-").isdigit() else 0
        return db_pending, db_gen

    def _persist_state(
        self,
        newly_erased_id: int | None = None,
        *,
        cleared_at_gc_generation: int | None = None,
    ) -> None:
        with self._lock, _sqlite_write_tx(self._conn):
            if newly_erased_id is not None:
                self._conn.execute(
                    "INSERT OR IGNORE INTO gdpr_erased_datasets(data_id, erased_at) VALUES(?, ?)",
                    (int(newly_erased_id), int(self._now_fn())),
                )
            db_pending, db_gen = self._read_gc_generation_locked()
            if cleared_at_gc_generation is not None:
                # Clear gc_pending ONLY if no newer mark_gc_pending() bumped generation during run_gc()
                if db_gen > cleared_at_gc_generation or self._gc_generation > cleared_at_gc_generation:
                    self._gc_pending = True
                else:
                    self._gc_pending = False
                self._gc_generation = max(self._gc_generation, db_gen)
            elif self._gc_pending:
                self._gc_generation = max(self._gc_generation, db_gen)
            else:
                if db_gen > self._gc_generation or (db_pending and db_gen >= self._gc_generation):
                    self._gc_pending = True
                    self._gc_generation = max(self._gc_generation, db_gen)
            pairs = [
                ("last_block", str(int(self.last_block))),
                ("gc_pending", "1" if self._gc_pending else "0"),
                ("gc_generation", str(int(self._gc_generation))),
                ("erasures_total", str(int(self.erasures_total))),
                ("unpinned_cids_total", str(int(self.unpinned_cids_total))),
                ("orphan_unpinned_total", str(int(self.orphan_unpinned_total))),
            ]
            self._conn.executemany(
                "INSERT INTO gdpr_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                pairs,
            )

    def _remove_tracked_pins(
        self,
        cids: list[str],
        multihashes: set[str] | None = None,
        *,
        shas: set[str] | None = None,
        purge_provenance: bool = False,
        max_ts_by_cid: dict[str, int] | None = None,
    ) -> None:
        """
        Delete tracked_pins / pending_uploads rows STRICTLY for the exact CIDs that were
        actually unpinned (NEVER bulk-deleting tracked_pins/pending_uploads rows by sha256
        or multihash whose CID was not unpinned — closes L3-F2 / Swarm L3-F01).
        When `max_ts_by_cid` is supplied, rows refreshed AFTER unpinning are also preserved.
        """
        if not cids and not (purge_provenance and (multihashes or shas)):
            return
        with self._lock, _sqlite_write_tx(self._conn):
            if cids:
                if max_ts_by_cid is not None:
                    bounded = [(c, int(max_ts_by_cid[c])) for c in cids if c in max_ts_by_cid]
                    unbounded = [(c,) for c in cids if c not in max_ts_by_cid]
                    if bounded:
                        self._conn.executemany(
                            "DELETE FROM tracked_pins WHERE cid = ? AND pinned_at <= ?",
                            bounded,
                        )
                        self._conn.executemany(
                            "DELETE FROM pending_uploads WHERE cid = ? AND uploaded_at <= ?",
                            bounded,
                        )
                    if unbounded:
                        self._conn.executemany("DELETE FROM tracked_pins WHERE cid = ?", unbounded)
                        self._conn.executemany("DELETE FROM pending_uploads WHERE cid = ?", unbounded)
                else:
                    self._conn.executemany("DELETE FROM tracked_pins WHERE cid = ?", [(c,) for c in cids])
                    self._conn.executemany("DELETE FROM pending_uploads WHERE cid = ?", [(c,) for c in cids])
            if purge_provenance:
                if multihashes:
                    self._conn.executemany(
                        "DELETE FROM upload_provenance WHERE multihash = ?",
                        [(m,) for m in multihashes],
                    )
                if shas:
                    self._conn.executemany(
                        "DELETE FROM upload_provenance WHERE sha256 = ?",
                        [(s,) for s in shas],
                    )

    def _get_upload_provenance_map(self, multihashes: set[str]) -> dict[str, str]:
        if not multihashes:
            return {}
        out: dict[str, str] = {}
        with self._lock:
            for mh in multihashes:
                row = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE multihash = ? AND sha_verified > 0",
                    (mh,),
                ).fetchone()
                if row and row[0]:
                    out[mh] = str(row[0]).strip().lower()
        return out

    def _collect_owner_scoped_referenced_mhs(
        self,
        excluding_data_id: int,
        revoked_owner_lower: str,
        revoked_creator_lower: str = "",
    ) -> set[str]:
        """
        Collect canonical multihashes referenced by other non-revoked (status != 2) datasets
        scoped to the SAME dataset owner/creator, an earlier dataId, OR the recorded upload_provenance
        uploader (protecting legitimate owners from front-runner GDPR erasure attacks while
        still preventing third-party pin-lock griefing).
        """
        getter = getattr(self.registry_adapter, "get_all_datasets", None)
        if not callable(getter):
            return set()
        datasets = getter() or []
        revoked_idents = {a for a in (revoked_owner_lower, revoked_creator_lower) if a}
        all_other_mhs: set[str] = set()
        for ds in datasets:
            if not isinstance(ds, dict):
                continue
            if int(ds.get("dataId", 0)) == excluding_data_id or int(ds.get("status", -1)) == 2:
                continue
            for field in ("rawCid", "summaryCid", "metadataCid"):
                mh = _try_canonical_multihash(ds.get(field))
                if mh:
                    all_other_mhs.add(mh)
        prov_map = self._get_upload_provenance_map(all_other_mhs)

        referenced_mhs: set[str] = set()
        for ds in datasets:
            if not isinstance(ds, dict):
                continue
            ds_id = int(ds.get("dataId", 0))
            if ds_id == excluding_data_id:
                continue
            if int(ds.get("status", -1)) == 2:
                continue
            other_owner = str(ds.get("currentOwner") or "").strip().lower()
            other_creator = _resolve_item_original_creator(self.registry_adapter, ds)
            other_idents = {a for a in (other_owner, other_creator) if a}
            is_same_owner = bool(revoked_idents and (other_idents & revoked_idents))
            is_earlier_dataset = ds_id > 0 and ds_id < excluding_data_id
            for field in ("rawCid", "summaryCid", "metadataCid"):
                mh = _try_canonical_multihash(ds.get(field))
                if not mh:
                    continue
                prov_uploader = prov_map.get(mh)
                if prov_uploader:
                    # Provenance-authoritative refcount: only active datasets owned or originally
                    # created by the authenticated uploader keep `mh` referenced. An earlier
                    # front-runner dataset (ds_id < excluding_data_id) can NEVER pin-lock GDPR erasure.
                    is_provenance_owner = (
                        other_owner == prov_uploader or (bool(other_creator) and other_creator == prov_uploader)
                    )
                    if is_provenance_owner:
                        referenced_mhs.add(mh)
                elif is_same_owner or is_earlier_dataset:
                    referenced_mhs.add(mh)
        return referenced_mhs

    def _get_sha_provenance_uploaders(self, shas: set[str]) -> dict[str, list[str]]:
        """
        Return ONLY cryptographically gateway-verified (sha_verified = 1) uploaders per content SHA-256,
        ordered by earliest upload (created_at ASC, rowid ASC). Unverified on-chain backfills are excluded.
        """
        if not shas:
            return {}
        out: dict[str, list[str]] = {}
        with self._lock:
            for sha in shas:
                rows = self._conn.execute(
                    "SELECT uploader FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1 "
                    "ORDER BY created_at ASC, rowid ASC",
                    (sha,),
                ).fetchall()
                ups: list[str] = []
                for r in rows:
                    if r and r[0]:
                        u = str(r[0]).strip().lower()
                        if u and u not in ups:
                            ups.append(u)
                if ups:
                    out[sha] = ups
        return out

    def _get_upload_provenance_details(self, multihash: str) -> tuple[str, str, int] | None:
        mh = str(multihash or "").strip()
        if not mh:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?",
                (mh,),
            ).fetchone()
        if not row:
            return None
        return (
            str(row[0] or "").strip().lower(),
            _normalize_sha256_hex(row[1]),
            int(row[2] or 0),
        )

    def _verify_kubo_cid_sha256(self, cid: str, expected_sha: str) -> bool | None:
        """
        Cryptographically verify whether Kubo's content for `cid` hashes to `expected_sha`.
        Returns True/False when kubo_adapter supports streaming/cat, or None for minimal test doubles.
        Missing-CID errors return False; transient Kubo transport/5xx errors propagate so
        reconcile_once() marks reconcile_incomplete = True and retries safely.
        """
        open_stream_fn = getattr(self.kubo_adapter, "open_cid_stream", None)
        if callable(open_stream_fn):
            try:
                resp = open_stream_fn(cid)
            except (FileNotFoundError, KeyError, ValueError):
                return False
            try:
                h = hashlib.sha256()
                total = 0
                while True:
                    chunk = resp.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_STREAM_BYTES:
                        return False
                    h.update(chunk)
                return h.hexdigest() == expected_sha
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
        cat_fn = getattr(self.kubo_adapter, "cat_cid", None)
        if callable(cat_fn):
            try:
                data = cat_fn(cid)
            except (FileNotFoundError, KeyError, ValueError):
                return False
            if data is None or len(data) > MAX_STREAM_BYTES:
                return False
            return hashlib.sha256(bytes(data)).hexdigest() == expected_sha
        return None

    def _verify_onchain_sha_cid_for_erasure(
        self,
        cid_str: str,
        mh: str,
        expected_sha: str,
        *,
        same_owner_active_mhs: set[str],
        other_owner_active_mhs: set[str],
        first_mh_owners: dict[str, set[str]],
        canonical_owners: set[str],
    ) -> bool:
        """
        Verify whether an UNVERIFIED on-chain dataset reference `(expected_sha, cid_str)` from
        `catalog_index.get_datasets_by_sha` or `other_ds` actually contains content matching
        `expected_sha` before allowing GDPR erasure to unpin `cid_str`.
        Blocks cross-dataset arbitrary active-pin destruction & booby-trap attacks where an
        attacker pairs `summaryHash = H_att` (or `H_alice`) with `summaryCid = VictimActiveCid`.
        """
        if not mh or mh in same_owner_active_mhs:
            return False
        prov_det = self._get_upload_provenance_details(mh)
        if prov_det is not None and prov_det[2] == 1:
            # Cryptographically gateway-hashed provenance exists for mh:
            # ONLY erase if its verified SHA-256 genuinely equals expected_sha!
            return prov_det[1] == expected_sha
        # Teamwork L3-F1: Enforce ownership guards BEFORE trusting live kubo_match == True!
        # Blocks attacks where an attacker copies a legacy (metadataHash=0x0, sha_verified=0)
        # victim active CID into summaryCid with its real SHA-256 in summaryHash and revokes.
        if mh in other_owner_active_mhs:
            return False
        if prov_det is not None and prov_det[2] > 0 and prov_det[0] and canonical_owners and prov_det[0] not in canonical_owners:
            return False
        first_m_owners = first_mh_owners.get(mh)
        if first_m_owners and canonical_owners and not (first_m_owners & canonical_owners):
            return False
        # No sha_verified=1 row in SQLite: verify live Kubo content directly when supported
        kubo_match = self._verify_kubo_cid_sha256(cid_str, expected_sha)
        if kubo_match is True:
            return True
        if kubo_match is False:
            return False
        return True

    def _verify_dataset_cids_back_sha(
        self,
        paired_cids: list[str],
        expected_sha: str,
        ds_idents: set[str],
        first_mh_owners: dict[str, set[str]],
        get_recursive_pins,
    ) -> bool:
        """
        Verify whether a dataset genuinely anchors real Kubo content matching `expected_sha`
        (used ONLY on conflicts between an un-provenanced on-chain claim and either a sha_verified=1
        gateway uploader or another owner's active dataset). Blocks V1 & cold-SQLite V2A spoofing
        while allowing genuine cold-seeded owners (e.g. R18-06n Step 7) to erase unauthorized aliases.
        Propagates transient list_recursive_pins() exceptions so reconcile_once() retries safely.
        """
        if not paired_cids:
            return False
        pins_list = get_recursive_pins()
        if pins_list is None:
            return False
        pinned_mhs = {
            mh for mh in (_try_canonical_multihash(p) for p in pins_list) if mh
        }
        for c in paired_cids:
            try:
                validate_cid(c)
                mh = extract_canonical_multihash(c)
            except ValueError:
                continue
            prov_det = self._get_upload_provenance_details(mh)
            if prov_det is not None:
                p_up, p_sha, p_ver = prov_det
                if p_ver > 0 and p_up and p_up not in ds_idents:
                    continue
                if p_ver == 1 and p_sha != expected_sha:
                    continue
            first_owners = first_mh_owners.get(mh)
            if first_owners and not (first_owners & ds_idents):
                continue
            if mh not in pinned_mhs:
                continue
            # Prefer live Kubo cryptographic SHA-256 verification when adapter supports open_cid_stream/cat_cid
            kubo_match = self._verify_kubo_cid_sha256(c, expected_sha)
            if kubo_match is True:
                return True
            if kubo_match is False:
                continue
            # Minimal test double without open_cid_stream/cat_cid (e.g. R18-06n Step 7):
            # CID is pinned in Kubo, owned by ds_idents, and has no conflicting sha_verified=1 hash.
            return True
        return False

    def _record_erased_shas(self, shas: set[str], canonical_owner: str) -> None:
        if not shas:
            return
        owner_l = str(canonical_owner or "").strip().lower()
        now_i = int(self._now_fn())
        with self._lock, _sqlite_write_tx(self._conn):
            self._conn.executemany(
                """
                INSERT INTO gdpr_erased_shas(sha256, canonical_owner, erased_at, erasure_rev)
                VALUES(?, ?, ?, 1)
                ON CONFLICT(sha256) DO UPDATE SET
                    canonical_owner = CASE
                        WHEN gdpr_erased_shas.canonical_owner = '' AND excluded.canonical_owner != '' THEN excluded.canonical_owner
                        ELSE gdpr_erased_shas.canonical_owner
                    END,
                    erased_at = MAX(gdpr_erased_shas.erased_at, excluded.erased_at),
                    erasure_rev = gdpr_erased_shas.erasure_rev + 1
                """,
                [(s, owner_l, now_i) for s in shas],
            )

    def _resolve_authorized_erasable_shas(
        self,
        excluding_data_id: int,
        revoked_owner_lower: str,
        revoked_creator_lower: str,
        candidate_shas: set[str],
        *,
        get_recursive_pins=None,
        out_context: dict | None = None,
    ) -> tuple[set[str], set[str], list[dict]]:
        """
        Determine which candidate content SHA-256 digests of `excluding_data_id` are BOTH:
        1. Canonically owned by `{revoked_owner_lower, revoked_creator_lower}` — prioritizing
           cryptographically gateway-verified (`sha_verified = 1`) provenance BEFORE unverified
           on-chain claims (blocking BOOST-H01 V1 mempool front-run revoke & V2A summaryHash
           backfill sabotage against pending/active Victim pins), AND
        2. Not shared by any OTHER non-revoked (`status != 2`) dataset owned/created by the canonical owner.
        Returns (erasable_shas, same_owner_active_mhs, all_datasets).
        """
        getter = getattr(self.registry_adapter, "get_all_datasets", None)
        if not callable(getter):
            return set(candidate_shas), set(), []
        raw_ds = [ds for ds in (getter() or []) if isinstance(ds, dict)]
        sorted_ds = sorted(raw_ds, key=lambda d: int(d.get("dataId", 0)))
        revoked_identities = {a for a in (revoked_owner_lower, revoked_creator_lower) if a}
        artifact_hash_getter = getattr(self.registry_adapter, "get_artifact_hashes", None)

        if not callable(get_recursive_pins):
            list_pins_fn = getattr(self.kubo_adapter, "list_recursive_pins", None)
            pins_box: dict[str, list[str] | None] = {"loaded": False, "val": None}

            def get_recursive_pins():
                if not pins_box["loaded"]:
                    pins_box["val"] = list(list_pins_fn() or []) if callable(list_pins_fn) else None
                    pins_box["loaded"] = True
                return pins_box["val"]

        ds_meta: list[tuple[int, int, set[str], set[str], set[str], dict[str, list[str]]]] = []
        first_mh_owners: dict[str, set[str]] = {}
        for ds in sorted_ds:
            ds_id = int(ds.get("dataId", 0))
            st = int(ds.get("status", -1))
            o_l = str(ds.get("currentOwner") or "").strip().lower()
            c_l = _resolve_item_original_creator(self.registry_adapter, ds)
            idents = {a for a in (o_l, c_l) if a}

            raw_h = _normalize_sha256_hex(ds.get("rawDataHash"))
            sum_h = _normalize_sha256_hex(ds.get("summaryHash") or ds.get("summaryDataHash"))
            meta_h = _normalize_sha256_hex(ds.get("metadataHash"))
            if (
                ds_id > 0
                and "summaryHash" not in ds
                and "summaryDataHash" not in ds
                and callable(artifact_hash_getter)
            ):
                ah_res = artifact_hash_getter(ds_id)
                if ah_res and len(ah_res) >= 3:
                    raw_h = raw_h or _normalize_sha256_hex(ah_res[0])
                    sum_h = sum_h or _normalize_sha256_hex(ah_res[1])
                    meta_h = meta_h or _normalize_sha256_hex(ah_res[2])

            paired_cids_by_sha: dict[str, list[str]] = {}
            shas_here: set[str] = set()
            for h_val, cid_val in (
                (raw_h, str(ds.get("rawCid") or "").strip()),
                (sum_h, str(ds.get("summaryCid") or "").strip()),
                (meta_h, str(ds.get("metadataCid") or "").strip()),
            ):
                if h_val:
                    shas_here.add(h_val)
                    if cid_val:
                        paired_cids_by_sha.setdefault(h_val, [])
                        if cid_val not in paired_cids_by_sha[h_val]:
                            paired_cids_by_sha[h_val].append(cid_val)

            mhs_here: set[str] = set()
            for field in ("rawCid", "summaryCid", "metadataCid"):
                mh = _try_canonical_multihash(ds.get(field))
                if mh:
                    mhs_here.add(mh)
                    if mh not in first_mh_owners and idents:
                        first_mh_owners[mh] = set(idents)

            ds_meta.append((ds_id, st, idents, shas_here, mhs_here, paired_cids_by_sha))

        same_owner_active_mhs: set[str] = set()
        other_owner_active_mhs: set[str] = set()
        for ds_id, st, idents, _, mhs_here, _ in ds_meta:
            if ds_id != excluding_data_id and st != 2:
                if idents & revoked_identities:
                    same_owner_active_mhs.update(mhs_here)
                else:
                    other_owner_active_mhs.update(mhs_here)

        canonical_owners_by_sha: dict[str, set[str]] = {}
        if isinstance(out_context, dict):
            out_context["other_owner_active_mhs"] = other_owner_active_mhs
            out_context["first_mh_owners"] = first_mh_owners
            out_context["canonical_owners_by_sha"] = canonical_owners_by_sha
            out_context["ds_meta"] = ds_meta

        if not candidate_shas:
            return set(), same_owner_active_mhs, sorted_ds

        sha_prov_map = self._get_sha_provenance_uploaders(candidate_shas)
        erasable_shas: set[str] = set()
        for sha_val in candidate_shas:
            matching = [
                (ds_id, st, idents, paired_map.get(sha_val, []))
                for ds_id, st, idents, shas_h, _, paired_map in ds_meta
                if sha_val in shas_h
            ]
            prov_ups = sha_prov_map.get(sha_val, [])
            earliest_verified = prov_ups[0] if prov_ups else None

            if earliest_verified is not None:
                # Cryptographically gateway-verified (sha_verified = 1) uploader takes strict priority
                # over unverified on-chain claims (blocks V1 pending-upload front-run & V2A backfill).
                verified_matching = [m for m in matching if earliest_verified in m[2]]
                if verified_matching:
                    canonical_owners = set(verified_matching[0][2]) | {earliest_verified}
                else:
                    canonical_owners = {earliest_verified}
                    # Only override an unbacked sha_verified=1 row if matching[0] (owned by the
                    # revoking identity) genuinely anchors real Kubo content matching sha_val
                    # (preserves cold-seeded R18-06n Step 7 while blocking V1 dummy front-runs).
                    if matching and (revoked_identities & matching[0][2]):
                        first_m = matching[0]
                        if self._verify_dataset_cids_back_sha(
                            first_m[3], sha_val, first_m[2], first_mh_owners, get_recursive_pins
                        ):
                            canonical_owners = set(first_m[2])
            elif matching:
                first_m = matching[0]
                canonical_owners = set(first_m[2])
                # L3-F1 tombstone-poisoning defense: if matching[0] has paired CIDs for sha_val and
                # EVERY paired CID belongs to another owner (active legacy dataset, upload_provenance,
                # or earlier first_mh_owners), matching[0] fabricated the SHA claim using a stolen CID —
                # NEVER authorize erasure OR write a gdpr_erased_shas tombstone for sha_val!
                paired_first = first_m[3]
                if paired_first and canonical_owners:
                    has_owned_paired_cid = False
                    for pc in paired_first:
                        pc_mh = _try_canonical_multihash(pc)
                        if not pc_mh:
                            continue
                        if pc_mh in other_owner_active_mhs:
                            continue
                        pc_prov = self._get_upload_provenance_details(pc_mh)
                        if pc_prov is not None and pc_prov[2] > 0 and pc_prov[0] and pc_prov[0] not in canonical_owners:
                            continue
                        pc_first = first_mh_owners.get(pc_mh)
                        if pc_first and not (pc_first & canonical_owners):
                            continue
                        has_owned_paired_cid = True
                        break
                    if not has_owned_paired_cid:
                        continue
                # Cold-SQLite V2A defense: if matching[0] is revoked while ANOTHER owner holds an
                # active dataset for sha_val, verify matching[0]'s paired CID genuinely backs sha_val in Kubo.
                has_other_owner_active = any(
                    ds_id != excluding_data_id and st != 2 and not (idents & canonical_owners)
                    for ds_id, st, idents, _ in matching
                )
                if has_other_owner_active and (revoked_identities & canonical_owners):
                    if not self._verify_dataset_cids_back_sha(
                        first_m[3], sha_val, first_m[2], first_mh_owners, get_recursive_pins
                    ):
                        continue
            else:
                canonical_owners = set()

            # Enforce First-Registrant / Verified-Provenance ownership on SHA-256 erasure:
            # an unauthorized dummy dataset copying another owner's hash can NEVER erase their pins!
            if canonical_owners and not (revoked_identities & canonical_owners):
                continue

            auth_group = canonical_owners | revoked_identities
            shared_by_active_auth = any(
                ds_id != excluding_data_id and st != 2 and (not auth_group or bool(idents & auth_group))
                for ds_id, st, idents, _ in matching
            )
            if not shared_by_active_auth:
                erasable_shas.add(sha_val)
                canonical_owners_by_sha[sha_val] = auth_group

        return erasable_shas, same_owner_active_mhs, sorted_ds

    def _collect_cross_codec_pins_for_shas(self, shas: set[str]) -> tuple[list[str], set[str]]:
        """Lookup gateway-verified tracked_pins, pending_uploads, and sha_verified=1 upload_provenance rows."""
        if not shas:
            return [], set()
        found_cids: list[str] = []
        found_mhs: set[str] = set()
        with self._lock:
            for sha in shas:
                for tbl in ("tracked_pins", "pending_uploads"):
                    for cid_val, mh_val in self._conn.execute(
                        f"SELECT cid, multihash FROM {tbl} WHERE sha256 = ?",
                        (sha,),
                    ).fetchall():
                        c_s = str(cid_val or "").strip()
                        m_s = str(mh_val or "").strip() or (_try_canonical_multihash(c_s) or "")
                        if c_s and c_s not in found_cids:
                            found_cids.append(c_s)
                        if m_s:
                            found_mhs.add(m_s)
                for (mh_val,) in self._conn.execute(
                    "SELECT multihash FROM upload_provenance WHERE sha256 = ? AND sha_verified = 1",
                    (sha,),
                ).fetchall():
                    m_s = str(mh_val or "").strip()
                    if m_s:
                        found_mhs.add(m_s)
        return found_cids, found_mhs

    def _collect_tracked_rows_for_targets(
        self,
        target_mhs: set[str],
        target_shas: set[str],
    ) -> list[tuple[str, str, int, str]]:
        """
        Query (cid, multihash, max_ts, sha256) rows currently in tracked_pins or pending_uploads
        matching target_mhs or target_shas.
        """
        if not target_mhs and not target_shas:
            return []
        merged: dict[str, tuple[str, int, str]] = {}
        order: list[str] = []
        with self._lock:
            for tbl, ts_col in (("tracked_pins", "pinned_at"), ("pending_uploads", "uploaded_at")):
                for mh in target_mhs:
                    for cid_val, mh_val, ts_val, sha_val in self._conn.execute(
                        f"SELECT cid, multihash, {ts_col}, sha256 FROM {tbl} WHERE multihash = ?",
                        (mh,),
                    ).fetchall():
                        c_s = str(cid_val or "").strip()
                        if not c_s:
                            continue
                        m_s = str(mh_val or "").strip() or (_try_canonical_multihash(c_s) or "")
                        t_i = int(ts_val or 0)
                        s_s = _normalize_sha256_hex(sha_val)
                        if c_s not in merged:
                            order.append(c_s)
                            merged[c_s] = (m_s, t_i, s_s)
                        else:
                            pm, pt, ps = merged[c_s]
                            merged[c_s] = (pm or m_s, max(pt, t_i), ps or s_s)
                for sha in target_shas:
                    for cid_val, mh_val, ts_val, sha_val in self._conn.execute(
                        f"SELECT cid, multihash, {ts_col}, sha256 FROM {tbl} WHERE sha256 = ?",
                        (sha,),
                    ).fetchall():
                        c_s = str(cid_val or "").strip()
                        if not c_s:
                            continue
                        m_s = str(mh_val or "").strip() or (_try_canonical_multihash(c_s) or "")
                        t_i = int(ts_val or 0)
                        s_s = _normalize_sha256_hex(sha_val) or sha
                        if c_s not in merged:
                            order.append(c_s)
                            merged[c_s] = (m_s, t_i, s_s)
                        else:
                            pm, pt, ps = merged[c_s]
                            merged[c_s] = (pm or m_s, max(pt, t_i), ps or s_s)
        return [(c_s, merged[c_s][0], merged[c_s][1], merged[c_s][2]) for c_s in order]

    def _collect_tracked_cids_for_targets(
        self,
        target_mhs: set[str],
        target_shas: set[str],
    ) -> list[tuple[str, str]]:
        """Query (cid, multihash) pairs currently in tracked_pins or pending_uploads for target_mhs/target_shas."""
        return [(c_s, m_s) for c_s, m_s, _, _ in self._collect_tracked_rows_for_targets(target_mhs, target_shas)]

    def _collect_dag_child_mhs_safe(self, cids) -> tuple[set[str], bool]:
        """
        Best-effort UnixFS DAG-PB child multihash collector for GDPR / Orphan GC leaf provenance cleanup
        (SW-V6-S2-L01 / TW-S2-W6-03). Treats deterministic `FileNotFoundError` (already absent/GC'd block)
        as empty children with `all_ok = True`; marks `all_ok = False` on transient Kubo errors.
        """
        list_refs_fn = getattr(self.kubo_adapter, "list_dag_refs", None)
        if not callable(list_refs_fn):
            return set(), True
        out: set[str] = set()
        all_ok = True
        seen_cids: set[str] = set()
        for c in cids:
            c_s = str(c or "").strip()
            if not c_s or c_s in seen_cids:
                continue
            seen_cids.add(c_s)
            root_mh = _try_canonical_multihash(c_s)
            try:
                refs = list_refs_fn(c_s)
            except FileNotFoundError:
                continue
            except Exception:
                all_ok = False
                continue
            if refs is None:
                all_ok = False
                continue
            for rc in refs:
                cmh = _try_canonical_multihash(rc)
                if cmh and cmh != root_mh:
                    out.add(cmh)
        return out, all_ok

    def _collect_still_referenced_mhs(
        self,
        *,
        excluding_data_id: int | None = None,
        excluding_cids: set[str] | None = None,
        excluding_mhs: set[str] | None = None,
        all_datasets: list[dict] | None = None,
        out_owners_by_mh: dict[str, set[str]] | None = None,
        out_preferred_owner_by_mh: dict[str, str] | None = None,
    ) -> tuple[set[str], bool]:
        """
        Collect root AND UnixFS DAG-PB child multihashes still referenced by any other active/non-revoked
        on-chain dataset or remaining tracked_pins/pending_uploads row, so leaf provenance purge NEVER
        deletes a shared leaf still referenced by another active dataset or another owner's pin.
        Enforces canonical ascending-dataId First-Claimant Ownership parity (SW-V8-S2-M01) for cold-seeded
        `sha_verified == 0` datasets so later front-runners cannot hijack shared leaves or block purges.
        Optionally populates `out_owners_by_mh` (all live referencing owners) and `out_preferred_owner_by_mh`
        (lowest active dataId's live nftOwner preferred over originalCreator/tracked/pending, TW-V8-S2-L01).
        """
        excl_cids = excluding_cids or set()
        excl_mhs = excluding_mhs or set()
        active_cids: list[str] = []
        active_mhs: set[str] = set()
        cid_owners: dict[str, set[str]] = {}
        best_rank_by_cid: dict[str, tuple[int, int, int, str]] = {}
        best_rank_by_mh: dict[str, tuple[int, int, int, str]] = {}

        def _record_preferred(
            target_map: dict[str, tuple[int, int, int, str]],
            key: str,
            rank: tuple[int, int, int, str],
        ) -> None:
            prev = target_map.get(key)
            if prev is None or rank < prev:
                target_map[key] = rank

        datasets = all_datasets
        if datasets is None:
            getter = getattr(self.registry_adapter, "get_all_datasets", None)
            if callable(getter):
                try:
                    datasets = getter() or []
                except Exception:
                    return set(), False
            else:
                datasets = []
        sorted_datasets = sorted(
            [ds for ds in datasets if isinstance(ds, dict)],
            key=lambda d: int(d.get("dataId") or 0),
        )
        ds_entries: list[tuple[int, int, str, str, set[str], str, str]] = []
        ds_mhs: set[str] = set()
        for ds in sorted_datasets:
            ds_id = int(ds.get("dataId") or 0)
            status = int(ds.get("status", -1))
            owner_l = str(ds.get("currentOwner") or "").strip().lower()
            creator_l = _resolve_item_original_creator(self.registry_adapter, ds)
            ds_owners = {a for a in (owner_l, creator_l) if a}
            for field in ("rawCid", "summaryCid", "metadataCid"):
                c_val = str(ds.get(field) or "").strip()
                if not c_val:
                    continue
                c_mh = _try_canonical_multihash(c_val)
                ds_entries.append((ds_id, status, owner_l, creator_l, ds_owners, c_val, c_mh or ""))
                if c_mh:
                    ds_mhs.add(c_mh)
        with self._lock:
            tracked_rows = self._conn.execute("SELECT cid, multihash FROM tracked_pins").fetchall()
            pending_rows = self._conn.execute("SELECT cid, multihash, uploader FROM pending_uploads").fetchall()
            prov_lookup: dict[str, str] = {}
            all_lookup_mhs = set(ds_mhs)
            for c_val, m_val in tracked_rows:
                m_s = str(m_val or "").strip() or (_try_canonical_multihash(str(c_val or "").strip()) or "")
                if m_s:
                    all_lookup_mhs.add(m_s)
            if all_lookup_mhs:
                mh_list = list(all_lookup_mhs)
                for idx in range(0, len(mh_list), 500):
                    chunk = mh_list[idx : idx + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    for pmh, pup in self._conn.execute(
                        f"SELECT multihash, uploader FROM upload_provenance WHERE sha_verified > 0 AND multihash IN ({placeholders})",
                        tuple(chunk),
                    ).fetchall():
                        pup_l = str(pup or "").strip().lower()
                        if pmh and pup_l and pup_l != "unknown":
                            prov_lookup[str(pmh)] = pup_l
            # SW-V8-S2-M01: Exact parity with PublicMetadataCatalogIndex & authorize_cid_access:
            # 1) If sha_verified > 0 provenance exists, ONLY its uploader (owner/originalCreator) is authorized.
            # 2) Otherwise (cold-seeded / sha_verified == 0), ONLY the earliest on-chain First-Claimant
            #    (lowest ascending dataId referencing c_mh) is authorized — later front-runners are rejected!
            first_claimant_by_mh: dict[str, set[str]] = {}
            for ds_id, status, owner_l, creator_l, ds_owners, c_val, c_mh in ds_entries:
                if c_mh:
                    prov_owner = prov_lookup.get(c_mh)
                    if prov_owner:
                        if not ds_owners or prov_owner not in ds_owners:
                            continue
                    else:
                        first_owners = first_claimant_by_mh.get(c_mh)
                        if first_owners is not None:
                            if not ds_owners or not (ds_owners & first_owners):
                                continue
                        elif ds_owners:
                            first_claimant_by_mh[c_mh] = set(ds_owners)
                if excluding_data_id is not None and ds_id == excluding_data_id:
                    continue
                if status == 2:
                    continue
                if c_val in excl_cids or (c_mh and c_mh in excl_mhs):
                    continue
                active_cids.append(c_val)
                if c_mh:
                    active_mhs.add(c_mh)
                    if out_owners_by_mh is not None and ds_owners:
                        out_owners_by_mh.setdefault(c_mh, set()).update(ds_owners)
                    if out_preferred_owner_by_mh is not None:
                        if owner_l:
                            _record_preferred(best_rank_by_mh, c_mh, (0, ds_id, 0, owner_l))
                        elif creator_l:
                            _record_preferred(best_rank_by_mh, c_mh, (0, ds_id, 1, creator_l))
                if out_owners_by_mh is not None and ds_owners:
                    cid_owners.setdefault(c_val, set()).update(ds_owners)
                if out_preferred_owner_by_mh is not None:
                    if owner_l:
                        _record_preferred(best_rank_by_cid, c_val, (0, ds_id, 0, owner_l))
                    elif creator_l:
                        _record_preferred(best_rank_by_cid, c_val, (0, ds_id, 1, creator_l))
            for c_val, m_val in tracked_rows:
                c_s = str(c_val or "").strip()
                m_s = str(m_val or "").strip() or (_try_canonical_multihash(c_s) or "")
                if not c_s or c_s in excl_cids:
                    continue
                if m_s and m_s in excl_mhs:
                    continue
                active_cids.append(c_s)
                if m_s:
                    active_mhs.add(m_s)
                if m_s:
                    p_owner = prov_lookup.get(m_s)
                    if p_owner:
                        if out_owners_by_mh is not None:
                            cid_owners.setdefault(c_s, set()).add(p_owner)
                            out_owners_by_mh.setdefault(m_s, set()).add(p_owner)
                        if out_preferred_owner_by_mh is not None:
                            _record_preferred(best_rank_by_cid, c_s, (1, 0, 0, p_owner))
                            _record_preferred(best_rank_by_mh, m_s, (1, 0, 0, p_owner))
            for c_val, m_val, up_val in pending_rows:
                c_s = str(c_val or "").strip()
                m_s = str(m_val or "").strip() or (_try_canonical_multihash(c_s) or "")
                if not c_s or c_s in excl_cids:
                    continue
                if m_s and m_s in excl_mhs:
                    continue
                active_cids.append(c_s)
                if m_s:
                    active_mhs.add(m_s)
                up_l = str(up_val or "").strip().lower()
                if up_l and up_l != "unknown":
                    if out_owners_by_mh is not None:
                        cid_owners.setdefault(c_s, set()).add(up_l)
                        if m_s:
                            out_owners_by_mh.setdefault(m_s, set()).add(up_l)
                    if out_preferred_owner_by_mh is not None:
                        _record_preferred(best_rank_by_cid, c_s, (1, 0, 0, up_l))
                        if m_s:
                            _record_preferred(best_rank_by_mh, m_s, (1, 0, 0, up_l))
        if out_owners_by_mh is None and out_preferred_owner_by_mh is None:
            child_mhs, refs_ok = self._collect_dag_child_mhs_safe(active_cids)
            return active_mhs | child_mhs, refs_ok
        list_refs_fn = getattr(self.kubo_adapter, "list_dag_refs", None)
        if not callable(list_refs_fn):
            if out_preferred_owner_by_mh is not None:
                for k_mh, r_val in best_rank_by_mh.items():
                    out_preferred_owner_by_mh[k_mh] = r_val[3]
            return active_mhs, True
        child_mhs: set[str] = set()
        refs_ok = True
        seen_cids: set[str] = set()
        for c in active_cids:
            c_s = str(c or "").strip()
            if not c_s or c_s in seen_cids:
                continue
            seen_cids.add(c_s)
            root_mh = _try_canonical_multihash(c_s)
            try:
                refs = list_refs_fn(c_s)
            except FileNotFoundError:
                continue
            except Exception:
                refs_ok = False
                continue
            if refs is None:
                refs_ok = False
                continue
            c_owners = cid_owners.get(c_s)
            c_pref = best_rank_by_cid.get(c_s)
            for rc in refs:
                cmh = _try_canonical_multihash(rc)
                if cmh and cmh != root_mh:
                    child_mhs.add(cmh)
                    if out_owners_by_mh is not None and c_owners:
                        out_owners_by_mh.setdefault(cmh, set()).update(c_owners)
                    if out_preferred_owner_by_mh is not None and c_pref is not None:
                        _record_preferred(best_rank_by_mh, cmh, c_pref)
        if out_preferred_owner_by_mh is not None:
            for k_mh, r_val in best_rank_by_mh.items():
                out_preferred_owner_by_mh[k_mh] = r_val[3]
        return active_mhs | child_mhs, refs_ok

    def _reattribute_shared_leaves_to_live_owners(
        self,
        leaf_mhs: set[str],
        revoked_owners: set[str],
        live_owners_by_mh: dict[str, set[str]],
        *,
        preferred_owner_by_mh: dict[str, str] | None = None,
        pin_gen_before: int | None = None,
    ) -> tuple[int, bool]:
        """
        Atomically transfer `sha_verified = 2` DAG-PB leaf provenance away from a revoked/expired/transferred-out
        uploader to the lowest active dataId's current live nftOwner when another owner's root still shares the
        256 KiB leaf (SW-V7-S2-M02 T4c/T4d & TW-V8-S2-L01).
        Returns `(transferred_count, generation_matched)`.
        """
        if not leaf_mhs:
            return 0, True
        now_f = float(self._now_fn())
        transferred = 0
        with self._lock, _sqlite_write_tx(self._conn):
            if pin_gen_before is not None and _read_pin_commit_generation(self._conn) != pin_gen_before:
                return 0, False
            for lmh in leaf_mhs:
                live_owners = live_owners_by_mh.get(lmh)
                if not live_owners:
                    continue
                row = self._conn.execute(
                    "SELECT uploader, sha_verified FROM upload_provenance WHERE multihash = ?",
                    (lmh,),
                ).fetchone()
                if row is None or int(row[1] or 0) != 2:
                    continue
                cur_up = str(row[0] or "").strip().lower()
                if not cur_up or cur_up in live_owners:
                    continue
                pref = (preferred_owner_by_mh or {}).get(lmh)
                new_owner = pref if (pref and pref in live_owners) else sorted(live_owners)[0]
                cur = self._conn.execute(
                    "UPDATE upload_provenance SET uploader = ?, created_at = ?, sha256 = '', sha_verified = 2 "
                    "WHERE multihash = ? AND sha_verified = 2 AND uploader = ?",
                    (new_owner, now_f, lmh, cur_up),
                )
                if cur.rowcount and cur.rowcount > 0:
                    self._conn.execute(
                        "DELETE FROM pending_provenance_purges WHERE multihash = ? AND leaf_only = 1",
                        (lmh,),
                    )
                    transferred += 1
        return transferred, True

    def _queue_provenance_purges(
        self,
        multihashes: set[str] | dict[str, float] | dict[str, tuple[float | None, str]],
        default_max_ts: float | None = None,
        *,
        leaf_only: bool = False,
        owner_filter: str = "",
    ) -> None:
        """
        Persist upload_provenance rows slated for deletion strictly AFTER Kubo repo/gc succeeds
        (L3-L1 defense: prevents pre-GC provenance purge from reopening front-runner access).
        When `leaf_only=True`, flush ONLY removes `sha_verified = 2` DAG-PB child leaf rows
        matching `owner_filter` (never deleting standalone `sha_verified = 1` or other-owner rows).
        """
        if not multihashes:
            return
        now_f = float(self._now_fn() if default_max_ts is None else default_max_ts)
        leaf_flag = 1 if leaf_only else 0
        default_owner_f = str(owner_filter or "").strip().lower() if leaf_only else ""
        with self._lock, _sqlite_write_tx(self._conn):
            items = multihashes.items() if isinstance(multihashes, dict) else ((m, None) for m in multihashes)
            for mh, val in items:
                mh_s = str(mh or "").strip()
                if not mh_s:
                    continue
                if isinstance(val, tuple):
                    explicit_ts = val[0]
                    eff_owner_f = str(val[1] or "").strip().lower() if leaf_only else ""
                else:
                    explicit_ts = val
                    eff_owner_f = default_owner_f
                if explicit_ts is not None:
                    cap_ts = float(explicit_ts)
                else:
                    row = self._conn.execute(
                        "SELECT created_at FROM upload_provenance WHERE multihash = ?",
                        (mh_s,),
                    ).fetchone()
                    existing_ts = float(row[0]) if row and row[0] is not None else 0.0
                    cap_ts = max(now_f, existing_ts)
                existing_q = self._conn.execute(
                    "SELECT queued_at, leaf_only, owner_filter FROM pending_provenance_purges WHERE multihash = ?",
                    (mh_s,),
                ).fetchone()
                if existing_q is not None:
                    merged_ts = max(float(existing_q[0] or 0.0), cap_ts)
                    merged_leaf = min(int(existing_q[1] or 0), leaf_flag)
                    if merged_leaf == 0:
                        merged_owner_f = ""
                    else:
                        owner_tokens = {
                            o.strip().lower()
                            for part in (str(existing_q[2] or ""), eff_owner_f)
                            for o in part.split(",")
                            if o.strip()
                        }
                        merged_owner_f = ",".join(sorted(owner_tokens))
                    self._conn.execute(
                        "UPDATE pending_provenance_purges SET queued_at = ?, leaf_only = ?, owner_filter = ? WHERE multihash = ?",
                        (merged_ts, merged_leaf, merged_owner_f, mh_s),
                    )
                else:
                    owner_tokens = {o.strip().lower() for o in eff_owner_f.split(",") if o.strip()}
                    norm_owner_f = ",".join(sorted(owner_tokens)) if leaf_flag == 1 else ""
                    self._conn.execute(
                        "INSERT INTO pending_provenance_purges(multihash, queued_at, leaf_only, owner_filter) VALUES(?, ?, ?, ?)",
                        (mh_s, cap_ts, leaf_flag, norm_owner_f),
                    )

    def _flush_pending_provenance_purges(self) -> int:
        """
        Delete queued upload_provenance rows ONLY AFTER Kubo repo/gc physically purged blocks,
        while preserving provenance for any multihash concurrently re-pinned, pending, or
        referenced by an active non-revoked on-chain dataset owned/created by that uploader.
        """
        with self._lock:
            pending_rows = self._conn.execute(
                "SELECT multihash, queued_at, leaf_only, owner_filter FROM pending_provenance_purges"
            ).fetchall()
        if not pending_rows:
            return 0
        anchored_owners_by_mh: dict[str, set[str]] = {}
        if callable(getattr(self.registry_adapter, "get_all_datasets", None)):
            try:
                anchored_owners_by_mh = self._collect_anchored_owners_by_mh()
            except Exception:
                # Fail closed on RPC outage: retain provenance & pending queue until verified
                return 0
        checked_leaf_mhs = {str(r[0]) for r in pending_rows if int(r[2] or 0) == 1}
        still_ref_leaf_mhs: set[str] = set()
        still_ref_leaf_owners: dict[str, set[str]] = {}
        still_ref_leaf_preferred: dict[str, str] = {}
        still_ref_leaf_ok = True
        pin_gen_before = 0
        if checked_leaf_mhs:
            with self._lock:
                pin_gen_before = _read_pin_commit_generation(self._conn)
            still_ref_leaf_mhs, still_ref_leaf_ok = self._collect_still_referenced_mhs(
                out_owners_by_mh=still_ref_leaf_owners,
                out_preferred_owner_by_mh=still_ref_leaf_preferred,
            )

        flushed = 0
        now_f = float(self._now_fn())
        with self._lock, _sqlite_write_tx(self._conn):
            rows = self._conn.execute(
                "SELECT multihash, queued_at, leaf_only, owner_filter FROM pending_provenance_purges"
            ).fetchall()
            if not rows:
                return 0
            pin_gen_after = _read_pin_commit_generation(self._conn) if checked_leaf_mhs else 0
            leaf_gen_changed = bool(checked_leaf_mhs) and (pin_gen_after != pin_gen_before)
            for mh, queued_at, leaf_only, owner_filter in rows:
                mh_s = str(mh)
                q_ts = float(queued_at)
                is_leaf_only = int(leaf_only or 0) == 1
                if is_leaf_only and (not still_ref_leaf_ok or leaf_gen_changed or mh_s not in checked_leaf_mhs):
                    # Fail closed on transient Kubo/RPC error, concurrent pin commit during ref snapshot
                    # (SW-V7-S2-M02 T4a), OR leaf queued concurrently after pre-lock ref snapshot
                    continue
                allowed_leaf_owners = {
                    o.strip().lower() for o in str(owner_filter or "").split(",") if o.strip()
                }
                still_pinned = self._conn.execute(
                    "SELECT 1 FROM tracked_pins WHERE multihash = ? LIMIT 1",
                    (mh_s,),
                ).fetchone()
                still_pending = self._conn.execute(
                    "SELECT 1 FROM pending_uploads WHERE multihash = ? LIMIT 1",
                    (mh_s,),
                ).fetchone()
                prov_row = self._conn.execute(
                    "SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?",
                    (mh_s,),
                ).fetchone()
                prov_up = str(prov_row[0]).strip().lower() if prov_row and prov_row[0] else ""
                prov_sha = _normalize_sha256_hex(prov_row[1]) if prov_row and len(prov_row) > 1 else ""
                prov_ver = int(prov_row[2] or 0) if prov_row and len(prov_row) > 2 else 0
                unauthorized_erased_alias = False
                if prov_sha:
                    er_row = self._conn.execute(
                        "SELECT canonical_owner FROM gdpr_erased_shas WHERE sha256 = ?",
                        (prov_sha,),
                    ).fetchone()
                    if er_row is not None:
                        er_owner = str(er_row[0] or "").strip().lower()
                        if not er_owner or prov_up != er_owner:
                            unauthorized_erased_alias = True
                has_authorized_active_anchor = (
                    prov_ver > 0
                    and not unauthorized_erased_alias
                    and bool(prov_up and prov_up in anchored_owners_by_mh.get(mh_s, set()))
                )
                if still_pinned is None and still_pending is None and not has_authorized_active_anchor:
                    if is_leaf_only:
                        if mh_s not in still_ref_leaf_mhs and bool(prov_up) and (
                            prov_ver == 2
                            or (prov_ver == 0 and (not allowed_leaf_owners or prov_up in allowed_leaf_owners))
                        ):
                            cur = self._conn.execute(
                                "DELETE FROM upload_provenance WHERE multihash = ? AND sha_verified IN (0, 2) AND uploader = ? AND created_at <= ?",
                                (mh_s, prov_up, q_ts),
                            )
                            if cur.rowcount and cur.rowcount > 0:
                                flushed += 1
                        elif mh_s in still_ref_leaf_mhs and prov_ver == 2 and bool(prov_up):
                            # SW-V7-S2-M02 T4d + TW-V8-S2-L01: Shared leaf is still referenced by another live owner's root;
                            # transfer upload_provenance away from the revoked/transferred-out uploader to the lowest active
                            # dataId's current live nftOwner so multi-hop transfers never strand a sha_verified=2 leaf.
                            live_owners = still_ref_leaf_owners.get(mh_s) or set()
                            if live_owners and prov_up not in live_owners:
                                pref_owner = still_ref_leaf_preferred.get(mh_s)
                                new_owner = (
                                    pref_owner if (pref_owner and pref_owner in live_owners) else sorted(live_owners)[0]
                                )
                                self._conn.execute(
                                    "UPDATE upload_provenance SET uploader = ?, created_at = ?, sha256 = '', sha_verified = 2 "
                                    "WHERE multihash = ? AND sha_verified = 2 AND uploader = ?",
                                    (new_owner, now_f, mh_s, prov_up),
                                )
                    else:
                        self._conn.execute(
                            "DELETE FROM upload_provenance WHERE multihash = ? AND created_at <= ?",
                            (mh_s, q_ts),
                        )
                        flushed += 1
                self._conn.execute(
                    "DELETE FROM pending_provenance_purges WHERE multihash = ? AND queued_at <= ?",
                    (mh_s, q_ts),
                )
            return flushed

    def _collect_anchored_owners_by_mh(self) -> dict[str, set[str]]:
        """
        Collect non-revoked (status != 2) on-chain dataset owners/creators keyed by canonical multihash.
        REV-03 defense: third-party or revoked dummy datasets can NEVER lock another uploader's orphan pin.
        """
        getter = getattr(self.registry_adapter, "get_all_datasets", None)
        if not callable(getter):
            return {}
        datasets = getter() or []
        anchored: dict[str, set[str]] = {}
        for ds in datasets:
            if not isinstance(ds, dict):
                continue
            if int(ds.get("status", -1)) == 2:
                continue
            owner_l = str(ds.get("currentOwner") or "").strip().lower()
            creator_l = _resolve_item_original_creator(self.registry_adapter, ds)
            owners = {a for a in (owner_l, creator_l) if a}
            if not owners:
                continue
            for field in ("rawCid", "summaryCid", "metadataCid"):
                mh = _try_canonical_multihash(ds.get(field))
                if mh:
                    anchored.setdefault(mh, set()).update(owners)
        return anchored

    def reconcile_orphan_uploads(self, now_ts: int | None = None) -> list[str]:
        """Unpin expired pending_uploads not anchored on-chain by their uploader within orphan_pin_ttl_sec."""
        if self._orphan_ttl <= 0:
            return []
        if not callable(getattr(self.registry_adapter, "get_all_datasets", None)):
            return []
        now_f = float(self._now_fn() if now_ts is None else now_ts)
        now = int(now_f)
        cutoff = now - self._orphan_ttl
        with self._lock:
            rows = self._conn.execute(
                "SELECT cid, multihash, uploader, uploaded_at FROM pending_uploads ORDER BY uploaded_at ASC"
            ).fetchall()
        if not rows:
            return []
        anchored_owners_by_mh = self._collect_anchored_owners_by_mh()
        row_mhs = {
            str(mh) or (_try_canonical_multihash(str(cid)) or "")
            for cid, mh, _, _ in rows
        }
        row_mhs.discard("")
        prov_map = self._get_upload_provenance_map(row_mhs)
        list_pins_fn = getattr(self.kubo_adapter, "list_recursive_pins", None)
        recursive_pins_cache: list[str] | None = None

        done_anchored_rows: list[tuple[str, int]] = []
        done_orphan_rows: list[tuple[str, int]] = []
        orphan_unpinned: list[str] = []
        removed_pin_rows: list[tuple[str, int]] = []
        queued_orphan_prov_purges: dict[str, float] = {}
        queued_orphan_leaf_purges: dict[str, tuple[float | None, str]] = {}
        orphan_leaf_candidates: list[tuple[set[str], set[str], set[str], float, str]] = []

        for cid, mh, uploader, uploaded_at in rows:
            cid_s = str(cid)
            mh_s = str(mh) or (_try_canonical_multihash(cid_s) or "")
            up_l = str(uploader or "").strip().lower()
            obs_ts = int(uploaded_at)
            expected_uploaders = {a for a in (up_l, prov_map.get(mh_s)) if a and a != "unknown"}
            anchored_owners = anchored_owners_by_mh.get(mh_s, set()) if mh_s else set()
            if mh_s and expected_uploaders and (anchored_owners & expected_uploaders):
                # Anchored on-chain by the uploader (non-revoked): dequeue from orphan-GC, KEEP pin & provenance!
                done_anchored_rows.append((cid_s, obs_ts))
                continue
            if obs_ts <= cutoff:
                # L3-L2 + Teamwork L3-01 + Swarm L3-F03 TOCTOU re-check: verify neither cid_s NOR
                # any same-multihash alias (CIDv0 <-> CIDv1) was concurrently refreshed by a re-upload
                # OR newly anchored on-chain right at the 1h TTL boundary!
                with self._lock:
                    cur_row = self._conn.execute(
                        "SELECT uploaded_at FROM pending_uploads WHERE cid = ?",
                        (cid_s,),
                    ).fetchone()
                    mh_pre_pending = (
                        self._conn.execute(
                            "SELECT MAX(uploaded_at) FROM pending_uploads WHERE multihash = ?",
                            (mh_s,),
                        ).fetchone()
                        if mh_s
                        else None
                    )
                    mh_pre_tracked = (
                        self._conn.execute(
                            "SELECT MAX(pinned_at) FROM tracked_pins WHERE multihash = ?",
                            (mh_s,),
                        ).fetchone()
                        if mh_s
                        else None
                    )
                if (
                    cur_row is None
                    or int(cur_row[0]) > cutoff
                    or (mh_pre_pending is not None and mh_pre_pending[0] is not None and int(mh_pre_pending[0]) > cutoff)
                    or (mh_pre_tracked is not None and mh_pre_tracked[0] is not None and int(mh_pre_tracked[0]) > cutoff)
                ):
                    continue
                # Swarm L3-F03: Never unpin a multihash while an upload or rollback guard is in-flight!
                if mh_s and self.upload_limiter is not None and self.upload_limiter.has_inflight_mh(mh_s):
                    continue
                try:
                    fresh_anchored_pre = self._collect_anchored_owners_by_mh()
                except Exception:
                    # Fail closed on RPC outage: never unpin an upload we cannot verify is unanchored
                    continue
                anchored_owners_by_mh = fresh_anchored_pre
                if mh_s and expected_uploaders and (fresh_anchored_pre.get(mh_s, set()) & expected_uploaders):
                    done_anchored_rows.append((cid_s, obs_ts))
                    continue
                if mh_s and self.upload_limiter is not None and self.upload_limiter.has_inflight_mh(mh_s):
                    continue
                try:
                    validate_cid(cid_s)
                    cids_to_unpin = [cid_s]
                    if mh_s and callable(list_pins_fn):
                        if recursive_pins_cache is None:
                            recursive_pins_cache = list(list_pins_fn() or [])
                        for p_cid in recursive_pins_cache:
                            if p_cid not in cids_to_unpin and _try_canonical_multihash(p_cid) == mh_s:
                                cids_to_unpin.append(p_cid)
                    # SW-V6-S2-L01 / TW-S2-W6-03 / SW-V7-S2-L02: Collect DAG-PB child leaf multihashes BEFORE unpinning;
                    # if transient Kubo /api/v0/refs fails, defer unpinning to the next healthy cycle so no leaf is leaked!
                    orphan_child_mhs, orphan_refs_ok = self._collect_dag_child_mhs_safe(cids_to_unpin)
                    if not orphan_refs_ok:
                        continue
                    if mh_s:
                        orphan_child_mhs.discard(mh_s)
                    unpinned_here: list[str] = []
                    for target_c in cids_to_unpin:
                        if self.kubo_adapter.unpin_cid(target_c):
                            unpinned_here.append(target_c)
                    # L3-L2 + L3-01 + Swarm L3-F03 post-unpin TOCTOU recovery: if an identical-CID
                    # re-upload, an in-flight upload claim, OR an on-chain registerGenomicData anchor
                    # landed during the Kubo unpin HTTP call, restore EVERY unpinned alias immediately
                    # and skip tracked_pins deletion / provenance purge!
                    with self._lock:
                        post_pending = self._conn.execute(
                            "SELECT uploaded_at FROM pending_uploads WHERE cid = ?",
                            (cid_s,),
                        ).fetchone()
                        post_tracked = self._conn.execute(
                            "SELECT pinned_at FROM tracked_pins WHERE cid = ?",
                            (cid_s,),
                        ).fetchone()
                        post_mh_pending = (
                            self._conn.execute(
                                "SELECT MAX(uploaded_at) FROM pending_uploads WHERE multihash = ?",
                                (mh_s,),
                            ).fetchone()
                            if mh_s
                            else None
                        )
                        post_mh_tracked = (
                            self._conn.execute(
                                "SELECT MAX(pinned_at) FROM tracked_pins WHERE multihash = ?",
                                (mh_s,),
                            ).fetchone()
                            if mh_s
                            else None
                        )
                    concurrently_refreshed = (
                        (post_pending is not None and int(post_pending[0]) > cutoff)
                        or (post_tracked is not None and int(post_tracked[0]) > cutoff)
                        or (post_mh_pending is not None and post_mh_pending[0] is not None and int(post_mh_pending[0]) > cutoff)
                        or (post_mh_tracked is not None and post_mh_tracked[0] is not None and int(post_mh_tracked[0]) > cutoff)
                    )
                    concurrently_inflight = bool(
                        mh_s and self.upload_limiter is not None and self.upload_limiter.has_inflight_mh(mh_s)
                    )
                    concurrently_anchored = False
                    post_anchor_check_failed = False
                    if not concurrently_refreshed and not concurrently_inflight and mh_s and expected_uploaders:
                        try:
                            fresh_anchored_post = self._collect_anchored_owners_by_mh()
                            anchored_owners_by_mh = fresh_anchored_post
                            concurrently_anchored = bool(
                                fresh_anchored_post.get(mh_s, set()) & expected_uploaders
                            )
                        except Exception:
                            post_anchor_check_failed = True
                    if concurrently_refreshed or concurrently_inflight or concurrently_anchored or post_anchor_check_failed:
                        pin_fn = getattr(self.kubo_adapter, "pin_cid", None)
                        repin_targets = list(unpinned_here) if unpinned_here else [cid_s]
                        repin_ok = True
                        if callable(pin_fn):
                            for rep_c in repin_targets:
                                try:
                                    if pin_fn(rep_c) is False:
                                        repin_ok = False
                                except Exception:
                                    repin_ok = False
                        elif unpinned_here:
                            repin_ok = False
                        if concurrently_anchored and repin_ok:
                            done_anchored_rows.append((cid_s, obs_ts))
                        continue
                    for target_c in unpinned_here:
                        orphan_unpinned.append(target_c)
                        self.orphan_unpinned_total += 1
                    self._gc_pending = True
                    done_orphan_rows.append((cid_s, cutoff))
                    for target_c in cids_to_unpin:
                        removed_pin_rows.append((target_c, cutoff))
                    if mh_s:
                        queued_orphan_prov_purges[mh_s] = float(cutoff)
                    if orphan_child_mhs:
                        owner_f_str = ",".join(sorted(expected_uploaders)) if expected_uploaders else ""
                        orphan_leaf_candidates.append(
                            (
                                set(orphan_child_mhs),
                                set(cids_to_unpin),
                                {mh_s} if mh_s else set(),
                                now_f,
                                owner_f_str,
                            )
                        )
                except Exception:
                    continue

        if done_anchored_rows or done_orphan_rows or removed_pin_rows:
            with self._lock, _sqlite_write_tx(self._conn):
                if done_anchored_rows:
                    self._conn.executemany(
                        "DELETE FROM pending_uploads WHERE cid = ? AND uploaded_at <= ?",
                        done_anchored_rows,
                    )
                if done_orphan_rows:
                    self._conn.executemany(
                        "DELETE FROM pending_uploads WHERE cid = ? AND uploaded_at <= ?",
                        done_orphan_rows,
                    )
                if removed_pin_rows:
                    self._conn.executemany(
                        "DELETE FROM tracked_pins WHERE cid = ? AND pinned_at <= ?",
                        removed_pin_rows,
                    )
        if orphan_leaf_candidates:
            all_excl_cids: set[str] = set()
            all_excl_mhs: set[str] = set()
            for _, c_set, m_set, _, _ in orphan_leaf_candidates:
                all_excl_cids.update(c_set)
                all_excl_mhs.update(m_set)
            with self._lock:
                orphan_pin_gen_before = _read_pin_commit_generation(self._conn)
            orphan_live_owners: dict[str, set[str]] = {}
            orphan_preferred_owners: dict[str, str] = {}
            still_ref_mhs, still_ref_ok = self._collect_still_referenced_mhs(
                excluding_cids=all_excl_cids,
                excluding_mhs=all_excl_mhs,
                out_owners_by_mh=orphan_live_owners,
                out_preferred_owner_by_mh=orphan_preferred_owners,
            )
            # If still_ref_ok is False (transient Kubo/RPC fault), STILL queue candidate leaves so
            # _flush_pending_provenance_purges() re-verifies fail-closed on the next healthy cycle instead
            # of permanently leaking sha_verified=2 leaf rows!
            exclude_set = still_ref_mhs if still_ref_ok else set()
            for cand_mhs, _, _, cap_ts, owner_f_str in orphan_leaf_candidates:
                owner_set = {o.strip().lower() for o in owner_f_str.split(",") if o.strip()}
                shared_leaves = (cand_mhs & exclude_set) - set(queued_orphan_prov_purges.keys())
                if shared_leaves and still_ref_ok:
                    _, gen_ok = self._reattribute_shared_leaves_to_live_owners(
                        shared_leaves,
                        owner_set,
                        orphan_live_owners,
                        preferred_owner_by_mh=orphan_preferred_owners,
                        pin_gen_before=orphan_pin_gen_before,
                    )
                    if not gen_ok:
                        # Concurrent commit during snapshot: defer shared leaves via purge queue so next flush resolves safely
                        for lmh in shared_leaves:
                            prev = queued_orphan_leaf_purges.get(lmh)
                            if prev is None:
                                queued_orphan_leaf_purges[lmh] = (cap_ts, owner_f_str)
                            else:
                                merged_owners = ",".join(
                                    sorted({o for o in (prev[1].split(",") + owner_f_str.split(",")) if o})
                                )
                                queued_orphan_leaf_purges[lmh] = (max(prev[0] or 0.0, cap_ts), merged_owners)
                for lmh in cand_mhs - exclude_set - set(queued_orphan_prov_purges.keys()):
                    prev = queued_orphan_leaf_purges.get(lmh)
                    if prev is None:
                        queued_orphan_leaf_purges[lmh] = (cap_ts, owner_f_str)
                    else:
                        merged_owners = ",".join(
                            sorted({o for o in (prev[1].split(",") + owner_f_str.split(",")) if o})
                        )
                        queued_orphan_leaf_purges[lmh] = (max(prev[0] or 0.0, cap_ts), merged_owners)
        if queued_orphan_prov_purges:
            # L3-L1: defer upload_provenance purge until AFTER Kubo repo/gc succeeds
            self._queue_provenance_purges(queued_orphan_prov_purges)
        if queued_orphan_leaf_purges:
            # SW-V6-S2-L01 / TW-S2-W6-03: purge unreferenced sha_verified=2 DAG-PB child leaves after repo/gc
            self._queue_provenance_purges(queued_orphan_leaf_purges, leaf_only=True)
        if self._gc_pending and (done_orphan_rows or orphan_unpinned):
            # L3-02: persist gc_pending durability BEFORE run_gc() so crashes preserve retry state
            self._persist_state()
        return orphan_unpinned

    def reconcile_once(self) -> dict:
        unpinned_now = []
        skipped_shared = []
        reconcile_incomplete = False
        events: list[dict] = []
        revoked_ids: list[int] = []
        scan_from = max(self.deployed_block, self.last_block - REORG_LOOKBACK_BLOCKS)
        tip = self.last_block
        try:
            tip = int(self.registry_adapter.get_block_number())
            if tip < self.last_block:
                # Shallow reorg clamp
                self.last_block = max(self.deployed_block, tip - REORG_LOOKBACK_BLOCKS)
            # F53: Guard against accidental genesis (block 0) scan on high-tip non-local chains
            if (
                self.deployed_block == 0
                and self.last_block == 0
                and self._max_initial_lookback_blocks is not None
                and tip > self._max_initial_lookback_blocks
            ):
                scan_from = max(0, tip - self._max_initial_lookback_blocks)
            else:
                # Always include a 5-block reorg lookback window on monotonic cycles so same-height reorgs are never missed
                scan_from = max(self.deployed_block, self.last_block - REORG_LOOKBACK_BLOCKS)
            events = self.registry_adapter.get_status_updated_events(scan_from, tip)
            revoked_ids = sorted(
                {int(ev["dataId"]) for ev in events if int(ev.get("newStatus", -1)) == 2}
            )
        except Exception as exc:
            # F56: Never let a transient RPC fault in phase 1 abort orphan GC or Kubo repo/gc
            _log_gateway_error("GDPR reconciler phase-1 RPC scan failed", exc)
            reconcile_incomplete = True
            events = []
            revoked_ids = []
        list_pins_fn = getattr(self.kubo_adapter, "list_recursive_pins", None)
        artifact_hash_getter = getattr(self.registry_adapter, "get_artifact_hashes", None)
        for data_id in revoked_ids:
            if data_id in self.erased_data_ids:
                continue
            try:
                item = self.registry_adapter.get_genomic_data(data_id)
            except Exception as exc:
                _log_gateway_error(f"GDPR reconciler get_genomic_data({data_id}) failed", exc)
                reconcile_incomplete = True
                continue
            if int(item.get("status", -1)) != 2:
                continue
            # L3-F2 / Swarm L3-F01: Invalidate stale catalog cache IMMEDIATELY upon detecting a revoked
            # dataset (BEFORE pin listing / unpinning) so concurrent uploads see status=2 immediately.
            if self.catalog_index is not None:
                self.catalog_index.invalidate()
            revoked_owner_l = str(item.get("currentOwner") or "").strip().lower()
            revoked_creator_l = _resolve_item_original_creator(self.registry_adapter, item)
            cids = []
            for field in ("rawCid", "summaryCid", "metadataCid"):
                c = str(item.get(field) or "").strip()
                if c and c not in cids:
                    cids.append(c)
            try:
                shared_mhs = self._collect_owner_scoped_referenced_mhs(
                    data_id, revoked_owner_l, revoked_creator_l
                )
            except Exception as exc:
                # F56: Fail closed for this dataset (never unpin without verified owner-scoped refcount)
                # while keeping orphan GC & Kubo repo/gc running for the rest of the cycle.
                _log_gateway_error(f"GDPR reconciler owner-scoped refcount RPC failed for dataset #{data_id}", exc)
                reconcile_incomplete = True
                continue
            candidate_mhs: set[str] = set()
            for c in cids:
                mh_c = _try_canonical_multihash(c)
                if mh_c:
                    candidate_mhs.add(mh_c)
            prov_map = self._get_upload_provenance_map(candidate_mhs)
            target_mhs: set[str] = set()
            cids_to_unpin: list[str] = []
            for c in cids:
                try:
                    validate_cid(c)
                    mh = extract_canonical_multihash(c)
                except ValueError:
                    continue
                if mh in shared_mhs:
                    skipped_shared.append(c)
                    continue
                # L3-M1 front-run erasure defense: a non-uploader front-runner revoking a dummy
                # dataset can NEVER trigger unpin/repo-gc of another uploader's provenanced ciphertext.
                prov_uploader = prov_map.get(mh)
                if prov_uploader and revoked_owner_l != prov_uploader and revoked_creator_l != prov_uploader:
                    skipped_shared.append(c)
                    continue
                target_mhs.add(mh)
                if c not in cids_to_unpin:
                    cids_to_unpin.append(c)

            # Cross-codec GDPR Art. 17 erasure: resolve strictly authorized & unshared content SHAs
            # (blocks third-party public rawDataHash spoofing from erasing another owner's pins/tracked_pins,
            # while allowing the canonical owner's GDPR revocation to purge unauthorized cross-codec aliases).
            item_shas: list[str] = [
                _normalize_sha256_hex(item.get("rawDataHash")),
                _normalize_sha256_hex(item.get("summaryHash") or item.get("summaryDataHash")),
                _normalize_sha256_hex(item.get("metadataHash")),
            ]
            if (
                "summaryHash" not in item
                and "summaryDataHash" not in item
                and callable(artifact_hash_getter)
            ):
                try:
                    ah_item = artifact_hash_getter(data_id)
                except Exception as exc:
                    # F56: Fail closed for this dataset without aborting orphan GC & repo/gc
                    _log_gateway_error(f"GDPR reconciler get_artifact_hashes({data_id}) failed", exc)
                    reconcile_incomplete = True
                    continue
                if ah_item and len(ah_item) >= 3:
                    item_shas.extend(_normalize_sha256_hex(h) for h in ah_item)
            candidate_shas = {h for h in item_shas if h}
            # Lazily load recursive pins once per revoked dataset so both _resolve_authorized_erasable_shas
            # and cross-codec alias expansion share one Kubo /api/v0/pin/ls call and fail closed on outage.
            pins_cache_box: dict[str, list[str] | None] = {"loaded": False, "val": None}

            def _get_recursive_pins_once():
                if not pins_cache_box["loaded"]:
                    if callable(list_pins_fn):
                        pins_cache_box["val"] = list(list_pins_fn() or [])
                    else:
                        pins_cache_box["val"] = None
                    pins_cache_box["loaded"] = True
                return pins_cache_box["val"]

            sha_ctx: dict = {}
            try:
                target_shas, same_owner_active_mhs, all_ds = self._resolve_authorized_erasable_shas(
                    data_id,
                    revoked_owner_l,
                    revoked_creator_l,
                    candidate_shas,
                    get_recursive_pins=_get_recursive_pins_once,
                    out_context=sha_ctx,
                )
            except Exception:
                reconcile_incomplete = True
                continue
            if target_shas:
                # L3-F2 / Swarm L3-F01: Persist gdpr_erased_shas tombstone & invalidate catalog_index
                # STRICTLY BEFORE collecting tracked pins / listing recursive pins / unpinning!
                # SQLite BEGIN IMMEDIATE serializes this tombstone with UploadRateLimiter.commit(),
                # ensuring any commit before this point is seen & unpinned below, and any commit after
                # this point rejects with gdpr_erased and rolls back its own Kubo pin!
                self._record_erased_shas(target_shas, revoked_creator_l or revoked_owner_l)
                if self.catalog_index is not None:
                    self.catalog_index.invalidate()
                # Reset any pre-tombstone recursive pin cache populated during conflict verification
                # so the alias unpin pass below ALWAYS lists Kubo pins strictly AFTER the tombstone!
                pins_cache_box["loaded"] = False
                pins_cache_box["val"] = None
                other_owner_active_mhs = sha_ctx.get("other_owner_active_mhs") or set()
                first_mh_owners = sha_ctx.get("first_mh_owners") or {}
                canonical_owners_by_sha = sha_ctx.get("canonical_owners_by_sha") or {}
                ds_meta_rows = sha_ctx.get("ds_meta") or []
                sha_cids, sha_mhs = self._collect_cross_codec_pins_for_shas(target_shas)
                for sc in sha_cids:
                    try:
                        validate_cid(sc)
                        smh = extract_canonical_multihash(sc)
                    except ValueError:
                        continue
                    if smh in same_owner_active_mhs:
                        continue
                    target_mhs.add(smh)
                    if sc not in cids_to_unpin:
                        cids_to_unpin.append(sc)
                for smh in sha_mhs:
                    if smh and smh not in same_owner_active_mhs:
                        target_mhs.add(smh)
                # Collect unverified on-chain (sha, cid) pairings from catalog_index & ds_meta,
                # then verify EACH candidate cryptographically (sha_verified=1 or live Kubo SHA-256)
                # before allowing erasure — closing arbitrary cross-dataset active-pin destruction & booby-traps!
                unverified_sha_candidates: list[tuple[str, str, str]] = []
                seen_cand_pairs: set[tuple[str, str]] = set()
                if self.catalog_index is not None:
                    for t_sha in target_shas:
                        for ent in self.catalog_index.get_datasets_by_sha(t_sha):
                            ec = str(ent.get("cid") or "").strip()
                            if not ec:
                                continue
                            try:
                                validate_cid(ec)
                                emh = extract_canonical_multihash(ec)
                            except ValueError:
                                continue
                            key_p = (t_sha, ec)
                            if key_p not in seen_cand_pairs:
                                seen_cand_pairs.add(key_p)
                                unverified_sha_candidates.append((t_sha, ec, emh))
                for ds_id_m, _, _, _, _, paired_map_m in ds_meta_rows:
                    if ds_id_m == data_id:
                        continue
                    for t_sha in target_shas:
                        for oc in paired_map_m.get(t_sha, []):
                            if not oc:
                                continue
                            try:
                                validate_cid(oc)
                                omh = extract_canonical_multihash(oc)
                            except ValueError:
                                continue
                            key_p = (t_sha, oc)
                            if key_p not in seen_cand_pairs:
                                seen_cand_pairs.add(key_p)
                                unverified_sha_candidates.append((t_sha, oc, omh))
                try:
                    for t_sha, cand_cid, cand_mh in unverified_sha_candidates:
                        if self._verify_onchain_sha_cid_for_erasure(
                            cand_cid,
                            cand_mh,
                            t_sha,
                            same_owner_active_mhs=same_owner_active_mhs,
                            other_owner_active_mhs=other_owner_active_mhs,
                            first_mh_owners=first_mh_owners,
                            canonical_owners=canonical_owners_by_sha.get(t_sha, set()),
                        ):
                            target_mhs.add(cand_mh)
                            if cand_cid not in cids_to_unpin:
                                cids_to_unpin.append(cand_cid)
                except Exception:
                    reconcile_incomplete = True
                    continue

            protected_mhs = shared_mhs | same_owner_active_mhs
            if target_mhs:
                for tracked_c, tracked_mh in self._collect_tracked_cids_for_targets(target_mhs, set()):
                    if tracked_mh and tracked_mh in protected_mhs:
                        continue
                    try:
                        validate_cid(tracked_c)
                    except ValueError:
                        continue
                    if tracked_c not in cids_to_unpin:
                        cids_to_unpin.append(tracked_c)

            # Also unpin ANY pinned CIDv0/CIDv1 alias in Kubo sharing the exact canonical multihash.
            # NEVER silently swallow transient /api/v0/pin/ls errors: retry on next cycle instead of marking erased!
            if target_mhs and callable(list_pins_fn):
                try:
                    recursive_pins = _get_recursive_pins_once() or []
                except Exception:
                    reconcile_incomplete = True
                    continue
                for pinned_c in recursive_pins:
                    p_mh = _try_canonical_multihash(pinned_c)
                    if p_mh and p_mh in target_mhs and pinned_c not in cids_to_unpin:
                        cids_to_unpin.append(pinned_c)

            valid_unshared_cids = len(cids_to_unpin)
            # SW-V6-S2-L01 / TW-S2-W6-03 / SW-V7-S2-L02: Collect DAG-PB child leaf multihashes BEFORE unpinning
            # root CIDs; if Kubo /api/v0/refs fails transiently, mark cycle incomplete & defer unpinning!
            gdpr_child_mhs, pre_refs_ok = self._collect_dag_child_mhs_safe(cids_to_unpin)
            if not pre_refs_ok:
                reconcile_incomplete = True
                continue
            pre_unpin_ts_by_cid: dict[str, int] = {}
            if target_mhs or target_shas:
                for rc, _rmh, rts, _rsha in self._collect_tracked_rows_for_targets(target_mhs, target_shas):
                    pre_unpin_ts_by_cid[rc] = max(pre_unpin_ts_by_cid.get(rc, 0), rts)
            unpinned_ok_cids: list[str] = []
            unpinned_max_ts: dict[str, int] = {}
            unpin_failed = False
            for c in cids_to_unpin:
                try:
                    if self.kubo_adapter.unpin_cid(c):
                        unpinned_now.append(c)
                        self.unpinned_cids_total += 1
                        self._gc_pending = True
                    unpinned_ok_cids.append(c)
                    unpinned_max_ts[c] = pre_unpin_ts_by_cid.get(c, 0)
                except Exception:
                    unpin_failed = True
            # L3-F2 / Swarm L3-F01 post-unpin transition-window re-check: catch & unpin any pin
            # committed to tracked_pins/pending_uploads during the transition window (including
            # legacy/partial-SHA CIDs whose sha256 is absent from target_shas or whose timestamp
            # advanced during the unpin loop) before removing rows!
            if not unpin_failed and (target_mhs or target_shas):
                late_rows = self._collect_tracked_rows_for_targets(target_mhs, target_shas)
                late_cids: list[tuple[str, int]] = []
                seen_late: set[str] = set()
                for lc, lmh, lts, lsha in late_rows:
                    if lmh and lmh in protected_mhs:
                        continue
                    try:
                        validate_cid(lc)
                    except ValueError:
                        continue
                    was_refreshed = lts > pre_unpin_ts_by_cid.get(lc, -1)
                    unprotected_by_sha = (not lsha) or (lsha not in target_shas)
                    if (lc not in unpinned_ok_cids or was_refreshed or unprotected_by_sha) and lc not in seen_late:
                        seen_late.add(lc)
                        late_cids.append((lc, lts))
                if late_cids:
                    late_child_mhs, late_refs_ok = self._collect_dag_child_mhs_safe([lc for lc, _ in late_cids])
                    gdpr_child_mhs.update(late_child_mhs)
                    if not late_refs_ok:
                        unpin_failed = True
                        late_cids = []
                for lc, lts in late_cids:
                    try:
                        if self.kubo_adapter.unpin_cid(lc):
                            unpinned_now.append(lc)
                            self.unpinned_cids_total += 1
                            self._gc_pending = True
                        if lc not in unpinned_ok_cids:
                            unpinned_ok_cids.append(lc)
                        unpinned_max_ts[lc] = max(unpinned_max_ts.get(lc, 0), lts)
                        lmh = _try_canonical_multihash(lc)
                        if lmh:
                            target_mhs.add(lmh)
                    except Exception:
                        unpin_failed = True
            if unpinned_ok_cids or (target_mhs and not unpin_failed):
                # L3-L1 + L3-F2 / Swarm L3-F01: delete tracked_pins/pending_uploads ONLY for exact CIDs
                # that were actually unpinned up through unpinned_max_ts (NEVER bulk-deleting rows for
                # un-unpinned or subsequently refreshed CIDs), and keep upload_provenance intact until
                # AFTER Kubo repo/gc physically purges unpinned blocks!
                # Even when `unpin_failed` is True on a secondary/late CID, STILL preserve cleanup & child
                # leaf queuing for `unpinned_ok_cids` BEFORE end-of-cycle `run_gc()` destroys those blocks!
                if unpinned_ok_cids:
                    self._remove_tracked_pins(
                        unpinned_ok_cids,
                        purge_provenance=False,
                        max_ts_by_cid=unpinned_max_ts,
                    )
                unpinned_mhs = (
                    target_mhs
                    if not unpin_failed
                    else {m for m in (_try_canonical_multihash(c) for c in unpinned_ok_cids) if m}
                )
                if unpinned_mhs:
                    self._queue_provenance_purges(unpinned_mhs)
                candidate_leaf_mhs = gdpr_child_mhs - unpinned_mhs - protected_mhs
                if candidate_leaf_mhs:
                    revoked_owner_set = {a for a in (revoked_owner_l, revoked_creator_l) if a}
                    owner_filter_str = ",".join(sorted(revoked_owner_set))
                    with self._lock:
                        leaf_pin_gen_before = _read_pin_commit_generation(self._conn)
                    live_owners_by_mh: dict[str, set[str]] = {}
                    preferred_owner_by_mh: dict[str, str] = {}
                    still_ref_mhs, still_ref_ok = self._collect_still_referenced_mhs(
                        excluding_data_id=data_id,
                        excluding_cids=set(unpinned_ok_cids),
                        excluding_mhs=unpinned_mhs,
                        all_datasets=all_ds if all_ds else None,
                        out_owners_by_mh=live_owners_by_mh,
                        out_preferred_owner_by_mh=preferred_owner_by_mh,
                    )
                    # SW-V7-S2-M02 (T4c) + TW-V8-S2-L01: Re-attribute any shared 256 KiB leaf still referenced by another
                    # live owner's root away from the revoked uploader to the lowest active dataId's current live nftOwner
                    # so ownership never gets stuck on the revoked/intermediate owner and full revocation cleanly purges it!
                    leaves_to_queue = (candidate_leaf_mhs - still_ref_mhs) if still_ref_ok else set(candidate_leaf_mhs)
                    if still_ref_ok:
                        shared_ref_leaves = candidate_leaf_mhs & still_ref_mhs
                        if shared_ref_leaves:
                            _, gen_ok = self._reattribute_shared_leaves_to_live_owners(
                                shared_ref_leaves,
                                revoked_owner_set,
                                live_owners_by_mh,
                                preferred_owner_by_mh=preferred_owner_by_mh,
                                pin_gen_before=leaf_pin_gen_before,
                            )
                            if not gen_ok:
                                leaves_to_queue |= shared_ref_leaves
                    if leaves_to_queue:
                        self._queue_provenance_purges(
                            leaves_to_queue,
                            leaf_only=True,
                            owner_filter=owner_filter_str,
                        )
            if unpin_failed:
                reconcile_incomplete = True
                continue
            if valid_unshared_cids > 0:
                # Guarantee at least one repo/gc pass even if CIDs were already unpinned before a restart/crash
                self._gc_pending = True
            self.erased_data_ids.add(data_id)
            self.erasures_total += 1
            # Persist erased dataset & gc_pending BEFORE run_gc() so crashes preserve retry state
            self._persist_state(newly_erased_id=data_id)

        try:
            orphan_unpinned = self.reconcile_orphan_uploads()
        except Exception as exc:
            _log_gateway_error("GDPR reconciler orphan-upload cleanup failed", exc)
            orphan_unpinned = []
            reconcile_incomplete = True

        with self._lock:
            db_gc_pending, db_gc_gen = self._read_gc_generation_locked()
            if db_gc_pending or db_gc_gen > self._gc_generation:
                self._gc_pending = True
            pre_gc_gen = max(self._gc_generation, db_gc_gen)
            self._gc_generation = pre_gc_gen

        gc_ran = False
        cleared_gen: int | None = None
        if unpinned_now or orphan_unpinned or self._gc_pending:
            try:
                gc_ran = bool(self.kubo_adapter.run_gc())
            except Exception:
                gc_ran = False
            if gc_ran:
                cleared_gen = pre_gc_gen

        if not reconcile_incomplete:
            self.last_block = tip
        self._persist_state(cleared_at_gc_generation=cleared_gen)

        # L3-03: Always flush queued provenance purges when GC is NOT pending so a transient RPC
        # failure after run_gc() retries automatically on subsequent healthy cycles (while still
        # preserving L3-L1 by never flushing while self._gc_pending is True).
        flushed_provenance = 0
        if not self._gc_pending:
            flushed_provenance = self._flush_pending_provenance_purges()

        return {
            "scannedFromBlock": scan_from,
            "scannedToBlock": tip,
            "statusEventsCount": len(events),
            "revokedProcessed": len(revoked_ids),
            "unpinnedCids": unpinned_now,
            "orphanUnpinnedCids": orphan_unpinned,
            "skippedSharedCids": skipped_shared,
            "gcRan": gc_ran,
            "gcPending": self._gc_pending,
            "flushedProvenancePurges": flushed_provenance,
            "reconcileIncomplete": reconcile_incomplete,
        }

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass


def render_gateway_metrics(metrics: dict) -> str:
    """Render Prometheus text exposition 0.0.4 metrics for the Private IPFS Access Gateway."""
    lines = [
        "# HELP genochain_ipfs_gateway_up 1 when RPC and Kubo are healthy, 0 otherwise.",
        "# TYPE genochain_ipfs_gateway_up gauge",
        f"genochain_ipfs_gateway_up {1 if (metrics.get('rpcConnected') and metrics.get('kuboConnected')) else 0}",
        "# HELP genochain_ipfs_gateway_requests_allowed_total Total authorized IPFS fetches served.",
        "# TYPE genochain_ipfs_gateway_requests_allowed_total counter",
        f"genochain_ipfs_gateway_requests_allowed_total {int(metrics.get('requestsAllowed', 0))}",
        "# HELP genochain_ipfs_gateway_requests_denied_total Total unauthorized/invalid requests rejected.",
        "# TYPE genochain_ipfs_gateway_requests_denied_total counter",
        f"genochain_ipfs_gateway_requests_denied_total {int(metrics.get('requestsDenied', 0))}",
        "# HELP genochain_ipfs_gateway_uploads_allowed_total Total SIWE-authenticated ciphertext/metadata uploads pinned.",
        "# TYPE genochain_ipfs_gateway_uploads_allowed_total counter",
        f"genochain_ipfs_gateway_uploads_allowed_total {int(metrics.get('uploadsAllowed', 0))}",
        "# HELP genochain_ipfs_gateway_gdpr_erasures_total Total GDPR Art. 17 dataset revocations processed.",
        "# TYPE genochain_ipfs_gateway_gdpr_erasures_total counter",
        f"genochain_ipfs_gateway_gdpr_erasures_total {int(metrics.get('gdprErasuresTotal', 0))}",
        "# HELP genochain_ipfs_gateway_gdpr_unpinned_cids_total Total revoked CIDs physically unpinned from Kubo.",
        "# TYPE genochain_ipfs_gateway_gdpr_unpinned_cids_total counter",
        f"genochain_ipfs_gateway_gdpr_unpinned_cids_total {int(metrics.get('gdprUnpinnedCidsTotal', 0))}",
    ]
    return "\n".join(lines) + "\n"


class _HalfCloseSocketReaper:
    """
    Bounded non-blocking RFC 9112 §9.6 half-close socket reaper (Nginx lingering_close pattern).

    Eliminates Windows loopback WinError 10053 TCP RST races on early-aborted POST rejections
    WITHOUT blocking HTTP worker threads:
      - Worker thread writes HTTP response + SHUT_WR and returns immediately (< 1ms).
      - shutdown_request() hands ownership of the already-SHUT_WR socket here.
      - Single daemon thread owns a selectors.DefaultSelector() (epoll on Linux with zero 1024 FD cap,
        kqueue on BSD/macOS, select on Windows) with strict caps (max 128 sockets, <= 50ms TTL,
        <= 64 KiB non-blocking drain per socket) so any in-flight client body packet is silently
        absorbed until peer FIN or deadline, preventing TCP RST without FD exhaustion or CPU spin.
    """

    def __init__(
        self,
        *,
        max_sockets: int = 128,
        linger_sec: float = POST_ECRECOVER_HALF_CLOSE_GRACE_SEC,
        max_drain_bytes: int = UNAUTH_KERNEL_DRAIN_MAX_BYTES,
    ):
        self._max_sockets = max(8, int(max_sockets))
        self._linger_sec = max(0.01, float(linger_sec))
        self._max_drain_bytes = max(4096, int(max_drain_bytes))
        self._lock = threading.Lock()
        self._sockets: dict[socket.socket, list] = {}  # sock -> [deadline_mono, rem_bytes]
        self._pending_add: list[tuple[socket.socket, float, int]] = []
        self._wakeup = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def hand_off(self, sock: socket.socket) -> bool:
        if sock is None:
            return False
        try:
            if sock.fileno() < 0:
                return False
        except OSError:
            return False
        with self._lock:
            if self._stop.is_set() or (len(self._sockets) + len(self._pending_add)) >= self._max_sockets:
                return False
            try:
                sock.setblocking(False)
            except OSError:
                return False
            self._pending_add.append((sock, time.monotonic() + self._linger_sec, self._max_drain_bytes))
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run,
                    name="GatewayHalfCloseReaper",
                    daemon=True,
                )
                self._thread.start()
            self._wakeup.set()
            return True

    @staticmethod
    def _safe_close(sock: socket.socket) -> None:
        try:
            sock.close()
        except OSError:
            pass

    @staticmethod
    def _safe_unregister(sel: selectors.BaseSelector, sock: socket.socket) -> None:
        try:
            sel.unregister(sock)
        except (KeyError, ValueError, OSError):
            pass

    def _run(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                to_close: list[socket.socket] = []
                new_batch: list[tuple[socket.socket, float, int]] = []
                with self._lock:
                    if self._pending_add:
                        new_batch = self._pending_add
                        self._pending_add = []
                for s, dl, rem in new_batch:
                    try:
                        if s.fileno() < 0:
                            to_close.append(s)
                            continue
                        sel.register(s, selectors.EVENT_READ)
                        with self._lock:
                            self._sockets[s] = [dl, rem]
                    except (OSError, ValueError, KeyError):
                        to_close.append(s)

                earliest_dl = now + 0.05
                active_count = 0
                with self._lock:
                    for s, state in list(self._sockets.items()):
                        dl = state[0]
                        try:
                            fd_ok = s.fileno() >= 0
                        except OSError:
                            fd_ok = False
                        if (not fd_ok) or now >= dl or state[1] <= 0:
                            self._sockets.pop(s, None)
                            to_close.append(s)
                        else:
                            active_count += 1
                            if dl < earliest_dl:
                                earliest_dl = dl

                for s in to_close:
                    self._safe_unregister(sel, s)
                    self._safe_close(s)

                if active_count == 0:
                    self._wakeup.wait(timeout=0.1)
                    self._wakeup.clear()
                    continue

                wait_s = min(0.01, max(0.001, earliest_dl - time.monotonic()))
                try:
                    events = sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    # Prune invalid FDs; if ValueError persists (e.g. OS FD limit), drain & close safely (zero CPU spin)
                    prune: list[socket.socket] = []
                    with self._lock:
                        for s in list(self._sockets.keys()):
                            try:
                                if s.fileno() < 0:
                                    self._sockets.pop(s, None)
                                    prune.append(s)
                            except OSError:
                                self._sockets.pop(s, None)
                                prune.append(s)
                        if not prune:
                            prune = list(self._sockets.keys())
                            self._sockets.clear()
                    for s in prune:
                        self._safe_unregister(sel, s)
                        self._safe_close(s)
                    continue

                close_now: list[socket.socket] = []
                for key, _mask in events:
                    s = key.fileobj
                    with self._lock:
                        st = self._sockets.get(s)
                        if st is None:
                            self._safe_unregister(sel, s)
                            continue
                        rem = int(st[1])
                    done = False
                    try:
                        chunk = s.recv(min(4096, max(1, rem)))
                        if not chunk:
                            done = True
                        else:
                            rem -= len(chunk)
                            if rem <= 0:
                                done = True
                    except BlockingIOError:
                        pass
                    except OSError:
                        done = True
                    with self._lock:
                        if done:
                            self._sockets.pop(s, None)
                            close_now.append(s)
                        elif s in self._sockets:
                            self._sockets[s][1] = rem
                for s in close_now:
                    self._safe_unregister(sel, s)
                    self._safe_close(s)
        finally:
            with self._lock:
                remaining = list(self._sockets.keys()) + [item[0] for item in self._pending_add]
                self._sockets.clear()
                self._pending_add.clear()
            for s in remaining:
                self._safe_unregister(sel, s)
                self._safe_close(s)
            try:
                sel.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()
        t = self._thread
        if t is not None and t.is_alive():
            try:
                t.join(timeout=1.0)
            except Exception:
                pass
        with self._lock:
            remaining = list(self._sockets.keys()) + [item[0] for item in self._pending_add]
            self._sockets.clear()
            self._pending_add.clear()
        for s in remaining:
            self._safe_close(s)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bounded by a worker semaphore to prevent thread-exhaustion DoS."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        max_workers: int = DEFAULT_MAX_WORKERS,
        header_read_deadline_sec: float = DEFAULT_HEADER_READ_DEADLINE_SEC,
    ):
        self._max_workers = max(4, int(max_workers))
        self._header_read_deadline_sec = max(0.1, float(header_read_deadline_sec))
        self._worker_sem = threading.BoundedSemaphore(self._max_workers)
        self._half_close_reaper = _HalfCloseSocketReaper()
        self._pending_reap_lock = threading.Lock()
        self._pending_reap_ids: set[int] = set()
        super().__init__(server_address, RequestHandlerClass)

    def mark_for_half_close_reap(self, sock: socket.socket) -> bool:
        if sock is None:
            return False
        with self._pending_reap_lock:
            if len(self._pending_reap_ids) >= self._max_workers * 4:
                return False
            self._pending_reap_ids.add(id(sock))
            return True

    def shutdown_request(self, request):
        with self._pending_reap_lock:
            should_reap = id(request) in self._pending_reap_ids
            if should_reap:
                self._pending_reap_ids.discard(id(request))
        if should_reap and self._half_close_reaper.hand_off(request):
            return
        super().shutdown_request(request)

    def process_request(self, request, client_address):
        if not self._worker_sem.acquire(blocking=False):
            try:
                request.settimeout(0.0)
                request.send(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 42\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"error":"Gateway concurrency saturated."}'
                )
            except Exception:
                pass
            self.shutdown_request(request)
            return
        try:
            request.settimeout(self._header_read_deadline_sec)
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

    def server_close(self):
        try:
            self._half_close_reaper.stop()
        except Exception:
            pass
        with self._pending_reap_lock:
            self._pending_reap_ids.clear()
        try:
            limiter = getattr(self, "gateway_upload_limiter", None)
            if limiter is not None:
                limiter.close()
        except Exception:
            pass
        try:
            if getattr(self, "_owns_nonce_store", False):
                ns = getattr(self, "gateway_nonce_store", None)
                if ns is not None:
                    ns.close()
        except Exception:
            pass
        super().server_close()


def create_gateway_server(
    *,
    host: str,
    port: int,
    chain_id: int,
    registry_address: str,
    registry_adapter,
    kubo_adapter,
    nonce_store: NonceStore | None = None,
    cors_origin: str = "",
    now_fn=None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    catalog_refresh_sec: float = 10.0,
    min_forced_refresh_sec: float = 2.0,
    spool_dir: str | None = None,
    state_db_path: str = ":memory:",
    max_uploads_per_hour: int = DEFAULT_MAX_UPLOADS_PER_HOUR,
    max_upload_bytes_per_hour: int = DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR,
    max_uploads_per_ip_per_hour: int | None = DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR,
    max_upload_bytes_per_ip_per_hour: int | None = DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR,
    max_global_upload_bytes_per_hour: int = DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR,
    max_total_pinned_bytes: int = DEFAULT_MAX_TOTAL_PINNED_BYTES,
    upload_policy: str = DEFAULT_UPLOAD_POLICY,
    upload_allowlist: list[str] | set[str] | str | None = None,
    min_upload_wei: int = DEFAULT_MIN_UPLOAD_WEI,
    min_upload_geno: int = DEFAULT_MIN_UPLOAD_GENO,
    trusted_proxy_cidrs: str | list[str] | tuple[str, ...] | None = "",
    unauth_get_rate_per_min: int = DEFAULT_UNAUTH_GET_RATE_PER_MIN,
    auth_get_rate_per_min: int = DEFAULT_AUTH_GET_RATE_PER_MIN,
    auth_get_ip_rate_per_min: int = DEFAULT_AUTH_GET_IP_RATE_PER_MIN,
    bad_auth_rate_per_min: int = DEFAULT_BAD_AUTH_RATE_PER_MIN,
    denied_get_ip_rate_per_min: int = DEFAULT_DENIED_GET_IP_RATE_PER_MIN,
    upload_ip_rate_per_min: int = DEFAULT_UPLOAD_IP_RATE_PER_MIN,
    ineligible_ip_rate_per_min: int = DEFAULT_INELIGIBLE_IP_RATE_PER_MIN,
    header_read_deadline_sec: float = DEFAULT_HEADER_READ_DEADLINE_SEC,
    upload_body_deadline_sec: float = DEFAULT_UPLOAD_BODY_DEADLINE_SEC,
    upload_idle_timeout_sec: float = DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC,
    download_stream_deadline_sec: float = DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC,
    max_concurrent_downloads_per_ip: int = DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP,
    max_concurrent_uploads_per_wallet: int = DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET,
    max_concurrent_uploads_per_ip: int = DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP,
    max_concurrent_uploads_global: int | None = None,
    health_cache_ttl_sec: float = DEFAULT_HEALTH_CACHE_TTL_SEC,
    health_wait_timeout_sec: float = 5.0,
    catalog_wait_timeout_sec: float = DEFAULT_CATALOG_WAIT_TIMEOUT_SEC,
    ineligible_cache_ttl_sec: float = DEFAULT_INELIGIBLE_CACHE_TTL_SEC,
    auth_get_wallet_max_keys: int = 10_000,
    expected_siwe_domain: str = "",
    gateway_base_path: str = "",
):
    """Create a BoundedThreadingHTTPServer serving /ipfs/<cid>, /api/v0/upload, /healthz, and /metrics."""
    eff_expected_siwe_domain = str(expected_siwe_domain or "").strip().lower()
    eff_gateway_base_path = str(gateway_base_path or "").strip().rstrip("/")
    if eff_gateway_base_path and not eff_gateway_base_path.startswith("/"):
        eff_gateway_base_path = "/" + eff_gateway_base_path
    eff_policy = str(upload_policy or DEFAULT_UPLOAD_POLICY).strip().lower()
    if eff_policy not in VALID_UPLOAD_POLICIES:
        raise ValueError(f"Invalid upload_policy '{upload_policy}': expected one of {VALID_UPLOAD_POLICIES}")
    if isinstance(upload_allowlist, str):
        allowlist_set = {a.strip().lower() for a in upload_allowlist.split(",") if a.strip()}
    elif upload_allowlist:
        allowlist_set = {str(a).strip().lower() for a in upload_allowlist if str(a).strip()}
    else:
        allowlist_set = set()

    trusted_networks = parse_trusted_proxy_cidrs(trusted_proxy_cidrs)
    eff_header_deadline = max(0.1, float(header_read_deadline_sec))
    eff_upload_body_deadline = max(0.1, float(upload_body_deadline_sec))
    eff_upload_idle_timeout = max(0.05, float(upload_idle_timeout_sec))
    eff_download_stream_deadline = max(0.1, float(download_stream_deadline_sec))
    eff_max_dl_per_ip = max(1, int(max_concurrent_downloads_per_ip))
    eff_max_up_per_wallet = max(1, int(max_concurrent_uploads_per_wallet))
    eff_max_up_per_ip = max(1, int(max_concurrent_uploads_per_ip))
    if max_concurrent_uploads_global is not None and int(max_concurrent_uploads_global) > 0:
        eff_max_up_global = max(1, int(max_concurrent_uploads_global))
    else:
        eff_max_up_global = max(4, int(max_workers) // 2)
        if int(max_workers) <= eff_max_up_global:
            eff_max_up_global = max(1, int(max_workers) // 2)
    eff_health_cache_ttl = max(0.0, float(health_cache_ttl_sec))
    eff_health_wait_timeout = max(0.05, float(health_wait_timeout_sec))
    eff_ineligible_ttl = max(0.5, float(ineligible_cache_ttl_sec))

    effective_db = state_db_path if state_db_path != ":memory:" else (
        getattr(nonce_store, "_db_path", ":memory:") if nonce_store is not None else ":memory:"
    )
    owns_nonce_store = nonce_store is None
    nonces = nonce_store or NonceStore(db_path=effective_db)
    clock = now_fn or time.time
    allowed_cors_origins = [o.strip() for o in str(cors_origin or "").split(",") if o.strip()]

    unauth_get_ip_limiter = SlidingWindowRateLimiter(unauth_get_rate_per_min, 60.0, max_keys=10_000)
    auth_get_wallet_limiter = SlidingWindowRateLimiter(
        auth_get_rate_per_min, 60.0, max_keys=max(16, int(auth_get_wallet_max_keys))
    )
    auth_get_ip_limiter = SlidingWindowRateLimiter(auth_get_ip_rate_per_min, 60.0, max_keys=10_000)
    bad_auth_ip_limiter = SlidingWindowRateLimiter(bad_auth_rate_per_min, 60.0, max_keys=10_000)
    denied_get_ip_limiter = SlidingWindowRateLimiter(denied_get_ip_rate_per_min, 60.0, max_keys=10_000)
    upload_ip_limiter = SlidingWindowRateLimiter(upload_ip_rate_per_min, 60.0, max_keys=10_000)
    ineligible_ip_limiter = SlidingWindowRateLimiter(ineligible_ip_rate_per_min, 60.0, max_keys=10_000)

    inflight_nonces_lock = threading.Lock()
    inflight_nonces: set[tuple[str, str, str]] = set()

    active_uploads_lock = threading.Lock()
    active_uploads_state = {"global": 0}
    active_uploads_by_wallet: dict[str, int] = {}
    active_uploads_by_ip: dict[str, int] = {}

    ineligible_lock = threading.Lock()
    ineligible_cache: OrderedDict[str, tuple[float, str]] = OrderedDict()

    def _invalidate_ineligible_owners(known_owners: set[str]) -> None:
        if not known_owners:
            return
        with ineligible_lock:
            for owner_addr in known_owners:
                ineligible_cache.pop(owner_addr, None)

    active_downloads_lock = threading.Lock()
    active_downloads_by_ip: dict[str, int] = {}

    health_lock = threading.Lock()
    health_state = {
        "mono": 0.0,
        "rpc_ok": False,
        "kubo_ok": False,
        "in_progress": False,
        "event": threading.Event(),
    }
    health_state["event"].set()

    upload_limiter = UploadRateLimiter(
        max_uploads_per_hour=max_uploads_per_hour,
        max_bytes_per_hour=max_upload_bytes_per_hour,
        max_uploads_per_ip_per_hour=max_uploads_per_ip_per_hour,
        max_bytes_per_ip_per_hour=max_upload_bytes_per_ip_per_hour,
        max_global_bytes_per_hour=max_global_upload_bytes_per_hour,
        max_total_pinned_bytes=max_total_pinned_bytes,
        db_path=effective_db,
        kubo_adapter=kubo_adapter,
    )
    catalog_index = PublicMetadataCatalogIndex(
        registry_adapter,
        refresh_ttl_sec=catalog_refresh_sec,
        min_forced_refresh_sec=min_forced_refresh_sec,
        provenance_lookup=upload_limiter.get_upload_provenance_with_verified,
        provenance_backfill=upload_limiter.backfill_upload_provenance,
        sha_provenance_lookup=upload_limiter.get_upload_provenance_by_sha,
        erased_sha_lookup=upload_limiter.get_erased_sha_owner,
        refresh_wait_timeout_sec=catalog_wait_timeout_sec,
        on_owners_updated=_invalidate_ineligible_owners,
        kubo_adapter=kubo_adapter,
    )
    upload_limiter.set_first_registrant_lookup(catalog_index.get_first_registrant_info)
    upload_limiter.set_sha_revoked_lookup(catalog_index.is_revoked_sha)
    metrics_lock = threading.Lock()
    metrics = {
        "rpcConnected": True,
        "kuboConnected": True,
        "chainId": int(chain_id),
        "registryAddress": registry_address,
        "requestsAllowed": 0,
        "requestsDenied": 0,
        "uploadsAllowed": 0,
        "gdprErasuresTotal": 0,
        "gdprUnpinnedCidsTotal": 0,
        "lastErasureBlock": 0,
    }

    def _get_cached_health() -> tuple[bool, bool]:
        if eff_health_cache_ttl <= 0.0:
            rpc_ok = bool(registry_adapter.is_connected())
            kubo_ok = bool(kubo_adapter.health_check())
            with metrics_lock:
                metrics["rpcConnected"] = rpc_ok
                metrics["kuboConnected"] = kubo_ok
            return rpc_ok, kubo_ok
        now_m = time.monotonic()
        with health_lock:
            if health_state["mono"] > 0.0 and (now_m - health_state["mono"]) < eff_health_cache_ttl:
                return bool(health_state["rpc_ok"]), bool(health_state["kubo_ok"])
            if health_state["in_progress"]:
                wait_ev = health_state["event"]
                leader = False
            else:
                health_state["in_progress"] = True
                wait_ev = threading.Event()
                health_state["event"] = wait_ev
                leader = True
        if not leader:
            signaled = wait_ev.wait(timeout=eff_health_wait_timeout)
            with health_lock:
                if not signaled and (
                    health_state["mono"] == 0.0
                    or (time.monotonic() - health_state["mono"]) >= eff_health_cache_ttl
                ):
                    return False, False
                return bool(health_state["rpc_ok"]), bool(health_state["kubo_ok"])
        rpc_ok = False
        kubo_ok = False
        try:
            rpc_ok = bool(registry_adapter.is_connected())
        except Exception:
            rpc_ok = False
        try:
            kubo_ok = bool(kubo_adapter.health_check())
        except Exception:
            kubo_ok = False
        with health_lock:
            health_state["rpc_ok"] = rpc_ok
            health_state["kubo_ok"] = kubo_ok
            health_state["mono"] = time.monotonic()
            health_state["in_progress"] = False
            wait_ev.set()
        with metrics_lock:
            metrics["rpcConnected"] = rpc_ok
            metrics["kuboConnected"] = kubo_ok
        return rpc_ok, kubo_ok

    def _check_upload_eligibility(signer_addr: str, client_ip: str = "unknown") -> tuple[bool, int, str]:
        if eff_policy == "open-dev":
            return True, 200, "open_dev"
        addr_l = str(signer_addr).strip().lower()
        if addr_l in allowlist_set:
            return True, 200, "allowlist"
        if eff_policy == "allowlist":
            return False, 403, "Signer address is not in gateway upload allowlist."
        # onchain-eligible: allowlist (above), existing dataset owner (0 RPC on warm cache), or bounded RPC check
        if catalog_index.is_known_dataset_owner(addr_l):
            with ineligible_lock:
                ineligible_cache.pop(addr_l, None)
            return True, 200, "dataset_owner"

        # Enforce per-IP ineligible burst ceiling BEFORE hitting negative cache / on-chain RPCs
        if ineligible_ip_limiter.is_exceeded(client_ip):
            return False, 429, "Too many ineligible upload attempts from this IP; retry shortly."

        now_m = time.monotonic()
        with ineligible_lock:
            cached = ineligible_cache.get(addr_l)
            if cached is not None:
                if (now_m - cached[0]) < eff_ineligible_ttl:
                    ineligible_cache.move_to_end(addr_l)
                    ineligible_ip_limiter.record(client_ip)
                    return False, 403, cached[1]
                ineligible_cache.pop(addr_l, None)

        checker_detailed = getattr(registry_adapter, "check_uploader_eligibility_with_status", None)
        checker = getattr(registry_adapter, "check_uploader_eligibility", None)
        had_rpc_error = False
        if callable(checker_detailed):
            try:
                ok_el, reason_el, had_rpc_error = checker_detailed(
                    signer_addr, min_wei=min_upload_wei, min_geno=min_upload_geno
                )
            except Exception as exc:
                _log_gateway_error("On-chain upload eligibility RPC check failed", exc)
                return False, 502, "Upstream RPC unavailable during upload eligibility check."
        elif callable(checker):
            try:
                ok_el, reason_el = checker(signer_addr, min_wei=min_upload_wei, min_geno=min_upload_geno)
            except Exception as exc:
                _log_gateway_error("On-chain upload eligibility RPC check failed", exc)
                return False, 502, "Upstream RPC unavailable during upload eligibility check."
        else:
            ok_el = False
            reason_el = "Signer does not satisfy on-chain upload eligibility (existing dataset owner, allowlist, approved lab, or minimum balance required)."

        if ok_el:
            with ineligible_lock:
                ineligible_cache.pop(addr_l, None)
            return True, 200, reason_el

        if had_rpc_error:
            return False, 502, "Upstream RPC unavailable during upload eligibility check."

        ineligible_ip_limiter.record(client_ip)
        # ONLY negative-cache clean ineligible outcomes (0 RPC exceptions) so transient RPC faults never poison cache
        with ineligible_lock:
            if len(ineligible_cache) >= DEFAULT_INELIGIBLE_CACHE_MAX_ENTRIES:
                ineligible_cache.popitem(last=False)
            ineligible_cache[addr_l] = (time.monotonic(), reason_el)
            ineligible_cache.move_to_end(addr_l)
        return False, 403, reason_el

    class _GatewayHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _resolve_client_ip(self) -> str:
            peer_ip = self.client_address[0] if getattr(self, "client_address", None) else "unknown"
            return resolve_client_ip(peer_ip, getattr(self, "headers", None), trusted_networks)

        def handle_one_request(self):
            """Enforce per-recv monotonic total header-read deadline before switching socket to 30s body timeout."""
            sock = getattr(self, "connection", None)
            if isinstance(self.rfile, _DeadlineRFile):
                deadline_rfile = self.rfile
                deadline_rfile.bytes_read = 0
                deadline_rfile.set_deadline(time.monotonic() + eff_header_deadline)
            else:
                deadline_rfile = _DeadlineRFile(self.rfile, sock, time.monotonic() + eff_header_deadline)
                self.rfile = deadline_rfile
            try:
                self.raw_requestline = self.rfile.readline(65537)
                if len(self.raw_requestline) > 65536:
                    self.requestline = ""
                    self.request_version = ""
                    self.command = ""
                    self.send_error(http.client.REQUEST_URI_TOO_LONG)
                    return
                if not self.raw_requestline:
                    self.close_connection = True
                    return
                if not self.parse_request():
                    return
            except (TimeoutError, socket.timeout):
                self.close_connection = True
                if deadline_rfile.bytes_read > 0:
                    try:
                        body = b'{"error":"Request header read deadline exceeded."}'
                        self.wfile.write(
                            b"HTTP/1.1 408 Request Timeout\r\n"
                            b"Content-Type: application/json\r\n"
                            b"X-Content-Type-Options: nosniff\r\n"
                            b"Cache-Control: no-store\r\n"
                            b"Connection: close\r\n"
                            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                            + body
                        )
                        self.wfile.flush()
                    except OSError:
                        pass
                return
            except OSError:
                self.close_connection = True
                return
            finally:
                # Clear header deadline while keeping _DeadlineRFile installed so any body bytes already
                # received alongside headers in _buf are preserved seamlessly for do_POST.
                deadline_rfile.set_deadline(None)

            # Headers parsed cleanly within deadline: restore 30s steady-state socket timeout for body/response
            if sock is not None and hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(30.0)
                except OSError:
                    pass

            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.send_error(http.client.NOT_IMPLEMENTED, f"Unsupported method ({self.command!r})")
                return
            method = getattr(self, mname)
            try:
                method()
                self.wfile.flush()
            except (TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True

        def _resolve_cors_origin(self) -> str:
            if not allowed_cors_origins:
                return ""
            if "*" in allowed_cors_origins:
                return "*"
            req_origin = self.headers.get("Origin", "").strip()
            if req_origin:
                return req_origin if req_origin in allowed_cors_origins else ""
            return allowed_cors_origins[0] if len(allowed_cors_origins) == 1 else ""

        def _send_common_headers(self):
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            resolved_origin = self._resolve_cors_origin()
            if resolved_origin:
                self.send_header("Access-Control-Allow-Origin", resolved_origin)
                if resolved_origin != "*":
                    self.send_header("Vary", "Origin")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, X-GenoChain-Data-Id, X-GenoChain-Address, X-GenoChain-Timestamp, X-GenoChain-Nonce, X-GenoChain-Signature, X-GenoChain-Content-Sha256, X-GenoChain-Filename, X-GenoChain-Domain, X-GenoChain-Uri",
                )
                self.send_header(
                    "Access-Control-Expose-Headers",
                    "X-GenoChain-Verified-DataId, X-GenoChain-Access-Role",
                )
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

        def _drain_bounded_unread_post_body(self, *, active_drain: bool = False) -> bool:
            """
            Drain unread POST request bytes before sending an early-abort JSON rejection (H-09):
            - When active_drain=False (ALL unauthenticated/ineligible 401/403/404/429 rejections):
              perform STRICTLY a 0ms non-blocking kernel buffer drain (<= 64 KiB via sock.settimeout(0.0)
              + sock.recv(4096) until BlockingIOError/b"") so stalled or trickling attackers NEVER
              tie up worker threads, followed by Connection: close + SHUT_WR.
            - When active_drain=True (ONLY after SIWE + upload eligibility succeeded):
              allow a tightly bounded active drain (per-read 50ms, total <= 0.5s, <= 8 MiB).
            Returns True if the fixed-length request body was fully drained, False otherwise.
            """
            unread = getattr(self, "_post_unread_cl", None)
            if unread == 0:
                return True
            sock = getattr(self, "connection", None)
            if not active_drain:
                drained = 0
                if hasattr(self.rfile, "drain_buffered"):
                    drained += int(self.rfile.drain_buffered(UNAUTH_KERNEL_DRAIN_MAX_BYTES))
                if sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"):
                    prev_timeout = None
                    try:
                        prev_timeout = sock.gettimeout()
                        sock.settimeout(0.0)
                        while drained < UNAUTH_KERNEL_DRAIN_MAX_BYTES:
                            try:
                                chunk = sock.recv(min(4096, UNAUTH_KERNEL_DRAIN_MAX_BYTES - drained))
                            except (BlockingIOError, socket.timeout):
                                break
                            if not chunk:
                                break
                            drained += len(chunk)
                    except OSError:
                        pass
                    finally:
                        try:
                            sock.settimeout(prev_timeout)
                        except Exception:
                            pass
                if isinstance(unread, int) and unread >= 0:
                    self._post_unread_cl = max(0, unread - drained)
                    return self._post_unread_cl == 0
                return False

            if not isinstance(unread, int) or unread < 0 or unread > EARLY_ABORT_DRAIN_MAX_BYTES:
                return False
            prev_timeout = None
            has_timeout_api = False
            read_fn = getattr(self.rfile, "read1", self.rfile.read)
            budget_sec = min(EARLY_ABORT_DRAIN_TIMEOUT_SEC, ELIGIBLE_EARLY_ABORT_DRAIN_TIMEOUT_SEC)
            deadline = time.monotonic() + budget_sec
            try:
                if sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"):
                    prev_timeout = sock.gettimeout()
                    has_timeout_api = True
                remaining = unread
                while remaining > 0:
                    time_left = deadline - time.monotonic()
                    if time_left <= 0.0:
                        return False
                    if has_timeout_api:
                        sock.settimeout(min(0.05, max(0.01, time_left)))
                    chunk = read_fn(min(STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        return False
                    remaining -= len(chunk)
                    self._post_unread_cl = remaining
                return True
            except Exception:
                return False
            finally:
                if has_timeout_api and sock is not None:
                    try:
                        sock.settimeout(prev_timeout)
                    except Exception:
                        pass

        def _send_json(
            self,
            status: int,
            payload: dict,
            *,
            send_body: bool = True,
            early_abort_post: bool = False,
        ):
            drained_cleanly = True
            if early_abort_post:
                self.close_connection = True
                drained_cleanly = self._drain_bounded_unread_post_body(
                    active_drain=bool(getattr(self, "_post_eligible_for_active_drain", False))
                )
            body = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                self._send_common_headers()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if early_abort_post or self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(body)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                if not early_abort_post:
                    raise
                return
            if early_abort_post:
                sock = getattr(self, "connection", None)
                if sock is not None and hasattr(sock, "shutdown"):
                    try:
                        sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    # RFC 9112 §9.6 clean half-close + R18-08a Windows loopback stability:
                    # Hand ownership of the already-SHUT_WR socket to BoundedThreadingHTTPServer's
                    # non-blocking _HalfCloseSocketReaper (Nginx lingering_close pattern: <= 128 sockets,
                    # <= 50ms TTL, <= 64 KiB drain) so the worker thread frees in < 0.1ms (zero DoS
                    # blocking) while Windows closesocket() never emits WinError 10053 TCP RST on
                    # in-flight client POST body segments before the client reads our 401/429 JSON.
                    mark_reap = getattr(self.server, "mark_for_half_close_reap", None)
                    reap_scheduled = bool(callable(mark_reap) and mark_reap(sock))
                    if not reap_scheduled and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"):
                        # Overload fallback: strict 0ms non-blocking kernel buffer sweep (NEVER block worker thread)
                        prev_to = None
                        try:
                            prev_to = sock.gettimeout()
                            sock.settimeout(0.0)
                            swept = 0
                            while swept < UNAUTH_KERNEL_DRAIN_MAX_BYTES:
                                try:
                                    chunk = sock.recv(min(4096, UNAUTH_KERNEL_DRAIN_MAX_BYTES - swept))
                                except (BlockingIOError, socket.timeout):
                                    break
                                if not chunk:
                                    break
                                swept += len(chunk)
                        except OSError:
                            pass
                        finally:
                            try:
                                sock.settimeout(prev_to)
                            except Exception:
                                pass

        def _handle_healthz(self, *, send_body: bool):
            rpc_ok, kubo_ok = _get_cached_health()
            healthy = rpc_ok and kubo_ok
            self._send_json(
                200 if healthy else 503,
                {
                    "status": "ok" if healthy else "degraded",
                    "rpcConnected": rpc_ok,
                    "kuboConnected": kubo_ok,
                },
                send_body=send_body,
            )

        def _handle_metrics(self, *, send_body: bool):
            with metrics_lock:
                snap = dict(metrics)
            body = render_gateway_metrics(snap).encode("utf-8")
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def _stream_cid_response(self, cid: str, *, content_type: str, verified_data_id: int | None, access_role: str):
            """Stream Kubo block directly to HTTP client in 64 KiB chunks with per-IP concurrency cap & monotonic deadline."""
            client_ip = self._resolve_client_ip()
            with active_downloads_lock:
                cur_dl = active_downloads_by_ip.get(client_ip, 0)
                if cur_dl >= eff_max_dl_per_ip:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Too many concurrent downloads from this IP; retry shortly."})
                    return
                active_downloads_by_ip[client_ip] = cur_dl + 1

            sock = getattr(self, "connection", None)
            has_timeout_api = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
            prev_timeout = None
            stream_deadline = time.monotonic() + eff_download_stream_deadline

            def _apply_stream_deadline() -> bool:
                rem = stream_deadline - time.monotonic()
                if rem <= 0.0:
                    return False
                if has_timeout_api:
                    try:
                        sock.settimeout(min(30.0, max(0.05, rem)))
                    except OSError:
                        pass
                return True

            def _write_chunk_with_deadline(data_bytes) -> bool:
                if not data_bytes:
                    return True
                if sock is not None and hasattr(sock, "send"):
                    self.wfile.flush()
                    mv = memoryview(data_bytes)
                    written = 0
                    total_len = len(mv)
                    while written < total_len:
                        if not _apply_stream_deadline():
                            return False
                        n_sent = sock.send(mv[written:])
                        if n_sent <= 0:
                            raise BrokenPipeError("Socket closed while streaming response.")
                        written += n_sent
                    return True
                if not _apply_stream_deadline():
                    return False
                self.wfile.write(data_bytes)
                return True

            try:
                if has_timeout_api:
                    try:
                        prev_timeout = sock.gettimeout()
                    except OSError:
                        has_timeout_api = False

                open_stream_fn = getattr(kubo_adapter, "open_cid_stream", None)
                if callable(open_stream_fn):
                    try:
                        kubo_resp = open_stream_fn(cid)
                    except FileNotFoundError:
                        self._send_json(404, {"error": "Requested CID not found in private storage."})
                        return
                    except Exception as exc:
                        _log_gateway_error(f"Upstream Kubo stream fetch failed for CID {cid[:32]}", exc)
                        self._send_json(502, {"error": "Upstream storage unavailable."})
                        return

                    try:
                        raw_cl = kubo_resp.headers.get("Content-Length") if hasattr(kubo_resp, "headers") else None
                        parsed_cl = None
                        if raw_cl and str(raw_cl).strip().isdigit():
                            parsed_cl = int(str(raw_cl).strip())
                            if parsed_cl > MAX_STREAM_BYTES:
                                self._send_json(
                                    413,
                                    {"error": f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes)."},
                                )
                                return

                        first_chunk = kubo_resp.read(STREAM_CHUNK_BYTES)
                        if len(first_chunk) > MAX_STREAM_BYTES:
                            self._send_json(
                                413,
                                {"error": f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes)."},
                            )
                            return

                        with metrics_lock:
                            metrics["requestsAllowed"] += 1
                        self.send_response(200)
                        self._send_common_headers()
                        self.send_header("Content-Type", content_type)
                        if parsed_cl is not None:
                            self.send_header("Content-Length", str(parsed_cl))
                        if verified_data_id is not None:
                            self.send_header("X-GenoChain-Verified-DataId", str(verified_data_id))
                        self.send_header("X-GenoChain-Access-Role", access_role)
                        self.end_headers()

                        sent = 0
                        if first_chunk:
                            if not _write_chunk_with_deadline(first_chunk):
                                self.close_connection = True
                                return
                            sent += len(first_chunk)
                        while True:
                            if not _apply_stream_deadline():
                                self.close_connection = True
                                break
                            chunk = kubo_resp.read(STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            if sent + len(chunk) > MAX_STREAM_BYTES:
                                # Abort connection cleanly on stream cap breach
                                self.close_connection = True
                                break
                            if not _write_chunk_with_deadline(chunk):
                                self.close_connection = True
                                break
                            sent += len(chunk)
                    except (TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        self.close_connection = True
                    finally:
                        try:
                            kubo_resp.close()
                        except Exception:
                            pass
                    return

                # Fallback for simple in-memory test doubles that only implement cat_cid()
                try:
                    content = kubo_adapter.cat_cid(cid)
                except FileNotFoundError:
                    self._send_json(404, {"error": "Requested CID not found in private storage."})
                    return
                except Exception as exc:
                    _log_gateway_error(f"Upstream Kubo cat_cid failed for CID {cid[:32]}", exc)
                    self._send_json(502, {"error": "Upstream storage unavailable."})
                    return

                if len(content) > MAX_STREAM_BYTES:
                    self._send_json(
                        413,
                        {"error": f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes)."},
                    )
                    return

                with metrics_lock:
                    metrics["requestsAllowed"] += 1
                self.send_response(200)
                self._send_common_headers()
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(content)))
                if verified_data_id is not None:
                    self.send_header("X-GenoChain-Verified-DataId", str(verified_data_id))
                self.send_header("X-GenoChain-Access-Role", access_role)
                self.end_headers()
                view = memoryview(content)
                try:
                    for off in range(0, len(content), STREAM_CHUNK_BYTES):
                        if not _write_chunk_with_deadline(view[off : off + STREAM_CHUNK_BYTES]):
                            self.close_connection = True
                            break
                except (TimeoutError, socket.timeout, BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    self.close_connection = True
            finally:
                if has_timeout_api and sock is not None:
                    try:
                        sock.settimeout(prev_timeout)
                    except OSError:
                        pass
                with active_downloads_lock:
                    rem_dl = active_downloads_by_ip.get(client_ip, 1) - 1
                    if rem_dl <= 0:
                        active_downloads_by_ip.pop(client_ip, None)
                    else:
                        active_downloads_by_ip[client_ip] = rem_dl

        def do_OPTIONS(self):
            self.send_response(204)
            self._send_common_headers()
            if self._resolve_cors_origin():
                self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_HEAD(self):
            path_only = self.path.split("?", 1)[0]
            if path_only == "/healthz":
                self._handle_healthz(send_body=False)
                return
            if path_only == "/metrics":
                self._handle_metrics(send_body=False)
                return
            if path_only.startswith("/ipfs/") or path_only.startswith("/v1/ipfs/"):
                self.send_response(405)
                self._send_common_headers()
                self.send_header("Allow", "GET, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(404, {"error": "Not found"}, send_body=False)

        def do_POST(self):
            # Track fixed-length unread request bytes. Unauthenticated/ineligible early aborts use ONLY
            # a 0ms non-blocking kernel drain; active drain is gated behind eligible_ok == True.
            self._post_unread_cl: int | None = None
            self._post_eligible_for_active_drain: bool = False
            _init_cl = self.headers.get_all("Content-Length") or []
            _init_te = self.headers.get_all("Transfer-Encoding") or []
            if len(_init_cl) == 1 and not _init_te:
                _cl_s = _init_cl[0].strip()
                if _cl_s.isascii() and _cl_s.isdigit() and len(_cl_s) <= 12:
                    self._post_unread_cl = int(_cl_s)

            path_only = self.path.split("?", 1)[0]
            if path_only != "/api/v0/upload":
                self._send_json(404, {"error": "Not found"}, early_abort_post=True)
                return

            client_ip = self._resolve_client_ip()
            claimed_addr = self.headers.get("X-GenoChain-Address", "").strip()
            raw_ts = self.headers.get("X-GenoChain-Timestamp", "").strip()
            nonce = self.headers.get("X-GenoChain-Nonce", "").strip()
            sig = self.headers.get("X-GenoChain-Signature", "").strip()
            claimed_sha = self.headers.get("X-GenoChain-Content-Sha256", "").strip()
            filename = sanitize_upload_filename(self.headers.get("X-GenoChain-Filename", "payload.enc"))

            if not (raw_ts.isascii() and raw_ts.isdigit() and len(raw_ts) <= MAX_TS_DIGITS):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    401,
                    {"error": "Missing or non-numeric X-GenoChain-Timestamp."},
                    early_abort_post=True,
                )
                return

            if not sig:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Missing X-GenoChain-Signature."}, early_abort_post=True)
                return

            # R2-H3: Enforce per-IP failed-signature & upload-burst rate limits STRICTLY BEFORE pure-Python ecrecover!
            if bad_auth_ip_limiter.is_exceeded(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    429,
                    {"error": "Too many failed authentication attempts from this IP; retry shortly."},
                    early_abort_post=True,
                )
                return

            if upload_ip_limiter.is_exceeded(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    429,
                    {"error": "Per-IP upload request rate limit exceeded; retry shortly."},
                    early_abort_post=True,
                )
                return

            now_val = int(clock())
            # C-01: Fast format + skew + strictly READ-ONLY replay/capacity pre-checks BEFORE pure-Python ecrecover!
            clean_sha_pre = str(claimed_sha or "").strip().lower()
            if clean_sha_pre.startswith("0x"):
                clean_sha_pre = clean_sha_pre[2:]
            if not SHA256_HEX_RE.match(clean_sha_pre):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    401,
                    {"error": "Invalid or missing X-GenoChain-Content-Sha256 (expected 64 hex chars)."},
                    early_abort_post=True,
                )
                return
            if not claimed_addr or not Web3.is_address(claimed_addr):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid or missing X-GenoChain-Address."}, early_abort_post=True)
                return
            if not nonce or not NONCE_RE.match(nonce):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    401,
                    {"error": "Invalid X-GenoChain-Nonce (must be 16-128 safe chars)."},
                    early_abort_post=True,
                )
                return
            if not SIG_65B_HEX_RE.match(sig):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid EIP-191 upload signature format."}, early_abort_post=True)
                return
            ts_val = int(raw_ts)
            if abs(now_val - ts_val) > MAX_AUTH_SKEW_SEC:
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    401,
                    {"error": f"Timestamp outside allowed +/-{MAX_AUTH_SKEW_SEC}s window (skew={abs(now_val - ts_val)}s)."},
                    early_abort_post=True,
                )
                return
            claimed_l = claimed_addr.lower()
            if nonces.is_used(claimed_l, nonce, now_ts=now_val, namespace="upload"):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Nonce already used (replay rejected)."}, early_abort_post=True)
                return
            up_cap_pre = nonces.check_capacity(claimed_l, now_ts=now_val, namespace="upload")
            if up_cap_pre in ("wallet_saturated", "saturated"):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                err_up_sat = (
                    "Per-wallet upload nonce ceiling reached; retry shortly."
                    if up_cap_pre == "wallet_saturated"
                    else "Upload nonce bucket saturated; retry shortly."
                )
                self._send_json(429, {"error": err_up_sat}, early_abort_post=True)
                return

            claimed_domain = (self.headers.get("X-GenoChain-Domain") or "").strip()
            claimed_uri = (self.headers.get("X-GenoChain-Uri") or "").strip()
            req_host_hdr = (self.headers.get("Host") or "").strip().lower()
            bound_domain_target = eff_expected_siwe_domain or (req_host_hdr if (claimed_domain or claimed_uri) else "")

            ok_sig, sig_reason, recovered_addr, norm_sha = verify_siwe_upload_request(
                chain_id=chain_id,
                registry_address=registry_address,
                content_sha256=claimed_sha,
                claimed_address=claimed_addr,
                timestamp=ts_val,
                nonce=nonce,
                signature=sig,
                nonce_store=nonces,
                now_ts=now_val,
                consume_nonce=False,
                claimed_domain=claimed_domain or None,
                claimed_uri=claimed_uri or None,
                expected_domain=bound_domain_target or None,
                expected_path="/api/v0/upload",
                expected_base_path=eff_gateway_base_path or None,
                require_domain_binding=bool(eff_expected_siwe_domain),
            )
            if not ok_sig or not recovered_addr or not norm_sha:
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": sig_reason}, early_abort_post=True)
                return

            # R2-H1: Atomic in-flight nonce reservation immediately after SIWE verification so two concurrent
            # uploads sharing (addr, nonce) NEVER both enter spooling (released unconditionally in finally).
            nonce_flight_key = ("upload", recovered_addr.lower(), nonce)
            with inflight_nonces_lock:
                if nonce_flight_key in inflight_nonces:
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        401,
                        {"error": "Upload nonce is already in flight (concurrent replay rejected)."},
                        early_abort_post=True,
                    )
                    return
                inflight_nonces.add(nonce_flight_key)

            try:
                self._handle_authenticated_post_upload(
                    client_ip=client_ip,
                    recovered_addr=recovered_addr,
                    norm_sha=norm_sha,
                    nonce=nonce,
                    filename=filename,
                    now_val=now_val,
                )
            finally:
                with inflight_nonces_lock:
                    inflight_nonces.discard(nonce_flight_key)

        def _handle_authenticated_post_upload(
            self,
            *,
            client_ip: str,
            recovered_addr: str,
            norm_sha: str,
            nonce: str,
            filename: str,
            now_val: int,
        ):

            # Per-IP POST /api/v0/upload burst cap (applied after local SIWE check so bad-sig/unauth returns 401)
            if not upload_ip_limiter.allow(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    429,
                    {"error": "Per-IP upload request rate limit exceeded; retry shortly."},
                    early_abort_post=True,
                )
                return

            # C-01: Read-only upload nonce capacity check BEFORE eligibility RPCs & body spooling (TOCTOU guard)
            up_cap_post = nonces.check_capacity(recovered_addr.lower(), now_ts=now_val, namespace="upload")
            if up_cap_post in ("wallet_saturated", "saturated"):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                err_up_sat = (
                    "Per-wallet upload nonce ceiling reached; retry shortly."
                    if up_cap_post == "wallet_saturated"
                    else "Upload nonce bucket saturated; retry shortly."
                )
                self._send_json(429, {"error": err_up_sat}, early_abort_post=True)
                return

            # Anti-Sybil eligibility check BEFORE touching quota, disk spool, or NonceStore
            try:
                eligible_ok, eligible_status, eligible_reason = _check_upload_eligibility(recovered_addr, client_ip)
            except TimeoutError:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    502,
                    {"error": "Catalog refresh timed out during upload eligibility check."},
                    early_abort_post=True,
                )
                return
            if not eligible_ok:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(eligible_status, {"error": eligible_reason}, early_abort_post=True)
                return

            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(400, {"error": "Duplicate Content-Length headers rejected."}, early_abort_post=True)
                return
            raw_cl = cl_headers[0].strip() if cl_headers else ""
            te_headers = self.headers.get_all("Transfer-Encoding") or []
            te_tokens = [
                tok.strip().lower()
                for hdr in te_headers
                for tok in str(hdr).split(",")
                if tok.strip()
            ]
            if te_tokens and te_tokens != ["chunked"]:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    501,
                    {"error": "Unsupported Transfer-Encoding (only 'chunked' is supported)."},
                    early_abort_post=True,
                )
                return
            is_chunked = te_tokens == ["chunked"]

            content_length: int | None = None
            if is_chunked:
                if cl_headers:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        400,
                        {"error": "Conflicting Transfer-Encoding and Content-Length headers."},
                        early_abort_post=True,
                    )
                    return
            else:
                if not (raw_cl.isascii() and raw_cl.isdigit() and len(raw_cl) <= 12):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        411,
                        {"error": "Valid Content-Length or Transfer-Encoding: chunked required for upload."},
                        early_abort_post=True,
                    )
                    return
                content_length = int(raw_cl)
                if content_length <= 0:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(400, {"error": "Upload payload must be non-empty."}, early_abort_post=True)
                    return
                if content_length > MAX_UPLOAD_BYTES:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        413,
                        {"error": f"Upload exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)."},
                        early_abort_post=True,
                    )
                    return

            # R2-H2: Enforce active-upload concurrency caps (per-wallet, per-IP, global) strictly BEFORE
            # touching SQLite quota reservations or body spooling so 1 wallet / 1 IP can NEVER starve
            # worker threads or cause global 503 blackouts (always released in finally).
            wallet_key_l = recovered_addr.lower()
            with active_uploads_lock:
                cur_w_up = active_uploads_by_wallet.get(wallet_key_l, 0)
                cur_ip_up = active_uploads_by_ip.get(client_ip, 0)
                cur_glob_up = active_uploads_state["global"]
                if cur_w_up >= eff_max_up_per_wallet:
                    cap_err = "Too many concurrent uploads for this wallet; retry shortly."
                elif cur_ip_up >= eff_max_up_per_ip:
                    cap_err = "Too many concurrent uploads from this IP; retry shortly."
                elif cur_glob_up >= eff_max_up_global:
                    cap_err = "Server upload concurrency limit reached; retry shortly."
                else:
                    cap_err = ""
                    active_uploads_by_wallet[wallet_key_l] = cur_w_up + 1
                    active_uploads_by_ip[client_ip] = cur_ip_up + 1
                    active_uploads_state["global"] = cur_glob_up + 1
            if cap_err:
                # 0ms non-blocking kernel drain on concurrency-cap 429 so stalled attackers cannot burn active/grace drain!
                self._post_eligible_for_active_drain = False
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": cap_err}, early_abort_post=True)
                return

            # R1-L1: Eligible caller holds a bounded active_uploads slot; allow tightly bounded (<= 0.5s) active drain
            # on subsequent quota-cap rejections (e.g. 4 MiB quota 429) without exposing pre-cap paths to active drain.
            self._post_eligible_for_active_drain = True

            try:
                self._handle_reserved_post_upload(
                    client_ip=client_ip,
                    recovered_addr=recovered_addr,
                    norm_sha=norm_sha,
                    nonce=nonce,
                    filename=filename,
                    now_val=now_val,
                    is_chunked=is_chunked,
                    content_length=content_length,
                )
            finally:
                with active_uploads_lock:
                    active_uploads_state["global"] = max(0, active_uploads_state["global"] - 1)
                    rem_w_up = active_uploads_by_wallet.get(wallet_key_l, 1) - 1
                    if rem_w_up <= 0:
                        active_uploads_by_wallet.pop(wallet_key_l, None)
                    else:
                        active_uploads_by_wallet[wallet_key_l] = rem_w_up
                    rem_ip_up = active_uploads_by_ip.get(client_ip, 1) - 1
                    if rem_ip_up <= 0:
                        active_uploads_by_ip.pop(client_ip, None)
                    else:
                        active_uploads_by_ip[client_ip] = rem_ip_up

        def _handle_reserved_post_upload(
            self,
            *,
            client_ip: str,
            recovered_addr: str,
            norm_sha: str,
            nonce: str,
            filename: str,
            now_val: int,
            is_chunked: bool,
            content_length: int | None,
        ):
            # Atomically reserve upload slot + estimated bytes BEFORE spooling or consuming nonce
            allowed_quota, quota_reason, res_token = upload_limiter.reserve(
                recovered_addr, content_length or 0, now_val, client_ip=client_ip
            )
            if not allowed_quota or not res_token:
                # Eligible over-quota 429 intentionally retains bounded active drain
                # (_post_eligible_for_active_drain == True) so the client reads 429 JSON cleanly without TCP RST.
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": quota_reason}, early_abort_post=True)
                return

            hasher = hashlib.sha256()
            spool = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, dir=spool_dir)
            committed = False
            bytes_spooled = 0
            acquired_inflight_mhs: set[str] = set()
            upload_body_deadline = time.monotonic() + eff_upload_body_deadline
            unpin_fn = getattr(kubo_adapter, "unpin_cid", None)

            def _debit_aborted_spool(charged_bytes: int) -> None:
                nonlocal committed
                if committed or charged_bytes <= 0:
                    return
                try:
                    debit_now = max(now_val, int(clock()))
                    upload_limiter.commit(
                        res_token,
                        int(charged_bytes),
                        debit_now,
                        cid=None,
                        multihash=None,
                        fallback_address=recovered_addr,
                        fallback_client_ip=client_ip,
                    )
                    committed = True
                except Exception:
                    pass

            def _rollback_kubo_block(cid_to_undo: str | None) -> None:
                if not cid_to_undo:
                    return
                if callable(unpin_fn):
                    try:
                        unpin_fn(cid_to_undo)
                    except Exception:
                        pass
                try:
                    upload_limiter.mark_gc_pending()
                except Exception:
                    pass

            def _drain_and_rollback_deferred() -> None:
                try:
                    for d_mh, d_cid in upload_limiter.drain_deferred_rollbacks(res_token):
                        if (not d_mh) or upload_limiter.has_persisted_pin(d_mh) is False:
                            _rollback_kubo_block(d_cid)
                except Exception:
                    pass

            try:
                body_read_started_mono = time.monotonic()
                stall_eof_threshold_sec = min(1.0, eff_upload_idle_timeout * 0.5)
                if is_chunked:
                    actual_len, chunk_err_status, chunk_err_msg = _read_chunked_upload_body(
                        self.rfile,
                        spool,
                        hasher,
                        MAX_UPLOAD_BYTES,
                        on_chunk_quota=lambda chunk_sz: upload_limiter.add_streamed_bytes(
                            res_token, chunk_sz, now_val
                        ),
                        deadline_mono=upload_body_deadline,
                        idle_timeout_sec=eff_upload_idle_timeout,
                        sock=getattr(self, "connection", None),
                    )
                    bytes_spooled = actual_len
                    if chunk_err_status is not None:
                        self._post_eligible_for_active_drain = False
                        if chunk_err_status == 408:
                            self._post_unread_cl = None
                            # R2-H2: ALWAYS debit quota (even at 0 spooled bytes) AND consume upload nonce on 408 timeout!
                            timeout_now = max(now_val, int(clock()))
                            _debit_aborted_spool(max(1, bytes_spooled))
                            try:
                                nonces.consume_checked(recovered_addr, nonce, now_ts=timeout_now, namespace="upload")
                            except Exception:
                                pass
                        else:
                            # R2-H2 second-order: Always debit >= 1 byte + 1 upload slot on ANY post-reservation
                            # body abort (400/413/429), and also burn upload nonce on stall-then-EOF aborts!
                            _debit_aborted_spool(max(1, bytes_spooled))
                            if chunk_err_status == 400 and (time.monotonic() - body_read_started_mono) >= stall_eof_threshold_sec:
                                try:
                                    nonces.consume_checked(
                                        recovered_addr, nonce, now_ts=max(now_val, int(clock())), namespace="upload"
                                    )
                                except Exception:
                                    pass
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(chunk_err_status, {"error": chunk_err_msg}, early_abort_post=True)
                        return
                    ok_final_q, final_q_msg = upload_limiter.verify_streamed_quota(res_token, now_val)
                    if not ok_final_q:
                        self._post_eligible_for_active_drain = False
                        _debit_aborted_spool(max(1, bytes_spooled))
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(429, {"error": final_q_msg}, early_abort_post=True)
                        return
                    content_length = actual_len
                else:
                    assert content_length is not None
                    remaining = content_length
                    sock = getattr(self, "connection", None)
                    has_timeout_api = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
                    has_deadline_api = hasattr(self.rfile, "set_deadline")
                    prev_rfile_deadline = getattr(self.rfile, "_deadline", None) if has_deadline_api else None
                    prev_rfile_idle = getattr(self.rfile, "_max_idle_sec", None) if has_deadline_api else None
                    read1_fn = getattr(self.rfile, "read1", self.rfile.read)
                    prev_timeout = None
                    if has_timeout_api:
                        try:
                            prev_timeout = sock.gettimeout()
                        except OSError:
                            has_timeout_api = False
                    if has_deadline_api:
                        self.rfile.set_deadline(upload_body_deadline, max_idle_sec=eff_upload_idle_timeout)
                    try:
                        while remaining > 0:
                            time_left = upload_body_deadline - time.monotonic()
                            if time_left <= 0.0:
                                self._post_unread_cl = None
                                self._post_eligible_for_active_drain = False
                                timeout_now = max(now_val, int(clock()))
                                _debit_aborted_spool(max(1, bytes_spooled))
                                try:
                                    nonces.consume_checked(recovered_addr, nonce, now_ts=timeout_now, namespace="upload")
                                except Exception:
                                    pass
                                with metrics_lock:
                                    metrics["requestsDenied"] += 1
                                self._send_json(
                                    408,
                                    {"error": "Upload body read deadline exceeded."},
                                    early_abort_post=True,
                                )
                                return
                            if has_timeout_api:
                                try:
                                    sock.settimeout(min(eff_upload_idle_timeout, max(0.02, time_left)))
                                except OSError:
                                    pass
                            try:
                                chunk = read1_fn(min(STREAM_CHUNK_BYTES, remaining))
                            except (TimeoutError, socket.timeout):
                                self._post_unread_cl = None
                                self._post_eligible_for_active_drain = False
                                timeout_now = max(now_val, int(clock()))
                                _debit_aborted_spool(max(1, bytes_spooled))
                                try:
                                    nonces.consume_checked(recovered_addr, nonce, now_ts=timeout_now, namespace="upload")
                                except Exception:
                                    pass
                                with metrics_lock:
                                    metrics["requestsDenied"] += 1
                                self._send_json(
                                    408,
                                    {"error": "Upload body read timed out."},
                                    early_abort_post=True,
                                )
                                return
                            except OSError:
                                self._post_unread_cl = None
                                self._post_eligible_for_active_drain = False
                                _debit_aborted_spool(max(1, bytes_spooled))
                                if (time.monotonic() - body_read_started_mono) >= stall_eof_threshold_sec:
                                    try:
                                        nonces.consume_checked(
                                            recovered_addr, nonce, now_ts=max(now_val, int(clock())), namespace="upload"
                                        )
                                    except Exception:
                                        pass
                                with metrics_lock:
                                    metrics["requestsDenied"] += 1
                                self._send_json(
                                    400,
                                    {"error": "Incomplete upload body (client disconnected early)."},
                                    early_abort_post=True,
                                )
                                return
                            if not chunk:
                                self._post_unread_cl = 0
                                self._post_eligible_for_active_drain = False
                                _debit_aborted_spool(max(1, bytes_spooled))
                                if (time.monotonic() - body_read_started_mono) >= stall_eof_threshold_sec:
                                    try:
                                        nonces.consume_checked(
                                            recovered_addr, nonce, now_ts=max(now_val, int(clock())), namespace="upload"
                                        )
                                    except Exception:
                                        pass
                                with metrics_lock:
                                    metrics["requestsDenied"] += 1
                                self._send_json(
                                    400,
                                    {"error": "Incomplete upload body (client disconnected early)."},
                                    early_abort_post=True,
                                )
                                return
                            hasher.update(chunk)
                            spool.write(chunk)
                            bytes_spooled += len(chunk)
                            remaining -= len(chunk)
                            self._post_unread_cl = remaining
                    finally:
                        if has_deadline_api:
                            self.rfile.set_deadline(prev_rfile_deadline, max_idle_sec=prev_rfile_idle)
                        if has_timeout_api and sock is not None:
                            try:
                                sock.settimeout(prev_timeout)
                            except OSError:
                                pass

                actual_sha = hasher.hexdigest()
                if actual_sha != norm_sha:
                    # H-08: Charge actual spooled bytes AND burn upload nonce on signed SHA-256 mismatch
                    mismatch_now = max(now_val, int(clock()))
                    _debit_aborted_spool(max(1, bytes_spooled))
                    try:
                        nonces.consume_checked(recovered_addr, nonce, now_ts=mismatch_now, namespace="upload")
                    except Exception:
                        pass
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(400, {"error": "Uploaded body SHA-256 does not match signed X-GenoChain-Content-Sha256."})
                    return

                spool.seek(0)
                add_fn = getattr(kubo_adapter, "add_stream", None)
                pin_fn = getattr(kubo_adapter, "pin_cid", None)
                if not callable(add_fn):
                    self._send_json(501, {"error": "Configured Kubo adapter does not support streaming uploads."})
                    return

                # F-03 / L3-01: Pre-compute CIDv1 via only-hash=true FIRST so rejected 403/502 uploads
                # write ZERO unpinned blocks to Kubo's blockstore (with safe fallbacks for test doubles).
                only_hash_mode = False
                staged_unpinned = False
                already_pinned = False
                try:
                    try:
                        pre_res = add_fn(
                            spool, filename, content_length, cid_version=1, pin=False, only_hash=True
                        )
                        only_hash_mode = True
                    except TypeError:
                        spool.seek(0)
                        if callable(pin_fn):
                            try:
                                pre_res = add_fn(spool, filename, content_length, cid_version=1, pin=False)
                                staged_unpinned = True
                            except TypeError:
                                spool.seek(0)
                                pre_res = add_fn(spool, filename, content_length, cid_version=1)
                                already_pinned = True
                        else:
                            pre_res = add_fn(spool, filename, content_length, cid_version=1)
                            already_pinned = True
                except Exception as exc:
                    _log_gateway_error("Upstream Kubo upload failed", exc)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(502, {"error": "Upstream storage upload failed."})
                    return

                pin_res = pre_res
                pin_mh = _try_canonical_multihash(pre_res["cid"])
                canonical_prov: str | None = None
                allowed_owners: set[str] = set()
                if pin_mh or actual_sha:
                    # F-01 + Cross-Codec SHA-256: Single-RPC on-chain provenance check (no 2nd RPC inside commit()).
                    # Transient 502 catalog RPC outages return 502 BEFORE burning upload nonce or byte quota!
                    has_catalog_getter = callable(getattr(registry_adapter, "get_all_datasets", None))
                    onchain_ok = True
                    first_info = None
                    first_sha_info = None
                    sha_revoked = False
                    snapshot_refresh_ok = True
                    snapshot_incomplete_dag = False
                    try:
                        snap_fn = getattr(catalog_index, "get_upload_provenance_snapshot", None)
                        if callable(snap_fn):
                            (
                                first_info,
                                first_sha_info,
                                sha_revoked,
                                snapshot_refresh_ok,
                                snapshot_incomplete_dag,
                            ) = snap_fn(pin_mh, actual_sha, allow_authoritative_refresh=True)
                        else:
                            first_info, first_sha_info, sha_revoked = catalog_index.get_upload_provenance_info(
                                pin_mh, actual_sha, allow_authoritative_refresh=True
                            )
                            snapshot_refresh_ok = catalog_index.last_refresh_succeeded()
                            snapshot_incomplete_dag = catalog_index.has_incomplete_dag_refs()
                    except Exception:
                        onchain_ok = False
                    if (
                        not onchain_ok
                        or (
                            has_catalog_getter
                            and (not snapshot_refresh_ok or snapshot_incomplete_dag)
                        )
                    ):
                        if already_pinned and upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False:
                            _rollback_kubo_block(pre_res["cid"])
                        elif staged_unpinned:
                            try:
                                upload_limiter.mark_gc_pending()
                            except Exception:
                                pass
                        # Preserve caller's SIWE nonce AND byte quota on transient 502 catalog outage
                        # (finally block releases reservation without committing quota).
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(
                            502,
                            {"error": "Unable to verify on-chain upload provenance (catalog RPC unavailable)."},
                        )
                        return

                    # F-01 + Cross-Codec: Atomic per-multihash & per-SHA-256 claim under UploadRateLimiter._lock BEFORE Kubo write!
                    try:
                        claim_ok, claim_status, claim_err, canonical_prov, allowed_owners = (
                            upload_limiter.try_claim_upload_provenance(
                                res_token,
                                pin_mh or "",
                                recovered_addr,
                                first_info=first_info,
                                content_sha256=actual_sha,
                                first_sha_info=first_sha_info,
                                sha_revoked=sha_revoked,
                                now_ts=now_val,
                            )
                        )
                    except Exception as exc:
                        _log_gateway_error("Gateway provenance claim failed", exc)
                        if staged_unpinned:
                            try:
                                upload_limiter.mark_gc_pending()
                            except Exception:
                                pass
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(502, {"error": "Gateway provenance verification failed."})
                        return
                    if not claim_ok:
                        if staged_unpinned:
                            try:
                                upload_limiter.mark_gc_pending()
                            except Exception:
                                pass
                        # R2-H1: Always debit spooled bytes & upload count on ANY provenance rejection (403, 503 rollback contention, etc.)
                        _debit_aborted_spool(max(1, bytes_spooled))
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(claim_status, {"error": claim_err})
                        return

                # Consume isolated 'upload' nonce strictly AFTER eligibility, quota, SHA-256, catalog RPC
                # & provenance claim succeed (so 502 outages NEVER burn the caller's upload nonce!)
                consume_status = nonces.consume_checked(
                    recovered_addr, nonce, now_ts=now_val, namespace="upload"
                )
                if consume_status in ("saturated", "wallet_saturated"):
                    try:
                        if (
                            already_pinned
                            and upload_limiter.acquire_rollback_eligibility(res_token, pin_mh)
                            and upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False
                        ):
                            _rollback_kubo_block(pre_res["cid"])
                    finally:
                        # R2-H1: Debit spooled bytes & upload slot BEFORE releasing reservation (never refund post-spool!)
                        _debit_aborted_spool(max(1, bytes_spooled))
                        _drain_and_rollback_deferred()
                        upload_limiter.release_rollback_guard(res_token)
                        if not committed:
                            upload_limiter.release(res_token)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    err_sat = (
                        "Per-wallet upload nonce ceiling reached; retry shortly."
                        if consume_status == "wallet_saturated"
                        else "Upload nonce bucket saturated; retry shortly."
                    )
                    self._send_json(429, {"error": err_sat})
                    return
                if consume_status != "ok":
                    try:
                        if (
                            already_pinned
                            and upload_limiter.acquire_rollback_eligibility(res_token, pin_mh)
                            and upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False
                        ):
                            _rollback_kubo_block(pre_res["cid"])
                    finally:
                        # R2-H1: Debit spooled bytes & upload slot BEFORE releasing reservation (blocks spool-then-replay refund bypass!)
                        _debit_aborted_spool(max(1, bytes_spooled))
                        _drain_and_rollback_deferred()
                        upload_limiter.release_rollback_guard(res_token)
                        if not committed:
                            upload_limiter.release(res_token)
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(401, {"error": "Nonce already used (replay rejected)."})
                    return

                # Write & pin to Kubo strictly AFTER on-chain provenance, atomic claim & nonce consumption succeed!
                # SW-V8-S2-L01 / BOOST-V8-S2-L01: Acquire in-flight private MH guard BEFORE Kubo pin so no
                # concurrent unauthenticated GET or catalog refresh can re-expose pin_mh prior to SQLite commit!
                if pin_mh and pin_mh not in acquired_inflight_mhs:
                    acquired_inflight_mhs |= catalog_index.acquire_inflight_private_mhs((pin_mh,))
                wrote_or_pinned = already_pinned or staged_unpinned
                if only_hash_mode:
                    try:
                        spool.seek(0)
                        pin_res = add_fn(spool, filename, content_length, cid_version=1, pin=True)
                        wrote_or_pinned = True
                    except Exception as exc:
                        _log_gateway_error("Upstream Kubo pin failed (only-hash mode)", exc)
                        _drain_and_rollback_deferred()
                        upload_limiter.release_rollback_guard(res_token)
                        upload_limiter.release(res_token)
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(502, {"error": "Upstream storage pin failed."})
                        return
                    if pin_mh and _try_canonical_multihash(pin_res.get("cid")) != pin_mh:
                        actual_mh = _try_canonical_multihash(pin_res.get("cid"))
                        if upload_limiter.has_persisted_provenance_or_pin(actual_mh) is False:
                            _rollback_kubo_block(pin_res.get("cid"))
                        _drain_and_rollback_deferred()
                        upload_limiter.release_rollback_guard(res_token)
                        upload_limiter.release(res_token)
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(502, {"error": "Kubo CID mismatch between only-hash precheck and pin."})
                        return
                elif staged_unpinned and callable(pin_fn):
                    try:
                        pin_fn(pre_res["cid"])
                    except Exception:
                        try:
                            spool.seek(0)
                            pin_res = add_fn(spool, filename, content_length, cid_version=1, pin=True)
                        except Exception as exc:
                            _log_gateway_error("Upstream Kubo pin failed (staged mode)", exc)
                            try:
                                if (not pin_mh) or upload_limiter.acquire_rollback_eligibility(res_token, pin_mh):
                                    if (not pin_mh) or upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False:
                                        _rollback_kubo_block(pre_res["cid"])
                                else:
                                    try:
                                        upload_limiter.mark_gc_pending()
                                    except Exception:
                                        pass
                            finally:
                                _drain_and_rollback_deferred()
                                upload_limiter.release_rollback_guard(res_token)
                                upload_limiter.release(res_token)
                            self._send_json(502, {"error": "Upstream storage pin failed."})
                            return

                # V4-S2-M1 / V5-S2-M1 / Wave 7 / SW-V8-S2-L01: Evict any short-TTL absent-CID cache entry immediately once
                # Kubo pins pin_res["cid"] WITHOUT resetting _last_refresh_mono prior to commit (in-flight guard blocks
                # unauthenticated leaks until commit completes), then resolve UnixFS DAG-PB child leaf multihashes right
                # after pinning so > 256 KiB leaf blocks receive uploader provenance atomically inside commit(). For codec
                # == 0x70 (DAG-PB) roots, retry once, log redacted error, rollback & fail closed 502 on failure.
                if pin_mh:
                    catalog_index.invalidate_dag_refs_cache(pin_mh, reset_refresh_ttl=False)
                upload_child_mhs: set[str] = set()
                if pin_res.get("cid") and pin_mh:
                    list_refs_fn = getattr(kubo_adapter, "list_dag_refs", None)
                    if callable(list_refs_fn):
                        parsed_pin = _try_cid_mh_and_codec(pin_res["cid"])
                        is_dag_pb = parsed_pin is not None and parsed_pin[1] == 0x70
                        refs_list = None
                        refs_err = None
                        for _attempt in range(2 if is_dag_pb else 1):
                            try:
                                refs_list = list_refs_fn(pin_res["cid"])
                                refs_err = None
                                if refs_list is not None:
                                    break
                            except Exception as exc:
                                refs_err = exc
                        if is_dag_pb and (refs_err is not None or refs_list is None):
                            _log_gateway_error(
                                "Upstream Kubo DAG-PB refs lookup failed during upload",
                                refs_err or "list_dag_refs returned None",
                            )
                            try:
                                safe_to_rollback = upload_limiter.acquire_rollback_eligibility(res_token, pin_mh)
                                if wrote_or_pinned and safe_to_rollback:
                                    if (not pin_mh) or upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False:
                                        _rollback_kubo_block(pin_res["cid"])
                            finally:
                                _drain_and_rollback_deferred()
                                upload_limiter.release_rollback_guard(res_token)
                            with metrics_lock:
                                metrics["requestsDenied"] += 1
                            self._send_json(502, {"error": "Upstream storage DAG-PB refs verification failed."})
                            return
                        if refs_list:
                            for rc in refs_list:
                                cmh = _try_canonical_multihash(rc)
                                if cmh and cmh != pin_mh:
                                    upload_child_mhs.add(cmh)
                        if upload_child_mhs:
                            # SW-V7-S2-M01 + SW-V8-S2-L01 / BOOST-V8-S2-L01: Hold in-flight private MH guard across
                            # all newly pinned child leaves & evict from _public_metadata_mhs WITHOUT resetting
                            # _last_refresh_mono until AFTER SQLite commit() persists provenance!
                            new_child_mhs = upload_child_mhs - acquired_inflight_mhs
                            if new_child_mhs:
                                acquired_inflight_mhs |= catalog_index.acquire_inflight_private_mhs(new_child_mhs)
                            catalog_index.invalidate_dag_refs_cache(
                                pin_mh,
                                child_mhs=upload_child_mhs,
                                reset_refresh_ttl=False,
                            )

                # Atomic SQLite commit reusing verified on-chain provenance (0 extra RPC calls).
                # L-PY-03: Use post-stream commit_now so slow multi-minute uploads do not get premature quota expiry.
                try:
                    commit_now = max(now_val, int(clock()))
                    commit_ok = upload_limiter.commit(
                        res_token,
                        content_length,
                        commit_now,
                        cid=pin_res["cid"],
                        multihash=pin_mh,
                        child_multihashes=upload_child_mhs or None,
                        content_sha256=actual_sha,
                        verified_onchain_provenance=(True, canonical_prov, allowed_owners),
                        fallback_client_ip=client_ip,
                    )
                    committed = True
                except Exception as exc:
                    _log_gateway_error("Gateway provenance commit failed", exc)
                    try:
                        safe_to_rollback = upload_limiter.acquire_rollback_eligibility(res_token, pin_mh)
                        if wrote_or_pinned and safe_to_rollback:
                            if (not pin_mh) or upload_limiter.has_persisted_provenance_or_pin(pin_mh) is False:
                                _rollback_kubo_block(pin_res["cid"])
                    finally:
                        _drain_and_rollback_deferred()
                        upload_limiter.release_rollback_guard(res_token)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(502, {"error": "Gateway provenance commit failed."})
                    return

                if not commit_ok:
                    reject_reason = upload_limiter.pop_commit_reject_reason(res_token)
                    if reject_reason == "gdpr_erased":
                        # Mid-stream GDPR Art. 17 erasure occurred while Kubo was writing: roll back
                        # our newly pinned block cleanly under rollback guard and mark repo/gc pending.
                        try:
                            safe_to_rollback = upload_limiter.acquire_rollback_eligibility(res_token, pin_mh)
                            if wrote_or_pinned and safe_to_rollback:
                                if (not pin_mh) or upload_limiter.has_persisted_pin(pin_mh) is False:
                                    _rollback_kubo_block(pin_res["cid"])
                        finally:
                            _drain_and_rollback_deferred()
                            upload_limiter.release_rollback_guard(res_token)
                        with metrics_lock:
                            metrics["requestsDenied"] += 1
                        self._send_json(
                            403,
                            {
                                "error": "Content SHA-256 was permanently erased under GDPR Art. 17 mid-upload; pin rolled back."
                            },
                        )
                        return
                    # Provenance belongs to another uploader (e.g. cross-process race): do NOT unpin their pin,
                    # simply fail closed 403 and never return 200 without tracking.
                    _drain_and_rollback_deferred()
                    upload_limiter.release_rollback_guard(res_token)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        403,
                        {
                            "error": "CID multihash upload provenance conflict during commit (rejected)."
                        },
                    )
                    return
                if pin_mh or upload_child_mhs:
                    catalog_index.invalidate_dag_refs_cache(pin_mh, child_mhs=upload_child_mhs)
            finally:
                if acquired_inflight_mhs:
                    catalog_index.release_inflight_private_mhs(acquired_inflight_mhs)
                _drain_and_rollback_deferred()
                upload_limiter.release_rollback_guard(res_token)
                if not committed:
                    upload_limiter.release(res_token)
                try:
                    spool.close()
                except Exception:
                    pass

            with metrics_lock:
                metrics["uploadsAllowed"] += 1
            self._send_json(
                200,
                {
                    "cid": pin_res["cid"],
                    "size": int(pin_res["size"]),
                    "sha256": actual_sha,
                    "uploader": recovered_addr,
                },
            )

        def do_GET(self):
            path_only = self.path.split("?", 1)[0]
            if path_only == "/healthz":
                self._handle_healthz(send_body=True)
                return

            if path_only == "/metrics":
                self._handle_metrics(send_body=True)
                return

            prefix = "/ipfs/"
            if path_only.startswith("/v1/ipfs/"):
                prefix = "/v1/ipfs/"
            if not path_only.startswith(prefix):
                self._send_json(404, {"error": "Not found"})
                return

            client_ip = self._resolve_client_ip()
            raw_cid = urllib.parse.unquote(path_only[len(prefix) :])
            try:
                cid = validate_cid(raw_cid)
            except ValueError as err:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(400, {"error": str(err)})
                return

            raw_data_id = self.headers.get("X-GenoChain-Data-Id", "").strip()
            claimed_addr = self.headers.get("X-GenoChain-Address", "").strip()
            raw_ts = self.headers.get("X-GenoChain-Timestamp", "").strip()
            nonce = self.headers.get("X-GenoChain-Nonce", "").strip()
            sig = self.headers.get("X-GenoChain-Signature", "").strip()

            has_any_auth_header = bool(raw_data_id or claimed_addr or raw_ts or nonce or sig)
            if not has_any_auth_header:
                # H-07: Per-IP GET limiter applies ONLY to unauthenticated GET traffic
                if not unauth_get_ip_limiter.allow(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Unauthenticated download rate limit exceeded; retry shortly."})
                    return
                try:
                    is_public_meta = catalog_index.is_public_active_metadata_cid(cid)
                except TimeoutError:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(502, {"error": "Catalog refresh timed out while verifying public metadata CID."})
                    return
                if is_public_meta:
                    self._stream_cid_response(
                        cid,
                        content_type="application/json",
                        verified_data_id=None,
                        access_role="public_metadata",
                    )
                    return

            if (
                not (raw_data_id.isascii() and raw_data_id.isdigit() and len(raw_data_id) <= MAX_DATA_ID_DIGITS)
                or not (raw_ts.isascii() and raw_ts.isdigit() and len(raw_ts) <= MAX_TS_DIGITS)
            ):
                if has_any_auth_header and not unauth_get_ip_limiter.allow(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Unauthenticated download rate limit exceeded; retry shortly."})
                    return
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Missing or non-numeric X-GenoChain-Data-Id / X-GenoChain-Timestamp."})
                return

            data_id = int(raw_data_id)
            if data_id <= 0 or data_id > MAX_UINT256:
                if not unauth_get_ip_limiter.allow(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Unauthenticated download rate limit exceeded; retry shortly."})
                    return
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid X-GenoChain-Data-Id (must be positive uint256)."})
                return

            if not sig:
                if not unauth_get_ip_limiter.allow(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Unauthenticated download rate limit exceeded; retry shortly."})
                    return
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Missing X-GenoChain-Signature."})
                return

            # C-01 / R2-H3 / R2-H4: Enforce per-IP & strictly READ-ONLY per-wallet/nonce guards STRICTLY BEFORE pure-Python ecrecover!
            # Keep decoupled from unauth_get_ip_limiter so an unauth public GET flood + 1 typo/replay
            # behind shared NAT NEVER locks out legitimate signed GETs (preserves H-07 isolation).
            if bad_auth_ip_limiter.is_exceeded(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": "Too many failed authentication attempts from this IP; retry shortly."})
                return

            if denied_get_ip_limiter.is_exceeded(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": "Too many unauthorized download attempts from this IP; retry shortly."})
                return

            if auth_get_ip_limiter.is_exceeded(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": "Per-IP authenticated download rate limit exceeded; retry shortly."})
                return

            if not claimed_addr or not Web3.is_address(claimed_addr):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid or missing X-GenoChain-Address."})
                return

            if not nonce or not NONCE_RE.match(nonce):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid X-GenoChain-Nonce (must be 16-128 safe chars)."})
                return

            if not SIG_65B_HEX_RE.match(sig):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Invalid EIP-191 signature format."})
                return

            now_val = int(clock())
            ts_val = int(raw_ts)
            if abs(now_val - ts_val) > MAX_AUTH_SKEW_SEC:
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(
                    401,
                    {"error": f"Timestamp outside allowed +/-{MAX_AUTH_SKEW_SEC}s window (skew={abs(now_val - ts_val)}s)."},
                )
                return

            # Strictly READ-ONLY per-wallet checks pre-ecrecover (NEVER mutate wallet buckets before signature proves ownership;
            # also does NOT consume shared NAT IP's auth_get_ip_limiter -> preserves H-07 Wallet-B isolation!)
            claimed_l = claimed_addr.lower()
            if auth_get_wallet_limiter.is_exceeded(claimed_l):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": "Per-wallet download rate limit exceeded; retry shortly."})
                return

            if nonces.is_used(claimed_l, nonce, now_ts=now_val, namespace="download"):
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": "Nonce already used (replay rejected)."})
                return

            dl_cap_pre = nonces.check_capacity(claimed_l, now_ts=now_val, namespace="download")
            if dl_cap_pre in ("wallet_saturated", "saturated"):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                err_dl_sat = (
                    "Per-wallet download nonce ceiling reached; retry shortly."
                    if dl_cap_pre == "wallet_saturated"
                    else "Download nonce bucket saturated; retry shortly."
                )
                self._send_json(429, {"error": err_dl_sat})
                return

            claimed_domain = (self.headers.get("X-GenoChain-Domain") or "").strip()
            claimed_uri = (self.headers.get("X-GenoChain-Uri") or "").strip()
            req_host_hdr = (self.headers.get("Host") or "").strip().lower()
            bound_domain_target = eff_expected_siwe_domain or (req_host_hdr if (claimed_domain or claimed_uri) else "")

            # 1. Verify cryptographic SIWE signature & check replay WITHOUT consuming nonce yet
            ok_sig, sig_reason, recovered_addr = verify_siwe_request(
                chain_id=chain_id,
                registry_address=registry_address,
                data_id=data_id,
                cid=cid,
                claimed_address=claimed_addr,
                timestamp=ts_val,
                nonce=nonce,
                signature=sig,
                nonce_store=nonces,
                now_ts=now_val,
                consume_nonce=False,
                claimed_domain=claimed_domain or None,
                claimed_uri=claimed_uri or None,
                expected_domain=bound_domain_target or None,
                expected_path=f"{prefix}{cid}",
                expected_base_path=eff_gateway_base_path or None,
                require_domain_binding=bool(eff_expected_siwe_domain),
            )
            if not ok_sig or not recovered_addr:
                bad_auth_ip_limiter.record(client_ip)
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(401, {"error": sig_reason})
                return

            # R2-H1: Atomic in-flight download nonce reservation (MUST stay AFTER ecrecover; released unconditionally in finally)
            dl_nonce_flight_key = ("download", recovered_addr.lower(), nonce)
            with inflight_nonces_lock:
                if dl_nonce_flight_key in inflight_nonces:
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(401, {"error": "Download nonce is already in flight (concurrent replay rejected)."})
                    return
                inflight_nonces.add(dl_nonce_flight_key)

            try:
                # 2. R2-H4 / H-07: Strictly READ-ONLY per-wallet rate-limit pre-check BEFORE RPCs so throwaway
                #    unauthorized EOAs NEVER insert into auth_get_wallet_limiter._buckets or trigger LRU eviction!
                wallet_l = recovered_addr.lower()
                if auth_get_wallet_limiter.is_exceeded(wallet_l):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Per-wallet download rate limit exceeded; retry shortly."})
                    return

                # 3. R2-H4: Per-IP denied-signed-GET burst cap strictly BEFORE on-chain EVM RPCs!
                if denied_get_ip_limiter.is_exceeded(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Too many unauthorized download attempts from this IP; retry shortly."})
                    return

                # 3b. C-01: Per-IP authenticated-GET cap consumed strictly AFTER valid SIWE sig & BEFORE EVM RPCs!
                if not auth_get_ip_limiter.allow(client_ip):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Per-IP authenticated download rate limit exceeded; retry shortly."})
                    return

                # 3c. C-01: Re-check read-only download nonce capacity BEFORE EVM RPCs (TOCTOU guard)
                dl_cap_post = nonces.check_capacity(wallet_l, now_ts=now_val, namespace="download")
                if dl_cap_post in ("wallet_saturated", "saturated"):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    err_dl_sat = (
                        "Per-wallet download nonce ceiling reached; retry shortly."
                        if dl_cap_post == "wallet_saturated"
                        else "Download nonce bucket saturated; retry shortly."
                    )
                    self._send_json(429, {"error": err_dl_sat})
                    return

                # 4. Enforce on-chain dataset Active status, canonical multihash membership, Upload Provenance / First-Claimant Ownership, and owner/license BEFORE touching NonceStore or auth_get_wallet_limiter
                allowed, status_code, auth_reason = authorize_cid_access(
                    registry_adapter,
                    data_id,
                    cid,
                    recovered_addr,
                    catalog_index=catalog_index,
                    provenance_lookup=upload_limiter.get_upload_provenance_with_verified,
                )
                if not allowed:
                    if status_code in (403, 404):
                        denied_get_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(status_code, {"error": auth_reason})
                    return

                # 5. R2-H4: Record into auth_get_wallet_limiter STRICTLY AFTER authorize_cid_access() succeeds!
                if not auth_get_wallet_limiter.allow(wallet_l):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429, {"error": "Per-wallet download rate limit exceeded; retry shortly."})
                    return

                # 6. Atomically record 'download' nonce ONLY for verified + authorized requests (fail-closed 429 on saturation)
                dl_consume_status = nonces.consume_checked(recovered_addr, nonce, now_ts=now_val, namespace="download")
                if dl_consume_status in ("saturated", "wallet_saturated"):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    err_sat = (
                        "Per-wallet download nonce ceiling reached; retry shortly."
                        if dl_consume_status == "wallet_saturated"
                        else "Download nonce bucket saturated; retry shortly."
                    )
                    self._send_json(429, {"error": err_sat})
                    return
                if dl_consume_status != "ok":
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(401, {"error": "Nonce already used (replay rejected)."})
                    return

                self._stream_cid_response(
                    cid,
                    content_type="application/octet-stream",
                    verified_data_id=data_id,
                    access_role=auth_reason,
                )
            finally:
                with inflight_nonces_lock:
                    inflight_nonces.discard(dl_nonce_flight_key)

    server = BoundedThreadingHTTPServer(
        (host, int(port)),
        _GatewayHandler,
        max_workers=max_workers,
        header_read_deadline_sec=eff_header_deadline,
    )
    server._owns_nonce_store = owns_nonce_store  # type: ignore[attr-defined]
    server.gateway_metrics = metrics  # type: ignore[attr-defined]
    server.gateway_metrics_lock = metrics_lock  # type: ignore[attr-defined]
    server.gateway_catalog_index = catalog_index  # type: ignore[attr-defined]
    server.gateway_nonce_store = nonces  # type: ignore[attr-defined]
    server.gateway_upload_limiter = upload_limiter  # type: ignore[attr-defined]
    server.gateway_auth_get_wallet_limiter = auth_get_wallet_limiter  # type: ignore[attr-defined]
    server.gateway_auth_get_ip_limiter = auth_get_ip_limiter  # type: ignore[attr-defined]
    return server


def connect_rpc_with_retry(
    w3,
    rpc_url: str,
    *,
    retries: int = DEFAULT_RPC_CONNECT_RETRIES,
    initial_backoff_sec: float = DEFAULT_RPC_CONNECT_BACKOFF_SEC,
    sleep_fn=time.sleep,
) -> bool:
    """Bounded startup RPC connection check with exponential backoff and redacted logs (F62, F52)."""
    max_attempts = max(1, int(retries))
    backoff = max(0.0, float(initial_backoff_sec))
    safe_rpc = redact_sensitive_url_text(rpc_url)
    for attempt in range(1, max_attempts + 1):
        try:
            if w3.is_connected():
                return True
        except Exception as exc:
            _log_gateway_error(f"Startup RPC probe attempt {attempt}/{max_attempts} failed ({safe_rpc})", exc)
        if attempt < max_attempts:
            delay = min(4.0, backoff * (2 ** (attempt - 1)))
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
            raise ValueError(f"Invalid --registry-address / REGISTRY_ADDRESS: {raw_reg_override}")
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
            "Mount the target network's contractAddresses.json into the container or set REGISTRY_ADDRESS + EXPECTED_CHAIN_ID."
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


def main():
    import argparse

    parser = argparse.ArgumentParser(description="GenoChain Private IPFS Access-Control & GDPR Gateway")
    parser.add_argument("--host", default=os.getenv("GATEWAY_BIND_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("GATEWAY_PORT", "8090")))
    parser.add_argument("--rpc-url", default=os.getenv("RPC_URL", "http://127.0.0.1:8545"))
    parser.add_argument("--kubo-rpc", default=os.getenv("KUBO_RPC_URL", "http://127.0.0.1:5001"))
    # Fail-closed CORS default: empty string never emits wildcard Access-Control-Allow-Origin: *
    parser.add_argument("--cors-origin", default=os.getenv("CORS_ALLOWED_ORIGIN", ""))
    parser.add_argument("--gdpr-poll-sec", type=float, default=float(os.getenv("GDPR_POLL_SEC", "30")))
    parser.add_argument("--gc-timeout", type=float, default=float(os.getenv("KUBO_GC_TIMEOUT_SEC", "180")))
    parser.add_argument(
        "--state-db",
        default=os.getenv("GATEWAY_STATE_DB", os.path.join(".local", "gateway_state.sqlite")),
        help="Path to persistent SQLite state database for SIWE nonces, upload quotas & GDPR reconciler (default: .local/gateway_state.sqlite)",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_WORKERS", str(DEFAULT_MAX_WORKERS))),
        help=f"Maximum concurrent HTTP worker threads (default: {DEFAULT_MAX_WORKERS})",
    )
    parser.add_argument(
        "--max-uploads-per-hour",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_UPLOADS_PER_HOUR", str(DEFAULT_MAX_UPLOADS_PER_HOUR))),
        help=f"Per-signer hourly upload count cap (default: {DEFAULT_MAX_UPLOADS_PER_HOUR})",
    )
    parser.add_argument(
        "--max-upload-bytes-per-hour",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_UPLOAD_BYTES_PER_HOUR", str(DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR))),
        help=f"Per-signer hourly upload byte cap (default: {DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR})",
    )
    parser.add_argument(
        "--max-uploads-per-ip-per-hour",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_UPLOADS_PER_IP_PER_HOUR", str(DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR))),
        help=f"Per-IP hourly upload count cap blocking multi-EOA Sybil bursts (default: {DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR})",
    )
    parser.add_argument(
        "--max-upload-bytes-per-ip-per-hour",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR", str(DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR))),
        help=f"Per-IP hourly upload byte cap blocking multi-EOA Sybil starvation (default: {DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR})",
    )
    parser.add_argument(
        "--max-global-upload-bytes-per-hour",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR", str(DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR))),
        help=f"Global hourly upload byte budget across all signers (default: {DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR})",
    )
    parser.add_argument(
        "--max-total-pinned-bytes",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_TOTAL_PINNED_BYTES", str(DEFAULT_MAX_TOTAL_PINNED_BYTES))),
        help=f"Global pinned storage byte cap for tracked uploads (default: {DEFAULT_MAX_TOTAL_PINNED_BYTES})",
    )
    parser.add_argument(
        "--upload-policy",
        choices=VALID_UPLOAD_POLICIES,
        default=os.getenv("GATEWAY_UPLOAD_POLICY", DEFAULT_UPLOAD_POLICY),
        help="Upload eligibility policy: onchain-eligible (default), allowlist, or open-dev",
    )
    parser.add_argument(
        "--upload-allowlist",
        default=os.getenv("GATEWAY_UPLOAD_ALLOWLIST", ""),
        help="Optional comma-separated EVM addresses explicitly permitted to upload",
    )
    parser.add_argument(
        "--min-upload-wei",
        type=int,
        default=int(os.getenv("GATEWAY_MIN_UPLOAD_WEI", str(DEFAULT_MIN_UPLOAD_WEI))),
        help=f"Minimum native gas balance (wei) for onchain-eligible uploaders (default: {DEFAULT_MIN_UPLOAD_WEI})",
    )
    parser.add_argument(
        "--min-upload-geno",
        type=int,
        default=int(os.getenv("GATEWAY_MIN_UPLOAD_GENO", str(DEFAULT_MIN_UPLOAD_GENO))),
        help=f"Minimum $GENO balance (wei) for onchain-eligible uploaders (default: {DEFAULT_MIN_UPLOAD_GENO})",
    )
    parser.add_argument(
        "--orphan-pin-ttl-sec",
        type=int,
        default=int(os.getenv("GATEWAY_ORPHAN_PIN_TTL_SEC", str(DEFAULT_ORPHAN_PIN_TTL_SEC))),
        help=f"TTL (seconds) before unanchored uploaded CIDs are automatically unpinned and GC'd (default: {DEFAULT_ORPHAN_PIN_TTL_SEC})",
    )
    parser.add_argument(
        "--trusted-proxy-cidrs",
        default=os.getenv("GATEWAY_TRUSTED_PROXY_CIDRS", ""),
        help="Comma-separated trusted reverse-proxy CIDRs allowed to supply X-Forwarded-For / X-Real-IP (default: empty = ignore proxy headers)",
    )
    parser.add_argument(
        "--unauth-get-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_UNAUTH_GET_RATE_PER_MIN", str(DEFAULT_UNAUTH_GET_RATE_PER_MIN))),
        help=f"Per-IP unauthenticated GET rate limit per minute (default: {DEFAULT_UNAUTH_GET_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--auth-get-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_AUTH_GET_RATE_PER_MIN", str(DEFAULT_AUTH_GET_RATE_PER_MIN))),
        help=f"Per-wallet authenticated GET rate limit per minute (default: {DEFAULT_AUTH_GET_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--auth-get-ip-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_AUTH_GET_IP_RATE_PER_MIN", str(DEFAULT_AUTH_GET_IP_RATE_PER_MIN))),
        help=f"Per-IP authenticated GET rate limit per minute (default: {DEFAULT_AUTH_GET_IP_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--bad-auth-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_BAD_AUTH_RATE_PER_MIN", str(DEFAULT_BAD_AUTH_RATE_PER_MIN))),
        help=f"Per-IP failed SIWE signature rate limit per minute before ecrecover (default: {DEFAULT_BAD_AUTH_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--denied-get-ip-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_DENIED_GET_IP_RATE_PER_MIN", str(DEFAULT_DENIED_GET_IP_RATE_PER_MIN))),
        help=f"Per-IP denied signed GET rate limit per minute before EVM RPCs (default: {DEFAULT_DENIED_GET_IP_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--upload-ip-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_UPLOAD_IP_RATE_PER_MIN", str(DEFAULT_UPLOAD_IP_RATE_PER_MIN))),
        help=f"Per-IP signed POST /api/v0/upload rate limit per minute (default: {DEFAULT_UPLOAD_IP_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--ineligible-ip-rate-per-min",
        type=int,
        default=int(os.getenv("GATEWAY_INELIGIBLE_IP_RATE_PER_MIN", str(DEFAULT_INELIGIBLE_IP_RATE_PER_MIN))),
        help=f"Per-IP ineligible upload burst cap per minute (default: {DEFAULT_INELIGIBLE_IP_RATE_PER_MIN})",
    )
    parser.add_argument(
        "--header-read-deadline-sec",
        type=float,
        default=float(os.getenv("GATEWAY_HEADER_READ_DEADLINE_SEC", str(DEFAULT_HEADER_READ_DEADLINE_SEC))),
        help=f"Total monotonic deadline (s) for reading HTTP request line & headers (default: {DEFAULT_HEADER_READ_DEADLINE_SEC})",
    )
    parser.add_argument(
        "--upload-body-deadline-sec",
        type=float,
        default=float(os.getenv("GATEWAY_UPLOAD_BODY_DEADLINE_SEC", str(DEFAULT_UPLOAD_BODY_DEADLINE_SEC))),
        help=f"Total monotonic deadline (s) for reading POST /api/v0/upload body (default: {DEFAULT_UPLOAD_BODY_DEADLINE_SEC})",
    )
    parser.add_argument(
        "--upload-idle-timeout-sec",
        type=float,
        default=float(os.getenv("GATEWAY_UPLOAD_IDLE_TIMEOUT_SEC", str(DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC))),
        help=f"Per-recv idle / first-byte timeout (s) for POST /api/v0/upload body (default: {DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC})",
    )
    parser.add_argument(
        "--download-stream-deadline-sec",
        type=float,
        default=float(os.getenv("GATEWAY_DOWNLOAD_STREAM_DEADLINE_SEC", str(DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC))),
        help=f"Total monotonic deadline (s) for streaming a GET response (default: {DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC})",
    )
    parser.add_argument(
        "--max-concurrent-downloads-per-ip",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_CONCURRENT_DOWNLOADS_PER_IP", str(DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP))),
        help=f"Maximum concurrent active download streams per client IP (default: {DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP})",
    )
    parser.add_argument(
        "--max-concurrent-uploads-per-wallet",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_CONCURRENT_UPLOADS_PER_WALLET", str(DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET))),
        help=f"Maximum concurrent active uploads per wallet address (default: {DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET})",
    )
    parser.add_argument(
        "--max-concurrent-uploads-per-ip",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_CONCURRENT_UPLOADS_PER_IP", str(DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP))),
        help=f"Maximum concurrent active uploads per client IP (default: {DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP})",
    )
    parser.add_argument(
        "--max-concurrent-uploads-global",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_CONCURRENT_UPLOADS_GLOBAL", "0")),
        help="Maximum concurrent active uploads globally (0 = auto max(4, max_workers // 2))",
    )
    parser.add_argument(
        "--health-cache-ttl-sec",
        type=float,
        default=float(os.getenv("GATEWAY_HEALTH_CACHE_TTL_SEC", str(DEFAULT_HEALTH_CACHE_TTL_SEC))),
        help=f"Cache TTL (s) for /healthz RPC+Kubo probes (default: {DEFAULT_HEALTH_CACHE_TTL_SEC})",
    )
    parser.add_argument(
        "--catalog-wait-timeout-sec",
        type=float,
        default=float(os.getenv("GATEWAY_CATALOG_WAIT_TIMEOUT_SEC", str(DEFAULT_CATALOG_WAIT_TIMEOUT_SEC))),
        help=f"Wait timeout (s) for coalescing onto an in-flight catalog refresh (default: {DEFAULT_CATALOG_WAIT_TIMEOUT_SEC})",
    )
    parser.add_argument(
        "--registry-address",
        default=os.getenv("REGISTRY_ADDRESS", ""),
        help="Optional runtime override for GenomicsRegistry address (defaults to contractAddresses.json)",
    )
    parser.add_argument(
        "--deployed-block",
        default=os.getenv("DEPLOYED_BLOCK", ""),
        help="Optional runtime override for GenomicsRegistry deployedBlock (defaults to contractAddresses.json)",
    )
    parser.add_argument(
        "--expected-chain-id",
        default=os.getenv("EXPECTED_CHAIN_ID", ""),
        help="Optional fail-closed expected EVM chainId (defaults to contractAddresses.json chainId when REGISTRY_ADDRESS is unset)",
    )
    parser.add_argument(
        "--addresses-file",
        default=os.getenv("CONTRACT_ADDRESSES_FILE", ""),
        help="Optional runtime path to contractAddresses.json (defaults to frontend/src/contracts/contractAddresses.json)",
    )
    parser.add_argument(
        "--rpc-connect-retries",
        type=int,
        default=int(os.getenv("GATEWAY_RPC_CONNECT_RETRIES", str(DEFAULT_RPC_CONNECT_RETRIES))),
        help=f"Bounded startup RPC connect retry attempts with backoff (default: {DEFAULT_RPC_CONNECT_RETRIES})",
    )
    parser.add_argument(
        "--rpc-connect-backoff-sec",
        type=float,
        default=float(os.getenv("GATEWAY_RPC_CONNECT_BACKOFF_SEC", str(DEFAULT_RPC_CONNECT_BACKOFF_SEC))),
        help=f"Initial startup RPC retry backoff in seconds (default: {DEFAULT_RPC_CONNECT_BACKOFF_SEC})",
    )
    parser.add_argument(
        "--siwe-domain",
        default=os.getenv("SIWE_DOMAIN", ""),
        help="Optional required SIWE host[:port] domain binding (e.g. ipfs.genochain.org); enforces V2 domain+URI SIWE when set.",
    )
    args = parser.parse_args()

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    contracts_dir = os.path.join(base_dir, "frontend", "src", "contracts")
    addr_file = (
        os.path.abspath(str(args.addresses_file).strip())
        if str(args.addresses_file or "").strip()
        else os.path.join(contracts_dir, "contractAddresses.json")
    )
    abi_file = os.path.join(contracts_dir, "GenomicsRegistryABI.json")

    with open(addr_file, "r", encoding="utf-8") as f:
        addresses = json.load(f)
    with open(abi_file, "r", encoding="utf-8") as f:
        registry_abi = json.load(f)

    w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": DEFAULT_RPC_TIMEOUT_SEC}))
    if not connect_rpc_with_retry(
        w3,
        args.rpc_url,
        retries=args.rpc_connect_retries,
        initial_backoff_sec=args.rpc_connect_backoff_sec,
    ):
        print(f"[!] Cannot connect to EVM RPC at {redact_sensitive_url_text(args.rpc_url)}")
        sys.exit(1)

    try:
        chain_id, registry_address = validate_startup_chain_and_registry(
            w3,
            addresses,
            registry_override=args.registry_address,
            expected_chain_id_override=args.expected_chain_id,
        )
    except ValueError as cfg_err:
        print(f"[!] {redact_sensitive_url_text(cfg_err)}")
        sys.exit(1)

    raw_dep_override = str(args.deployed_block or "").strip()
    start_block = max(
        0,
        int(raw_dep_override) if raw_dep_override.isdigit() else int(addresses.get("deployedBlock", 0) or 0),
    )
    max_initial_lookback_blocks: int | None = None
    allow_genesis_scan = str(os.getenv("GATEWAY_ALLOW_GENESIS_SCAN", "")).strip().lower() in ("1", "true", "yes")
    if chain_id not in (31337, 1337) and start_block == 0 and not allow_genesis_scan:
        try:
            live_tip = int(w3.eth.block_number)
        except Exception:
            live_tip = 0
        if live_tip > DEFAULT_LOG_CHUNK_SIZE * 2:
            bounded_start = max(0, live_tip - DEFAULT_LOG_CHUNK_SIZE)
            print(
                f"[WARN] DEPLOYED_BLOCK / contractAddresses.json deployedBlock is 0 on non-local chainId={chain_id} "
                f"(tip={live_tip}). Bounding initial GDPR log lookback to block {bounded_start} "
                f"({DEFAULT_LOG_CHUNK_SIZE} blocks) to prevent genesis scan livelock. "
                "Set DEPLOYED_BLOCK=<exact_deploy_block> in production!"
            )
            start_block = bounded_start
        max_initial_lookback_blocks = DEFAULT_LOG_CHUNK_SIZE

    reg_adapter = Web3RegistryAdapter(w3, registry_address, registry_abi)
    kubo_adapter = KuboHttpAdapter(
        args.kubo_rpc,
        stream_timeout_sec=max(float(args.upload_body_deadline_sec), float(args.download_stream_deadline_sec)),
        gc_timeout_sec=args.gc_timeout,
    )

    state_db_path = args.state_db
    spool_dir = prepare_upload_spool_dir(state_db_path)
    nonce_store = NonceStore(db_path=state_db_path)
    server = create_gateway_server(
        host=args.host,
        port=args.port,
        chain_id=chain_id,
        registry_address=registry_address,
        registry_adapter=reg_adapter,
        kubo_adapter=kubo_adapter,
        nonce_store=nonce_store,
        cors_origin=args.cors_origin,
        max_workers=args.max_workers,
        spool_dir=spool_dir,
        state_db_path=state_db_path,
        max_uploads_per_hour=args.max_uploads_per_hour,
        max_upload_bytes_per_hour=args.max_upload_bytes_per_hour,
        max_uploads_per_ip_per_hour=args.max_uploads_per_ip_per_hour,
        max_upload_bytes_per_ip_per_hour=args.max_upload_bytes_per_ip_per_hour,
        max_global_upload_bytes_per_hour=args.max_global_upload_bytes_per_hour,
        max_total_pinned_bytes=args.max_total_pinned_bytes,
        upload_policy=args.upload_policy,
        upload_allowlist=args.upload_allowlist,
        min_upload_wei=args.min_upload_wei,
        min_upload_geno=args.min_upload_geno,
        trusted_proxy_cidrs=args.trusted_proxy_cidrs,
        unauth_get_rate_per_min=args.unauth_get_rate_per_min,
        auth_get_rate_per_min=args.auth_get_rate_per_min,
        auth_get_ip_rate_per_min=args.auth_get_ip_rate_per_min,
        bad_auth_rate_per_min=args.bad_auth_rate_per_min,
        denied_get_ip_rate_per_min=args.denied_get_ip_rate_per_min,
        upload_ip_rate_per_min=args.upload_ip_rate_per_min,
        ineligible_ip_rate_per_min=args.ineligible_ip_rate_per_min,
        header_read_deadline_sec=args.header_read_deadline_sec,
        upload_body_deadline_sec=args.upload_body_deadline_sec,
        upload_idle_timeout_sec=args.upload_idle_timeout_sec,
        download_stream_deadline_sec=args.download_stream_deadline_sec,
        max_concurrent_downloads_per_ip=args.max_concurrent_downloads_per_ip,
        max_concurrent_uploads_per_wallet=args.max_concurrent_uploads_per_wallet,
        max_concurrent_uploads_per_ip=args.max_concurrent_uploads_per_ip,
        max_concurrent_uploads_global=(
            args.max_concurrent_uploads_global if args.max_concurrent_uploads_global > 0 else None
        ),
        health_cache_ttl_sec=args.health_cache_ttl_sec,
        catalog_wait_timeout_sec=args.catalog_wait_timeout_sec,
        expected_siwe_domain=args.siwe_domain,
    )
    # REV-01 startup backfill: seed upload_provenance from already-anchored on-chain datasets
    try:
        server.gateway_catalog_index.refresh_now()
    except Exception:
        pass
    reconciler = GdprErasureReconciler(
        reg_adapter,
        kubo_adapter,
        start_block=start_block,
        db_path=state_db_path,
        orphan_pin_ttl_sec=args.orphan_pin_ttl_sec,
        catalog_index=server.gateway_catalog_index,
        upload_limiter=server.gateway_upload_limiter,
        max_initial_lookback_blocks=max_initial_lookback_blocks,
    )
    stop_event = threading.Event()
    shutdown_requested = False

    def _gdpr_loop():
        while not stop_event.is_set():
            try:
                rpc_ok = bool(reg_adapter.is_connected())
                kubo_ok = bool(kubo_adapter.health_check())
                res = reconciler.reconcile_once()
                if res.get("revokedProcessed") or res.get("statusEventsCount"):
                    server.gateway_catalog_index.invalidate()
                if res.get("unpinnedCids") or res.get("orphanUnpinnedCids") or res.get("gcRan"):
                    server.gateway_upload_limiter.invalidate_repo_stat_cache()
                with server.gateway_metrics_lock:
                    server.gateway_metrics["rpcConnected"] = rpc_ok
                    server.gateway_metrics["kuboConnected"] = kubo_ok
                    server.gateway_metrics["gdprErasuresTotal"] = reconciler.erasures_total
                    server.gateway_metrics["gdprUnpinnedCidsTotal"] = reconciler.unpinned_cids_total
                    server.gateway_metrics["lastErasureBlock"] = res["scannedToBlock"]
            except Exception as exc:
                with server.gateway_metrics_lock:
                    server.gateway_metrics["rpcConnected"] = bool(reg_adapter.is_connected())
                    server.gateway_metrics["kuboConnected"] = bool(kubo_adapter.health_check())
                print(f"[WARN] GDPR erasure reconciler error: {redact_sensitive_url_text(exc)}")
            stop_event.wait(max(5.0, float(args.gdpr_poll_sec)))

    gdpr_thread = threading.Thread(target=_gdpr_loop, daemon=True)
    gdpr_thread.start()

    # Strictly async-signal-safe shutdown: signal handler ONLY flips a flag; watcher thread calls server.shutdown()
    def _handle_shutdown(_signum, _frame):
        nonlocal shutdown_requested
        shutdown_requested = True

    def _shutdown_watcher():
        while not stop_event.is_set():
            if shutdown_requested:
                stop_event.set()
                server.shutdown()
                return
            time.sleep(0.05)

    watcher_thread = threading.Thread(target=_shutdown_watcher, daemon=True)
    watcher_thread.start()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig_val = getattr(signal, sig_name, None)
        if sig_val is not None:
            try:
                signal.signal(sig_val, _handle_shutdown)
            except (ValueError, OSError, AttributeError):
                pass

    print(
        f"[OK] GenoChain Private IPFS Gateway listening on http://{args.host}:{args.port} "
        f"(chainId={chain_id}, registry={registry_address}, kubo={redact_sensitive_url_text(args.kubo_rpc)}, "
        f"stateDb={state_db_path}, uploadPolicy={args.upload_policy})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down GenoChain Private IPFS Gateway...")
    finally:
        stop_event.set()
        server.shutdown()
        server.server_close()
        reconciler.close()
        server.gateway_upload_limiter.close()
        nonce_store.close()


if __name__ == "__main__":
    main()