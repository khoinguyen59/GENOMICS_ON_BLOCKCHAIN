"""GenoChain gateway — Shared constants, secret redaction, and RPC error classification.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import re
import sys


CID_V0_RE = re.compile(r"^Qm[1-9A-HJ-NP-Za-km-z]{44}\Z")
# F63: Strict CIDv1 parity with GenomicNFT.sol (lowercase multibase 'b' & codecs {0x55 raw, 0x70 dag-pb, 0x71 dag-cbor})
CID_V1_RE = re.compile(r"^b[a-z2-7]{32,128}\Z")
ALLOWED_CID_V1_CODECS = frozenset({0x55, 0x70, 0x71})
# GW-03: Strict ERC-4361 ABNF alphanumeric nonce (16-128 chars; zero punctuation delimiters)
NONCE_RE = re.compile(r"^[A-Za-z0-9]{16,128}\Z")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
SIG_65B_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{130}\Z")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\Z")
CHUNK_HEX_RE = re.compile(r"^[0-9A-Fa-f]{1,16}\Z")

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

MAX_UINT256 = (1 << 256) - 1
MAX_DATA_ID_DIGITS = 78
MAX_TS_DIGITS = 15
MAX_AUTH_SKEW_SEC = 180
DEFAULT_NONCE_TTL_SEC = 2 * MAX_AUTH_SKEW_SEC + 60  # 420s (strictly > 2 * 180s skew window; GW-02 lowered TTL)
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
DEFAULT_MAX_NONCES_PER_SUBNET = 5000
DEFAULT_UPLOAD_MAX_NONCES_PER_SUBNET = 2500
DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC = 4096
DEFAULT_SLOW_READ_GRACE_SEC = 5.0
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
DEFAULT_MAX_COMMIT_HOLD_SEC = 7200                                  # 2 hour finite ceiling for committed-but-unrevealed mint holds (IPFS-06)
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
