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
   - Private rawCid, summaryCid, and all other CIDs require valid EIP-4361 SIWE
     headers + live on-chain owner or hasActiveAccess(dataId, signer) proof.
3. SIWE-Authenticated Donor Upload Route (POST /api/v0/upload):
   - Verifies EIP-4361 SIWE upload signature bound to (domain, uri, chainId,
     registry, contentSha256, address, timestamp, nonce), streams the
     bounded payload (<= 525 MiB GNC2-framed / 500 MiB plaintext) in 64 KiB
     chunks while verifying SHA-256, and pins directly to private Kubo
     /api/v0/add?pin=true&cid-version=1.
4. Persistent SQLite Replay & GDPR State (--state-db, WAL mode):
   - DEFAULT_NONCE_TTL_SEC = 2 * MAX_AUTH_SKEW_SEC + 60 (420s, MAX_AUTH_SKEW_SEC = 180s)
     with strict '<' expiry comparison (eliminating 1-second boundary replays).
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
Wave 10 RC4: this file is now a thin, stable facade. The implementation lives in the
`deploy/genochain_gateway/` package; every original top-level name (constants, helpers, classes,
and the stdlib/web3 imports below) is re-exported here so `import ipfs_access_gateway as gw`,
`import deploy.ipfs_access_gateway as gw`, the Docker ENTRYPOINT, and the CLI keep working unchanged.
"""

# Original module-level imports, re-exported verbatim (callers may use gw.time, gw.sqlite3, gw.Web3, ...).
import os  # noqa: F401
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
import importlib as _importlib

_PKG = (__package__ + ".genochain_gateway") if __package__ else "genochain_gateway"
_EXPORTS = {
    "_common": (
        "CID_V0_RE", "CID_V1_RE", "ALLOWED_CID_V1_CODECS", "NONCE_RE", "SHA256_HEX_RE", "SIG_65B_HEX_RE",
        "SAFE_FILENAME_RE", "CHUNK_HEX_RE", "_BASE58_ALPHABET", "_BASE58_MAP", "MAX_UINT256",
        "MAX_DATA_ID_DIGITS", "MAX_TS_DIGITS", "MAX_AUTH_SKEW_SEC", "DEFAULT_NONCE_TTL_SEC",
        "DEFAULT_LOG_CHUNK_SIZE", "MAX_STREAM_BYTES", "MAX_UPLOAD_BYTES", "STREAM_CHUNK_BYTES",
        "EARLY_ABORT_DRAIN_MAX_BYTES", "EARLY_ABORT_DRAIN_TIMEOUT_SEC",
        "ELIGIBLE_EARLY_ABORT_DRAIN_TIMEOUT_SEC", "UNAUTH_KERNEL_DRAIN_MAX_BYTES",
        "POST_ECRECOVER_HALF_CLOSE_GRACE_SEC", "CHUNK_QUOTA_BATCH_BYTES", "DEFAULT_MAX_WORKERS",
        "REORG_LOOKBACK_BLOCKS", "DEFAULT_MAX_NONCES_PER_ADDRESS", "DEFAULT_UPLOAD_MAX_NONCES_PER_ADDRESS",
        "DEFAULT_MAX_NONCES_PER_SUBNET", "DEFAULT_UPLOAD_MAX_NONCES_PER_SUBNET",
        "DEFAULT_UNAUTH_GET_RATE_PER_MIN", "DEFAULT_AUTH_GET_RATE_PER_MIN", "DEFAULT_AUTH_GET_IP_RATE_PER_MIN",
        "DEFAULT_BAD_AUTH_RATE_PER_MIN", "DEFAULT_DENIED_GET_IP_RATE_PER_MIN",
        "DEFAULT_UPLOAD_IP_RATE_PER_MIN", "DEFAULT_INELIGIBLE_IP_RATE_PER_MIN",
        "DEFAULT_HEADER_READ_DEADLINE_SEC", "DEFAULT_UPLOAD_BODY_DEADLINE_SEC",
        "DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC", "DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC",
        "DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC", "DEFAULT_SLOW_READ_GRACE_SEC",
        "DEFAULT_KUBO_STREAM_TIMEOUT_SEC", "DEFAULT_RPC_CONNECT_RETRIES", "DEFAULT_RPC_CONNECT_BACKOFF_SEC",
        "DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP", "DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET",
        "DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP", "DEFAULT_HEALTH_CACHE_TTL_SEC",
        "DEFAULT_CATALOG_WAIT_TIMEOUT_SEC", "DEFAULT_INELIGIBLE_CACHE_TTL_SEC",
        "DEFAULT_INELIGIBLE_CACHE_MAX_ENTRIES", "DEFAULT_ZK_VERIFIER_CACHE_TTL_SEC",
        "DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC", "DEFAULT_RPC_TIMEOUT_SEC", "DEFAULT_MAX_UPLOADS_PER_HOUR",
        "DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR", "DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR",
        "DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR", "DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR",
        "DEFAULT_MAX_TOTAL_PINNED_BYTES", "DEFAULT_MIN_UPLOAD_WEI", "DEFAULT_MIN_UPLOAD_GENO",
        "DEFAULT_ORPHAN_PIN_TTL_SEC", "DEFAULT_MAX_COMMIT_HOLD_SEC", "VALID_UPLOAD_POLICIES", "DEFAULT_UPLOAD_POLICY",
        "_URL_BASIC_AUTH_RE",
        "_URL_PATH_APIKEY_RE", "_URL_THREE_SEG_HEX_RE", "_URL_TWO_SEG_TOKEN_RE", "_URL_ROOT_TOKEN_RE",
        "_URL_QUERY_SECRET_RE", "_AUTH_HEADER_SECRET_RE", "redact_sensitive_url_text", "_log_gateway_error",
        "_NON_RANGE_RPC_PATTERNS", "_BLOCK_RANGE_ERROR_PATTERNS", "is_block_range_limit_error",
    ),
    "cid": (
        "_decode_base58btc", "_read_uvarint", "_parse_cid_components", "extract_canonical_multihash",
        "extract_cid_codec", "_try_canonical_multihash", "_try_cid_mh_and_codec", "ZERO_SHA256_HEX",
        "_normalize_sha256_hex", "validate_cid",
    ),
    "provenance_store": (
        "_ensure_column", "_migrate_upload_provenance_sha_verified", "_read_pin_commit_generation",
        "_bump_pin_commit_generation", "_open_sqlite_db", "_sqlite_write_tx", "_MultihashPinLockPool", "ProvenanceStore",
    ),
    "netutil": (
        "sanitize_upload_filename", "prepare_upload_spool_dir", "parse_trusted_proxy_cidrs",
        "_parse_ip_address", "_ip_in_networks", "normalize_rate_limit_ip_key", "normalize_subnet_quota_key",
        "resolve_client_ip", "SlidingWindowRateLimiter",
        "_DeadlineRFile", "_read_chunked_upload_body",
    ),
    "upload_limiter": (
        "UploadRateLimiter",
    ),
    "siwe": (
        "SIWE_CTRL_RE", "_LOCAL_DEV_DOMAIN_STATE", "_set_active_local_dev_domain",
        "_get_active_local_dev_domain", "_format_eip4361_iso8601", "_resolve_eip4361_domain_and_uri",
        "_validate_siwe_domain_and_uri", "build_siwe_auth_message",
        "build_siwe_upload_message", "NonceStore", "verify_siwe_request", "verify_siwe_upload_request",
    ),
    "registry_adapter": (
        "VALID_BLOCK_TAGS", "DISPATCHER_MAX_BUYERS_PER_SCAN", "DispatcherScanDeferredError",
        "_unpack_genomic_data_tuple", "Web3RegistryAdapter",
    ),
    "catalog_index": (
        "PublicMetadataCatalogIndex", "_resolve_item_original_creator",
    ),
    "kubo_adapter": (
        "KuboHttpAdapter",
    ),
    "authz": (
        "authorize_cid_access",
    ),
    "gdpr_reconciler": (
        "GdprErasureReconciler",
    ),
    "download_guard": (
        "compute_default_global_download_cap", "DownloadStreamGuard", "_HalfCloseSocketReaper",
    ),
    "server": (
        "render_gateway_metrics", "BoundedThreadingHTTPServer",
        "create_gateway_server",
    ),
    "cli": (
        "connect_rpc_with_retry", "validate_startup_chain_and_registry", "main",
    ),
}
for _mod_name, _names in _EXPORTS.items():
    _mod = _importlib.import_module(f"{_PKG}.{_mod_name}")
    for _name in _names:
        globals()[_name] = getattr(_mod, _name)
del _mod_name, _names, _mod, _name


if __name__ == "__main__":
    main()  # noqa: F821 (bound dynamically from genochain_gateway.cli above)
