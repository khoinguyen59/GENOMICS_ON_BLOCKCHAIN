"""GenoChain gateway — Startup RPC retry, chain/registry validation, and the gateway CLI entrypoint.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import os
import sys
import json
import time
import signal
import threading
from web3 import Web3
from ._common import (
    DEFAULT_AUTH_GET_IP_RATE_PER_MIN,
    DEFAULT_AUTH_GET_RATE_PER_MIN,
    DEFAULT_BAD_AUTH_RATE_PER_MIN,
    DEFAULT_CATALOG_WAIT_TIMEOUT_SEC,
    DEFAULT_DENIED_GET_IP_RATE_PER_MIN,
    DEFAULT_DOWNLOAD_STREAM_DEADLINE_SEC,
    DEFAULT_HEADER_READ_DEADLINE_SEC,
    DEFAULT_HEALTH_CACHE_TTL_SEC,
    DEFAULT_INELIGIBLE_IP_RATE_PER_MIN,
    DEFAULT_LOG_CHUNK_SIZE,
    DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP,
    DEFAULT_MAX_CONCURRENT_UPLOADS_PER_IP,
    DEFAULT_MAX_CONCURRENT_UPLOADS_PER_WALLET,
    DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR,
    DEFAULT_MAX_TOTAL_PINNED_BYTES,
    DEFAULT_MAX_UPLOADS_PER_HOUR,
    DEFAULT_MAX_UPLOADS_PER_IP_PER_HOUR,
    DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR,
    DEFAULT_MAX_UPLOAD_BYTES_PER_IP_PER_HOUR,
    DEFAULT_MAX_WORKERS,
    DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC,
    DEFAULT_MIN_UPLOAD_GENO,
    DEFAULT_MIN_UPLOAD_WEI,
    DEFAULT_ORPHAN_PIN_TTL_SEC,
    DEFAULT_RPC_CONNECT_BACKOFF_SEC,
    DEFAULT_RPC_CONNECT_RETRIES,
    DEFAULT_RPC_TIMEOUT_SEC,
    DEFAULT_UNAUTH_GET_RATE_PER_MIN,
    DEFAULT_UPLOAD_BODY_DEADLINE_SEC,
    DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC,
    DEFAULT_UPLOAD_IP_RATE_PER_MIN,
    DEFAULT_UPLOAD_POLICY,
    VALID_UPLOAD_POLICIES,
    _log_gateway_error,
    redact_sensitive_url_text,
)
from .netutil import prepare_upload_spool_dir
from .siwe import NonceStore
from .registry_adapter import Web3RegistryAdapter
from .kubo_adapter import KuboHttpAdapter
from .gdpr_reconciler import GdprErasureReconciler
from .server import create_gateway_server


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
    parser.add_argument(
        "--fallback-rpc-urls",
        default=os.getenv("FALLBACK_RPC_URLS", ""),
        help="Optional comma-separated fallback EVM RPC URLs for high availability (GW-04)",
    )
    parser.add_argument(
        "--rpc-block-tag",
        default=os.getenv("GATEWAY_RPC_BLOCK_TAG", "latest"),
        help="Block identifier for registry state reads: latest, safe, or finalized (default: latest; GW-04)",
    )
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
        help=f"Maximum concurrent active download streams per client IP/subnet (default: {DEFAULT_MAX_CONCURRENT_DOWNLOADS_PER_IP})",
    )
    parser.add_argument(
        "--max-concurrent-downloads-global",
        type=int,
        default=int(os.getenv("GATEWAY_MAX_CONCURRENT_DOWNLOADS_GLOBAL", "0")),
        help="Maximum concurrent active download streams globally (0 = auto reserve /healthz headroom; GW-01)",
    )
    parser.add_argument(
        "--min-download-bytes-per-sec",
        type=int,
        default=int(os.getenv("GATEWAY_MIN_DOWNLOAD_BYTES_PER_SEC", str(DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC))),
        help=f"Minimum sustained download read rate in B/s before slow-read abort (default: {DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC}; GW-01)",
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

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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

    fallback_w3_list = [
        Web3(Web3.HTTPProvider(u.strip(), request_kwargs={"timeout": DEFAULT_RPC_TIMEOUT_SEC}))
        for u in str(args.fallback_rpc_urls or "").split(",")
        if u.strip()
    ]
    w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": DEFAULT_RPC_TIMEOUT_SEC}))
    if not connect_rpc_with_retry(
        w3,
        args.rpc_url,
        retries=args.rpc_connect_retries,
        initial_backoff_sec=args.rpc_connect_backoff_sec,
    ):
        promoted = None
        for idx, fw3 in enumerate(fallback_w3_list):
            if connect_rpc_with_retry(fw3, "fallback_rpc", retries=1, initial_backoff_sec=0.0):
                promoted = fallback_w3_list.pop(idx)
                break
        if promoted is None:
            print(f"[!] Cannot connect to EVM RPC at {redact_sensitive_url_text(args.rpc_url)}")
            sys.exit(1)
        w3 = promoted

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

    reg_adapter = Web3RegistryAdapter(
        w3,
        registry_address,
        registry_abi,
        fallback_w3_list=fallback_w3_list,
        block_identifier=args.rpc_block_tag,
    )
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
        max_concurrent_downloads_global=(
            args.max_concurrent_downloads_global if args.max_concurrent_downloads_global > 0 else None
        ),
        min_download_bytes_per_sec=args.min_download_bytes_per_sec,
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
