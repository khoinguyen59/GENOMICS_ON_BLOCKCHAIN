"""GenoChain gateway — Metrics rendering, half-close socket reaper, bounded HTTP server, and request handler factory.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import json
import time
import selectors
import socket
import hashlib
import tempfile
import threading
import http.client
import urllib.request
import urllib.parse
import urllib.error
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    DEFAULT_INELIGIBLE_CACHE_MAX_ENTRIES,
    DEFAULT_INELIGIBLE_CACHE_TTL_SEC,
    DEFAULT_INELIGIBLE_IP_RATE_PER_MIN,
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
    DEFAULT_SLOW_READ_GRACE_SEC,
    DEFAULT_UNAUTH_GET_RATE_PER_MIN,
    DEFAULT_UPLOAD_BODY_DEADLINE_SEC,
    DEFAULT_UPLOAD_IDLE_TIMEOUT_SEC,
    DEFAULT_UPLOAD_IP_RATE_PER_MIN,
    DEFAULT_UPLOAD_POLICY,
    EARLY_ABORT_DRAIN_MAX_BYTES,
    EARLY_ABORT_DRAIN_TIMEOUT_SEC,
    ELIGIBLE_EARLY_ABORT_DRAIN_TIMEOUT_SEC,
    MAX_AUTH_SKEW_SEC,
    MAX_DATA_ID_DIGITS,
    MAX_STREAM_BYTES,
    MAX_TS_DIGITS,
    MAX_UINT256,
    MAX_UPLOAD_BYTES,
    NONCE_RE,
    SHA256_HEX_RE,
    SIG_65B_HEX_RE,
    STREAM_CHUNK_BYTES,
    UNAUTH_KERNEL_DRAIN_MAX_BYTES,
    VALID_UPLOAD_POLICIES,
    _log_gateway_error,
)
from .cid import _try_canonical_multihash, _try_cid_mh_and_codec, validate_cid
from .download_guard import DownloadStreamGuard, _HalfCloseSocketReaper
from .netutil import (
    SlidingWindowRateLimiter,
    _DeadlineRFile,
    _read_chunked_upload_body,
    parse_trusted_proxy_cidrs,
    resolve_client_ip,
    sanitize_upload_filename,
)
from .upload_limiter import UploadRateLimiter
from .siwe import NonceStore, _set_active_local_dev_domain, verify_siwe_request, verify_siwe_upload_request
from .catalog_index import PublicMetadataCatalogIndex
from .authz import authorize_cid_access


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
    max_concurrent_downloads_global: int | None = None,
    min_download_bytes_per_sec: int = DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC,
    slow_read_grace_sec: float = DEFAULT_SLOW_READ_GRACE_SEC,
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
    if int(chain_id) not in (31337, 1337) and not eff_expected_siwe_domain:
        raise ValueError(
            f"SIWE_DOMAIN / expected_siwe_domain is mandatory on non-local chainId={chain_id} (GW-03 fail-closed)."
        )
    eff_gateway_base_path = str(gateway_base_path or "").strip().rstrip("/")
    if eff_gateway_base_path and not eff_gateway_base_path.startswith("/"):
        eff_gateway_base_path = "/" + eff_gateway_base_path
    eff_policy = str(upload_policy or DEFAULT_UPLOAD_POLICY).strip().lower()
    if eff_policy not in VALID_UPLOAD_POLICIES:
        raise ValueError(f"Invalid upload_policy '{upload_policy}': expected one of {VALID_UPLOAD_POLICIES}")
    if eff_policy == "open-dev" and int(chain_id) != 31337:
        raise ValueError(
            f"Upload policy 'open-dev' is strictly restricted to local chainId=31337 (got chainId={chain_id}; GW-04)."
        )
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

    download_guard = DownloadStreamGuard(
        max_per_ip=eff_max_dl_per_ip,
        max_workers=max_workers,
        max_global=max_concurrent_downloads_global,
        min_bytes_per_sec=min_download_bytes_per_sec,
        slow_read_grace_sec=slow_read_grace_sec,
    )
    local_domain_box = [f"{host or '127.0.0.1'}:{int(port) if int(port) > 0 else 8090}"]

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
                    "Content-Type, X-GenoChain-Data-Id, X-GenoChain-Address, X-GenoChain-Timestamp, X-GenoChain-Nonce, X-GenoChain-Signature, X-GenoChain-Content-Sha256, X-GenoChain-Filename, X-GenoChain-Domain, X-GenoChain-Uri, X-GenoChain-Mint-Session-Id",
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
            """Stream Kubo block in 64 KiB chunks with per-IP + global download caps, reserved /healthz headroom & slow-read abort."""
            client_ip = self._resolve_client_ip()
            dl_ok, acquired_ip_key, dl_deny_msg = download_guard.try_acquire(client_ip)
            if not dl_ok:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": dl_deny_msg})
                return

            sock = getattr(self, "connection", None)
            has_timeout_api = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
            prev_timeout = None
            stream_started_mono = time.monotonic()
            stream_deadline = stream_started_mono + eff_download_stream_deadline
            stream_total_sent = 0

            def _apply_stream_deadline() -> bool:
                rem = stream_deadline - time.monotonic()
                if rem <= 0.0:
                    return False
                if has_timeout_api:
                    try:
                        sock.settimeout(min(10.0, max(0.05, rem)))
                    except OSError:
                        pass
                return True

            def _write_chunk_with_deadline(data_bytes) -> bool:
                nonlocal stream_total_sent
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
                        stream_total_sent += n_sent
                        if not download_guard.check_sustained_rate(stream_total_sent, stream_started_mono):
                            return False
                    return True
                if not _apply_stream_deadline():
                    return False
                self.wfile.write(data_bytes)
                stream_total_sent += len(data_bytes)
                return download_guard.check_sustained_rate(stream_total_sent, stream_started_mono)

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
                download_guard.release(acquired_ip_key)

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
            if path_only not in ("/api/v0/upload", "/api/v0/upload/mint-state"):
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
            if not self._check_upload_nonce_cap(claimed_l, now_val, client_ip, early_abort=True):
                return

            claimed_domain = (self.headers.get("X-GenoChain-Domain") or "").strip()
            claimed_uri = (self.headers.get("X-GenoChain-Uri") or "").strip()
            req_host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not claimed_domain and not claimed_uri and not eff_expected_siwe_domain and int(chain_id) in (31337, 1337):
                claimed_domain = local_domain_box[0]
                claimed_uri = f"http://{claimed_domain}{eff_gateway_base_path}{path_only}"
            bound_domain_target = eff_expected_siwe_domain or (req_host_hdr if (req_host_hdr and ":" in req_host_hdr) else local_domain_box[0])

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
                expected_path=path_only,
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
                if path_only == "/api/v0/upload/mint-state":
                    self._handle_authenticated_mint_state(
                        client_ip=client_ip,
                        recovered_addr=recovered_addr,
                        norm_sha=norm_sha,
                        nonce=nonce,
                        now_val=now_val,
                    )
                else:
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

        def _check_upload_nonce_cap(self, addr_l: str, now_ts: int, client_ip: str, *, early_abort: bool = True) -> bool:
            up_cap = nonces.check_capacity(addr_l, now_ts=now_ts, namespace="upload", client_ip=client_ip)
            if up_cap in ("wallet_saturated", "subnet_saturated", "saturated"):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                err_up = (
                    "Per-wallet upload nonce ceiling reached; retry shortly."
                    if up_cap == "wallet_saturated"
                    else "Per-subnet upload nonce ceiling reached; retry shortly."
                    if up_cap == "subnet_saturated"
                    else "Upload nonce bucket saturated; retry shortly."
                )
                self._send_json(429, {"error": err_up}, early_abort_post=early_abort)
                return False
            return True

        def _precheck_authenticated_upload(self, client_ip: str, recovered_addr: str, now_val: int, label: str) -> bool:
            if not upload_ip_limiter.allow(client_ip):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": "Per-IP upload request rate limit exceeded; retry shortly."}, early_abort_post=True)
                return False
            if not self._check_upload_nonce_cap(recovered_addr.lower(), now_val, client_ip, early_abort=True):
                return False
            try:
                eligible_ok, eligible_status, eligible_reason = _check_upload_eligibility(recovered_addr, client_ip)
            except TimeoutError:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(502, {"error": f"Catalog refresh timed out during {label} eligibility check."}, early_abort_post=True)
                return False
            if not eligible_ok:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(eligible_status, {"error": eligible_reason}, early_abort_post=True)
                return False
            return True

        def _run_with_active_upload_slot(self, wallet_key_l: str, client_ip: str, fn) -> None:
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
                self._post_eligible_for_active_drain = False
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(429, {"error": cap_err}, early_abort_post=True)
                return
            try:
                fn()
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

        def _handle_authenticated_mint_state(self, *, client_ip: str, recovered_addr: str, norm_sha: str, nonce: str, now_val: int):
            if not self._precheck_authenticated_upload(client_ip, recovered_addr, now_val, "mint-state"):
                return
            cl_hdrs = self.headers.get_all("Content-Length") or []
            te_hdrs = self.headers.get_all("Transfer-Encoding") or []
            if len(cl_hdrs) > 1 or te_hdrs:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(400, {"error": "Mint-state requires a single fixed Content-Length without Transfer-Encoding."}, early_abort_post=True)
                return
            cl_val = self._post_unread_cl
            if cl_val is None or cl_val <= 0 or cl_val > 65_536:
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                self._send_json(400, {"error": "Mint-state body requires 1..65536 byte Content-Length."}, early_abort_post=True)
                return

            def _run_mint_state() -> None:
                def _burn_nonce_silent() -> None:
                    try:
                        nonces.consume_checked(
                            recovered_addr, nonce, now_ts=max(now_val, int(clock())), namespace="upload", client_ip=client_ip
                        )
                    except Exception:
                        pass

                body_deadline = time.monotonic() + min(10.0, eff_upload_body_deadline)
                idle_cap = min(5.0, eff_upload_idle_timeout)
                sock = getattr(self, "connection", None)
                has_to = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
                prev_to = None
                if has_to:
                    try:
                        prev_to = sock.gettimeout()
                    except OSError:
                        has_to = False
                if hasattr(self.rfile, "set_deadline"):
                    self.rfile.set_deadline(body_deadline, max_idle_sec=idle_cap)
                buf = bytearray()
                read1_fn = getattr(self.rfile, "read1", self.rfile.read)
                try:
                    while len(buf) < cl_val:
                        rem_sec = body_deadline - time.monotonic()
                        if rem_sec <= 0.0:
                            raise TimeoutError("mint-state deadline")
                        if has_to:
                            sock.settimeout(min(idle_cap, max(0.02, rem_sec)))
                        chunk = read1_fn(cl_val - len(buf))
                        if not chunk:
                            break
                        buf.extend(chunk)
                except (TimeoutError, socket.timeout, OSError) as read_exc:
                    self._post_unread_cl = None
                    self._post_eligible_for_active_drain = False
                    is_to = isinstance(read_exc, (TimeoutError, socket.timeout))
                    _burn_nonce_silent()
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(
                        408 if is_to else 400,
                        {"error": "Mint-state body read deadline exceeded." if is_to else "Incomplete mint-state body (client disconnected early)."},
                        early_abort_post=True,
                    )
                    return
                finally:
                    if hasattr(self.rfile, "set_deadline"):
                        self.rfile.set_deadline(None)
                    if has_to:
                        try:
                            sock.settimeout(prev_to)
                        except OSError:
                            pass
                raw_body = bytes(buf)
                if len(raw_body) != cl_val:
                    self._post_unread_cl = None
                    self._post_eligible_for_active_drain = False
                    _burn_nonce_silent()
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(400, {"error": "Incomplete mint-state body (client disconnected early)."}, early_abort_post=True)
                    return
                self._post_unread_cl = 0
                if hashlib.sha256(raw_body).hexdigest().lower() != norm_sha:
                    _burn_nonce_silent()
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(400, {"error": "Mint-state body SHA-256 mismatch."})
                    return
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    _burn_nonce_silent()
                    bad_auth_ip_limiter.record(client_ip)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(400, {"error": "Invalid JSON body for mint-state."})
                    return
                eff_now = max(now_val, int(clock()))
                if not self._check_upload_nonce_cap(recovered_addr.lower(), eff_now, client_ip, early_abort=False):
                    return
                try:
                    code, body = upload_limiter.handle_mint_state_payload(
                        recovered_addr, payload, kubo_adapter=kubo_adapter, registry_adapter=registry_adapter, now_ts=eff_now
                    )
                except Exception as exc:
                    _log_gateway_error("Unexpected mint-state dispatch error", exc)
                    code, body = 502, {"error": "Upstream storage unavailable."}
                if code == 502:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(502, body)
                    return
                try:
                    st_n = nonces.consume_checked(
                        recovered_addr, nonce, now_ts=max(eff_now, int(clock())), namespace="upload", client_ip=client_ip
                    )
                except Exception as exc:
                    _log_gateway_error("Unexpected mint-state nonce consume error", exc)
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(502, {"error": "Upstream storage unavailable."})
                    return
                if code == 200 and st_n != "ok":
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    self._send_json(429 if "saturated" in st_n else 401, {"error": f"Mint-state nonce rejected ({st_n})."})
                    return
                if code >= 400:
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                self._send_json(code, body)

            self._run_with_active_upload_slot(recovered_addr.lower(), client_ip, _run_mint_state)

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
            if not self._precheck_authenticated_upload(client_ip, recovered_addr, now_val, "upload"):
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

            def _run_upload() -> None:
                # R1-L1: Eligible caller holds a bounded active_uploads slot; allow tightly bounded (<= 0.5s) active drain
                # on subsequent quota-cap rejections (e.g. 4 MiB quota 429) without exposing pre-cap paths to active drain.
                self._post_eligible_for_active_drain = True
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

            self._run_with_active_upload_slot(recovered_addr.lower(), client_ip, _run_upload)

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
                    recovered_addr, nonce, now_ts=now_val, namespace="upload", client_ip=client_ip
                )
                if consume_status in ("saturated", "wallet_saturated", "subnet_saturated"):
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
                        else "Per-subnet upload nonce ceiling reached; retry shortly."
                        if consume_status == "subnet_saturated"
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
                mint_sess_hdr = (self.headers.get("X-GenoChain-Mint-Session-Id") or "").strip()
                if mint_sess_hdr and len(mint_sess_hdr) <= 128:
                    try:
                        upload_limiter.upsert_mint_session_state(
                            mint_sess_hdr, [pin_res["cid"]], recovered_addr, "uploaded", now_ts=now_val
                        )
                    except Exception:
                        pass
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

            dl_cap_pre = nonces.check_capacity(claimed_l, now_ts=now_val, namespace="download", client_ip=client_ip)
            if dl_cap_pre in ("wallet_saturated", "subnet_saturated", "saturated"):
                with metrics_lock:
                    metrics["requestsDenied"] += 1
                err_dl_sat = (
                    "Per-wallet download nonce ceiling reached; retry shortly."
                    if dl_cap_pre == "wallet_saturated"
                    else "Per-subnet download nonce ceiling reached; retry shortly."
                    if dl_cap_pre == "subnet_saturated"
                    else "Download nonce bucket saturated; retry shortly."
                )
                self._send_json(429, {"error": err_dl_sat})
                return

            claimed_domain = (self.headers.get("X-GenoChain-Domain") or "").strip()
            claimed_uri = (self.headers.get("X-GenoChain-Uri") or "").strip()
            req_host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not claimed_domain and not claimed_uri and not eff_expected_siwe_domain and int(chain_id) in (31337, 1337):
                claimed_domain = local_domain_box[0]
                claimed_uri = f"http://{claimed_domain}{eff_gateway_base_path}{prefix}{cid}"
            bound_domain_target = eff_expected_siwe_domain or (req_host_hdr if (req_host_hdr and ":" in req_host_hdr) else local_domain_box[0])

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
                dl_cap_post = nonces.check_capacity(wallet_l, now_ts=now_val, namespace="download", client_ip=client_ip)
                if dl_cap_post in ("wallet_saturated", "subnet_saturated", "saturated"):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    err_dl_sat = (
                        "Per-wallet download nonce ceiling reached; retry shortly."
                        if dl_cap_post == "wallet_saturated"
                        else "Per-subnet download nonce ceiling reached; retry shortly."
                        if dl_cap_post == "subnet_saturated"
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
                dl_consume_status = nonces.consume_checked(
                    recovered_addr, nonce, now_ts=now_val, namespace="download", client_ip=client_ip
                )
                if dl_consume_status in ("saturated", "wallet_saturated", "subnet_saturated"):
                    with metrics_lock:
                        metrics["requestsDenied"] += 1
                    err_sat = (
                        "Per-wallet download nonce ceiling reached; retry shortly."
                        if dl_consume_status == "wallet_saturated"
                        else "Per-subnet download nonce ceiling reached; retry shortly."
                        if dl_consume_status == "subnet_saturated"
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
    bound_h, bound_p = server.server_address[0], server.server_address[1]
    norm_bound_h = "127.0.0.1" if str(bound_h) in ("0.0.0.0", "", "::") else str(bound_h).lower()
    local_domain_box[0] = f"{norm_bound_h}:{int(bound_p)}"
    if int(chain_id) in (31337, 1337) and not eff_expected_siwe_domain:
        _set_active_local_dev_domain(local_domain_box[0])
    server._owns_nonce_store = owns_nonce_store  # type: ignore[attr-defined]
    server.gateway_download_guard = download_guard  # type: ignore[attr-defined]
    server.gateway_metrics = metrics  # type: ignore[attr-defined]
    server.gateway_metrics_lock = metrics_lock  # type: ignore[attr-defined]
    server.gateway_catalog_index = catalog_index  # type: ignore[attr-defined]
    server.gateway_nonce_store = nonces  # type: ignore[attr-defined]
    server.gateway_upload_limiter = upload_limiter  # type: ignore[attr-defined]
    server.gateway_auth_get_wallet_limiter = auth_get_wallet_limiter  # type: ignore[attr-defined]
    server.gateway_auth_get_ip_limiter = auth_get_ip_limiter  # type: ignore[attr-defined]
    return server
