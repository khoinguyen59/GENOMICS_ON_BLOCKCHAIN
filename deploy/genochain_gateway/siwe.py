"""GenoChain gateway — EIP-4361 SIWE (EIP-191 personal_sign) message construction, verification, and persistent NonceStore.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import re
import time
import threading
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime, timezone
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct
from ._common import (
    DEFAULT_MAX_NONCES_PER_ADDRESS,
    DEFAULT_MAX_NONCES_PER_SUBNET,
    DEFAULT_NONCE_TTL_SEC,
    DEFAULT_UPLOAD_MAX_NONCES_PER_ADDRESS,
    DEFAULT_UPLOAD_MAX_NONCES_PER_SUBNET,
    MAX_AUTH_SKEW_SEC,
    MAX_DATA_ID_DIGITS,
    MAX_TS_DIGITS,
    MAX_UINT256,
    NONCE_RE,
    SHA256_HEX_RE,
)
from .cid import validate_cid
from .netutil import normalize_subnet_quota_key
from .provenance_store import _ensure_column, _open_sqlite_db, _sqlite_write_tx


SIWE_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_LOCAL_DEV_DOMAIN_STATE = {"domain": "127.0.0.1:8090"}


def _set_active_local_dev_domain(domain_host_port: str) -> None:
    clean = str(domain_host_port or "").strip().lower()
    if clean and not SIWE_CTRL_RE.search(clean):
        _LOCAL_DEV_DOMAIN_STATE["domain"] = clean


def _get_active_local_dev_domain() -> str:
    return _LOCAL_DEV_DOMAIN_STATE["domain"]


def _format_eip4361_iso8601(ts_sec: int) -> str:
    return datetime.fromtimestamp(int(ts_sec), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve_eip4361_domain_and_uri(
    chain_id: int,
    domain: str | None,
    uri: str | None,
    default_path: str,
) -> tuple[str, str]:
    norm_domain = str(domain or "").strip().lower()
    norm_uri = str(uri or "").strip()
    if (norm_domain and SIWE_CTRL_RE.search(norm_domain)) or (norm_uri and SIWE_CTRL_RE.search(norm_uri)):
        raise ValueError("Invalid SIWE domain/uri: control characters are prohibited.")
    if not norm_domain and norm_uri:
        parsed_u = urllib.parse.urlsplit(norm_uri)
        if parsed_u.netloc:
            norm_domain = parsed_u.netloc.lower()
    if not norm_domain:
        if int(chain_id) not in (31337, 1337):
            raise ValueError("EIP-4361 SIWE domain is mandatory on non-local chains (chain_id != 31337).")
        norm_domain = _get_active_local_dev_domain()
    if not norm_uri:
        scheme = "http" if norm_domain.startswith(("127.0.0.1", "localhost", "[::1]")) else "https"
        norm_uri = f"{scheme}://{norm_domain}{default_path}"
    return norm_domain, norm_uri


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
    """Build standard EIP-4361 SIWE message for private IPFS ciphertext fetch (GW-03; domainless V1 eliminated)."""
    eff_domain, eff_uri = _resolve_eip4361_domain_and_uri(
        chain_id=int(chain_id),
        domain=domain,
        uri=uri,
        default_path=f"/ipfs/{cid}",
    )
    checksum_addr = Web3.to_checksum_address(address)
    ts_int = int(timestamp)
    issued_at = _format_eip4361_iso8601(ts_int)
    exp_at = _format_eip4361_iso8601(ts_int + MAX_AUTH_SKEW_SEC)
    reg_lower = str(registry_address).strip().lower()
    safe_nonce = str(nonce).strip()
    if not safe_nonce or SIWE_CTRL_RE.search(safe_nonce):
        raise ValueError("Invalid SIWE nonce.")
    return "\n".join(
        [
            f"{eff_domain} wants you to sign in with your Ethereum account:",
            checksum_addr,
            "",
            f"Authorize GenoChain Private IPFS Gateway download of dataset #{int(data_id)} artifact {str(cid)}.",
            "",
            f"URI: {eff_uri}",
            "Version: 1",
            f"Chain ID: {int(chain_id)}",
            f"Nonce: {safe_nonce}",
            f"Issued At: {issued_at}",
            f"Expiration Time: {exp_at}",
            "Resources:",
            f"- urn:genochain:registry:{reg_lower}",
            "- urn:genochain:action:fetch",
            f"- urn:genochain:data-id:{int(data_id)}",
            f"- urn:genochain:cid:{str(cid)}",
        ]
    )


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
    """Build standard EIP-4361 SIWE message for authenticated IPFS upload bound to contentSha256 (GW-03)."""
    clean_sha = str(content_sha256 or "").strip().lower()
    if clean_sha.startswith("0x"):
        clean_sha = clean_sha[2:]
    eff_domain, eff_uri = _resolve_eip4361_domain_and_uri(
        chain_id=int(chain_id),
        domain=domain,
        uri=uri,
        default_path="/api/v0/upload",
    )
    checksum_addr = Web3.to_checksum_address(address)
    ts_int = int(timestamp)
    issued_at = _format_eip4361_iso8601(ts_int)
    exp_at = _format_eip4361_iso8601(ts_int + MAX_AUTH_SKEW_SEC)
    reg_lower = str(registry_address).strip().lower()
    safe_nonce = str(nonce).strip()
    if not safe_nonce or SIWE_CTRL_RE.search(safe_nonce):
        raise ValueError("Invalid SIWE nonce.")
    return "\n".join(
        [
            f"{eff_domain} wants you to sign in with your Ethereum account:",
            checksum_addr,
            "",
            f"Authorize GenoChain Private IPFS Gateway upload with SHA-256 {clean_sha}.",
            "",
            f"URI: {eff_uri}",
            "Version: 1",
            f"Chain ID: {int(chain_id)}",
            f"Nonce: {safe_nonce}",
            f"Issued At: {issued_at}",
            f"Expiration Time: {exp_at}",
            "Resources:",
            f"- urn:genochain:registry:{reg_lower}",
            "- urn:genochain:action:upload",
            f"- urn:genochain:sha256:{clean_sha}",
        ]
    )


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
        max_entries_per_subnet: int | None = None,
        upload_max_entries_per_subnet: int | None = None,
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
        self._explicit_subnet_cap = max_entries_per_subnet is not None
        self._explicit_upload_subnet_cap = upload_max_entries_per_subnet is not None
        self._max_entries_per_subnet = (
            max(1, int(max_entries_per_subnet))
            if max_entries_per_subnet is not None
            else min(DEFAULT_MAX_NONCES_PER_SUBNET, max(1, (self._max_entries * 3) // 4))
        )
        self._upload_max_entries_per_subnet = (
            max(1, int(upload_max_entries_per_subnet))
            if upload_max_entries_per_subnet is not None
            else min(DEFAULT_UPLOAD_MAX_NONCES_PER_SUBNET, max(1, (self._upload_max_entries * 3) // 4))
        )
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
                    subnet_bucket TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER NOT NULL
                )
                """
            )
            _ensure_column(self._conn, "nonces", "namespace", "TEXT NOT NULL DEFAULT 'download'")
            _ensure_column(self._conn, "nonces", "address", "TEXT NOT NULL DEFAULT ''")
            _ensure_column(self._conn, "nonces", "subnet_bucket", "TEXT NOT NULL DEFAULT ''")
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
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_nonces_ns_subnet_exp ON nonces(namespace, subnet_bucket, expires_at)"
            )

    def _resolve_subnet_bucket_and_cap(self, client_ip: str | None, ns: str, bucket_cap: int) -> tuple[str, int | None]:
        bucket = normalize_subnet_quota_key(client_ip)
        if not bucket:
            return "", None
        is_loop = bucket.startswith("loopback:")
        if ns == "upload":
            if is_loop and not self._explicit_upload_subnet_cap:
                return bucket, None
            return bucket, min(bucket_cap, self._upload_max_entries_per_subnet)
        if is_loop and not self._explicit_subnet_cap:
            return bucket, None
        return bucket, min(bucket_cap, self._max_entries_per_subnet)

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
        client_ip: str | None = None,
    ) -> str:
        """
        Strictly READ-ONLY check of unexpired nonce capacity for (namespace, address, subnet).
        Returns 'ok', 'wallet_saturated', 'subnet_saturated', or 'saturated' without mutating SQLite or WAL state.
        Filters `expires_at >= now` (matching `_prune_expired_locked`'s strict `< now`) so
        expired nonces never lock out a wallet pre-ecrecover, and NEVER LRU-evicts unexpired nonces (GW-02).
        """
        now = int(time.time() if now_ts is None else now_ts)
        ns = str(namespace or "download").strip().lower() or "download"
        addr_l = str(address or "").strip().lower()
        bucket_cap = self._upload_max_entries if ns == "upload" else self._max_entries
        raw_wallet_cap = (
            self._upload_max_entries_per_address if ns == "upload" else self._max_entries_per_address
        )
        wallet_cap = min(bucket_cap, raw_wallet_cap)
        subnet_bucket, subnet_cap = self._resolve_subnet_bucket_and_cap(client_ip, ns, bucket_cap)
        with self._lock:
            addr_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND address = ? AND expires_at >= ?",
                    (ns, addr_l, now),
                ).fetchone()[0]
            )
            if addr_count >= wallet_cap:
                return "wallet_saturated"
            if subnet_cap is not None and subnet_bucket:
                sub_count = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND subnet_bucket = ? AND expires_at >= ?",
                        (ns, subnet_bucket, now),
                    ).fetchone()[0]
                )
                if sub_count >= subnet_cap:
                    return "subnet_saturated"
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
        client_ip: str | None = None,
    ) -> str:
        """
        Atomically record (namespace, address, nonce, subnet_bucket).
        Returns 'ok', 'replay', 'wallet_saturated', 'subnet_saturated', or 'saturated'.
        GW-02 Invariant: NEVER evicts unexpired nonces (`expires_at >= now`); checks `replay` BEFORE
        saturation caps so replaying a used unexpired signature is rejected 100% even when full!
        """
        now = int(time.time() if now_ts is None else now_ts)
        ns = str(namespace or "download").strip().lower() or "download"
        addr_l = str(address or "").strip().lower()
        key = self._make_key(addr_l, nonce, ns)
        expires_at = now + self._ttl
        bucket_cap = self._upload_max_entries if ns == "upload" else self._max_entries
        raw_wallet_cap = (
            self._upload_max_entries_per_address if ns == "upload" else self._max_entries_per_address
        )
        wallet_cap = min(bucket_cap, raw_wallet_cap)
        subnet_bucket, subnet_cap = self._resolve_subnet_bucket_and_cap(client_ip, ns, bucket_cap)
        with self._lock, _sqlite_write_tx(self._conn):
            self._prune_expired_locked(now)
            existing = self._conn.execute(
                "SELECT 1 FROM nonces WHERE key = ?",
                (key,),
            ).fetchone()
            if existing is not None:
                return "replay"
            addr_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND address = ?",
                    (ns, addr_l),
                ).fetchone()[0]
            )
            if addr_count >= wallet_cap:
                return "wallet_saturated"
            if subnet_cap is not None and subnet_bucket:
                sub_count = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM nonces WHERE namespace = ? AND subnet_bucket = ?",
                        (ns, subnet_bucket),
                    ).fetchone()[0]
                )
                if sub_count >= subnet_cap:
                    return "subnet_saturated"
            ns_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM nonces WHERE namespace = ?",
                    (ns,),
                ).fetchone()[0]
            )
            if ns_count >= bucket_cap:
                return "saturated"
            self._conn.execute(
                "INSERT INTO nonces(key, namespace, address, subnet_bucket, expires_at) VALUES(?, ?, ?, ?, ?)",
                (key, ns, addr_l, subnet_bucket, expires_at),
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
    Verify EIP-4361 SIWE fetch auth headers (EIP-191 personal_sign, domain/URI-bound; legacy domainless V1 rejected).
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
        require_binding=require_domain_binding or (int(chain_id) not in (31337, 1337)),
    )
    if not ok_dom:
        return False, dom_err, None

    try:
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
    except ValueError as err_v:
        return False, str(err_v), None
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
            elif status_c == "subnet_saturated":
                err_msg = "Per-subnet download nonce ceiling reached; retry shortly."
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
    Verify EIP-4361 SIWE upload auth headers (EIP-191 personal_sign) bound to contentSha256, domain, and URI.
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
        require_binding=require_domain_binding or (int(chain_id) not in (31337, 1337)),
    )
    if not ok_dom:
        return False, dom_err, None, None

    try:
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
    except ValueError as err_v:
        return False, str(err_v), None, None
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
            elif status_c == "subnet_saturated":
                err_msg = "Per-subnet upload nonce ceiling reached; retry shortly."
            elif status_c == "saturated":
                err_msg = "Upload nonce bucket saturated; retry shortly."
            else:
                err_msg = "Nonce already used (replay rejected)."
            return False, err_msg, None, None
    elif nonce_store.is_used(recovered, nonce, now_ts=now, namespace="upload"):
        return False, "Nonce already used (replay rejected).", None, None

    return True, "ok", Web3.to_checksum_address(recovered), clean_sha
