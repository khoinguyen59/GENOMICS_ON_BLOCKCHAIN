"""GenoChain gateway — Upload quota, nonce, reservation, and in-flight claim accounting (UploadRateLimiter).

Split from the original single-file `deploy/ipfs_access_gateway.py` (Wave 10 RC4 Phase 3a, AST-identical),
then Phase 3b routed every provenance SQL statement through `provenance_store.ProvenanceStore`,
verified by scripts/audit/verify_gateway_split_ast.py --allow-delta (verbatim SQL parity).
"""
import time
import threading
from ._common import (
    CHUNK_QUOTA_BATCH_BYTES,
    DEFAULT_MAX_COMMIT_HOLD_SEC,
    DEFAULT_MAX_GLOBAL_UPLOAD_BYTES_PER_HOUR,
    DEFAULT_MAX_TOTAL_PINNED_BYTES,
    DEFAULT_MAX_UPLOADS_PER_HOUR,
    DEFAULT_MAX_UPLOAD_BYTES_PER_HOUR,
    DEFAULT_ORPHAN_PIN_TTL_SEC,
    _log_gateway_error,
)
from .cid import _normalize_sha256_hex, _try_canonical_multihash, validate_cid
from .netutil import normalize_rate_limit_ip_key
from .provenance_store import (
    ProvenanceStore,
    _MultihashPinLockPool,
    _ensure_column,
    _open_sqlite_db,
    _sqlite_write_tx,
)


class UploadRateLimiter:
    """
    Thread-safe SQLite-persisted atomic upload quota, pinned-storage cap & orphan-pin tracker.
    - Tracks in-flight reservations atomically (reserve / add_streamed_bytes / commit / release)
      so concurrent uploads from the same EOA strictly stay <= 1x configured limits.
    - Enforces per-signer hourly count & byte caps, global hourly byte budget, and global pinned byte cap
      across BOTH pending AND anchored pins (using persistent tracked_pins + optional live Kubo repo/stat).
    - Persists pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at) for Orphan-Pin TTL GC.
    """

    class _MintSessionCapacityError(RuntimeError):
        """Raised when per-uploader or global active mint-session row limits are exceeded (HTTP 429)."""

    class _UpstreamStorageError(RuntimeError):
        """Raised when upstream private Kubo pin inspection fails during mint-state resume (HTTP 502)."""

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
        self._session_inflight_mhs: dict[str, int] = {}
        self.pin_lock_pool = _MultihashPinLockPool()
        self._rollback_guards: dict[str, tuple[str, str]] = {}
        self._commit_rollback_verdict: dict[str, bool] = {}
        self._commit_reject_reason: dict[str, str] = {}
        self._deferred_rollback_cids: dict[str, set[str]] = {}
        self._token_deferred_rollbacks: dict[str, list[tuple[str, str]]] = {}
        self._is_sha_revoked_fn = None
        self._res_seq = 0
        self._quota_epoch = 0
        with self._lock, _sqlite_write_tx(self._conn):
            ProvenanceStore.create_meta_table(self._conn)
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
            ProvenanceStore.ensure_provenance_tables(self._conn)
            ProvenanceStore.ensure_upload_sessions_table(self._conn)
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
        ip_key = normalize_rate_limit_ip_key(client_ip).lower() if str(client_ip or "").strip() else ""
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
        ip_key = normalize_rate_limit_ip_key(client_ip).lower() if str(client_ip or "").strip() else ""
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
            row = ProvenanceStore.select_meta_value(self._conn, "gc_generation").fetchone()
            cur_gen = int(row[0]) if row and str(row[0]).lstrip("-").isdigit() else 0
            new_gen = cur_gen + 1
            ProvenanceStore.upsert_meta_many(self._conn, [("gc_pending", "1"), ("gc_generation", str(new_gen))])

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
        """Return True if any upload reservation, rollback guard, or mint-session resume is in-flight for `multihash`."""
        mh = str(multihash or "").strip()
        if not mh:
            return False
        with self._lock:
            claim = self._inflight_mh_claims.get(mh)
            if claim is not None and len(claim[1]) > 0:
                return True
            return int(self._session_inflight_mhs.get(mh, 0)) > 0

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
                p_row = ProvenanceStore.exists_authoritative(self._conn, mh).fetchone()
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
                sha_rows = ProvenanceStore.select_direct_uploaders_by_sha(self._conn, sha).fetchall()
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
                row = ProvenanceStore.select_authoritative_uploader(self._conn, mh).fetchone()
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
            raw_commit_ip = str(
                (info.get("client_ip") if info is not None else "")
                or fallback_client_ip
                or ""
            ).strip()
            ip_key = (
                ""
                if (not raw_commit_ip or raw_commit_ip.lower() == "unknown")
                else normalize_rate_limit_ip_key(raw_commit_ip).lower()
            )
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
                            row = ProvenanceStore.select_authoritative_uploader(self._conn, mh).fetchone()
                            if row and row[0]:
                                existing_prov = str(row[0]).strip().lower()
                        earliest_verified_sha: str | None = None
                        if sha:
                            s_rows = ProvenanceStore.select_direct_uploaders_by_sha(self._conn, sha).fetchall()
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
                                ProvenanceStore.upsert_upload(self._conn, (mh, eff_prov_owner, float(now), sha, ProvenanceStore.DIRECT if sha else ProvenanceStore.CHILD))
                            if mh:
                                ProvenanceStore.delete_purge(self._conn, mh)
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
                                        existing_cmh = ProvenanceStore.select_uploader_level(self._conn, clean_cmh).fetchone()
                                        if existing_cmh is not None:
                                            ex_up = str(existing_cmh[0] or "").strip().lower()
                                            ex_ver = int(existing_cmh[1] or 0)
                                            if ex_ver == ProvenanceStore.CHILD and ex_up != eff_prov_owner:
                                                pq_row = ProvenanceStore.select_purge_filter(self._conn, clean_cmh).fetchone()
                                                if pq_row is not None and int(pq_row[0] or 0) == 1:
                                                    pq_owners = {
                                                        o.strip().lower()
                                                        for o in str(pq_row[1] or "").split(",")
                                                        if o.strip()
                                                    }
                                                    if (not pq_owners) or (ex_up in pq_owners):
                                                        ProvenanceStore.transfer_child_leaf(self._conn, (eff_prov_owner, float(now), clean_cmh))
                                                        ProvenanceStore.delete_purge(self._conn, clean_cmh)
                                        ProvenanceStore.upsert_child_leaf(self._conn, (clean_cmh, eff_prov_owner, float(now)))
                                        cmh_row = ProvenanceStore.select_uploader_any(self._conn, clean_cmh).fetchone()
                                        if cmh_row and str(cmh_row[0] or "").strip().lower() == eff_prov_owner:
                                            ProvenanceStore.delete_purge(self._conn, clean_cmh)
                            ProvenanceStore.bump_pin_generation(self._conn)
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
        ip_key = normalize_rate_limit_ip_key(client_ip).lower() if str(client_ip or "").strip() else ""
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
                row = ProvenanceStore.select_authoritative_uploader(self._conn, mh).fetchone()
                if row and row[0]:
                    existing_prov = str(row[0]).strip().lower()
            earliest_verified_sha: str | None = None
            sha_erased_blocked = False
            if sha:
                s_rows = ProvenanceStore.select_direct_uploaders_by_sha(self._conn, sha).fetchall()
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
                ProvenanceStore.upsert_upload(self._conn, (mh, eff_prov_owner, float(ts), sha, ProvenanceStore.DIRECT if sha else ProvenanceStore.CHILD))
            if mh:
                ProvenanceStore.delete_purge(self._conn, mh)
            ProvenanceStore.bump_pin_generation(self._conn)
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
            ProvenanceStore.backfill_unverified_many(self._conn, rows)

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
            sha_v = (ProvenanceStore.DIRECT if sha else ProvenanceStore.CHILD) if sha_verified else ProvenanceStore.UNVERIFIED
        else:
            raw_v = int(sha_verified)
            if raw_v <= ProvenanceStore.UNVERIFIED:
                sha_v = ProvenanceStore.UNVERIFIED
            elif raw_v == ProvenanceStore.CHILD or not sha:
                sha_v = ProvenanceStore.CHILD
            else:
                sha_v = ProvenanceStore.DIRECT
        with self._lock, _sqlite_write_tx(self._conn):
            ProvenanceStore.upsert_explicit(self._conn, (mh, up, ts, sha, sha_v))

    def get_upload_provenance(self, multihash: str) -> str | None:
        """Return gateway-verified (sha_verified > 0) uploader address for multihash, ignoring unverified on-chain backfills (SW-V7-S2-L02)."""
        mh = str(multihash or "").strip()
        if not mh:
            return None
        with self._lock:
            row = ProvenanceStore.select_authoritative_uploader(self._conn, mh).fetchone()
        if row and row[0]:
            return str(row[0]).strip().lower()
        return None

    def get_upload_provenance_with_verified(self, multihash: str) -> tuple[str, bool] | None:
        """Return (uploader_lower, is_gateway_sha_verified) so callers distinguish SIWE uploads (sha_verified=1) from on-chain backfills (sha_verified=0) (V5-S2-M1)."""
        mh = str(multihash or "").strip()
        if not mh:
            return None
        with self._lock:
            row = ProvenanceStore.select_uploader_level(self._conn, mh).fetchone()
        if row and row[0]:
            return str(row[0]).strip().lower(), bool(row[1])
        return None

    def get_upload_provenance_by_sha(self, sha256_hex: str) -> str | None:
        """Return earliest cryptographically gateway-verified (sha_verified = 1) uploader for sha256_hex."""
        sha = _normalize_sha256_hex(sha256_hex)
        if not sha:
            return None
        with self._lock:
            row = ProvenanceStore.select_first_direct_uploader_by_sha(self._conn, sha).fetchone()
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

    def _verify_mint_state_cid_ownership_locked(self, mh: str, up_l: str) -> int:
        """
        IPFS-06: Verify caller `up_l` owns `mh` on this gateway (via authoritative upload_provenance
        or pending_uploads), reject GDPR-erased SHAs, and return the immutable upload origin timestamp
        so rotating `mintSessionId` can never bypass finite `max_commit_hold_sec` and unauthorized
        callers can never hijack another uploader's pin or use `resume_check_and_hold` as a Kubo oracle.
        """
        prov_row = ProvenanceStore.select_details(self._conn, mh).fetchone()
        auth_prov = None
        prov_sha = ""
        if prov_row and prov_row[0]:
            prov_owner = str(prov_row[0]).strip().lower()
            prov_sha = _normalize_sha256_hex(prov_row[1])
            if int(prov_row[2] or 0) > ProvenanceStore.UNVERIFIED:
                auth_prov = prov_owner
                if auth_prov != up_l:
                    raise PermissionError("CID multihash upload provenance belongs to another uploader.")

        pend_rows = self._conn.execute(
            "SELECT uploader, uploaded_at, sha256 FROM pending_uploads WHERE multihash = ?",
            (mh,),
        ).fetchall()
        my_pend_ts: list[int] = []
        shas_to_check: set[str] = {prov_sha} if prov_sha else set()
        if pend_rows:
            for r_up, r_ts, r_sha in pend_rows:
                ru = str(r_up or "").strip().lower()
                if ru == up_l:
                    my_pend_ts.append(int(r_ts))
                if r_sha:
                    ns = _normalize_sha256_hex(r_sha)
                    if ns:
                        shas_to_check.add(ns)
            if not my_pend_ts and auth_prov != up_l:
                raise PermissionError("CID pending upload belongs to another uploader.")
        elif auth_prov != up_l:
            raise PermissionError("CID was not uploaded to this gateway by this account.")

        for sha_c in shas_to_check:
            er = self._conn.execute(
                "SELECT 1 FROM gdpr_erased_shas WHERE sha256 = ? LIMIT 1",
                (sha_c,),
            ).fetchone()
            if er is not None:
                raise PermissionError("CID content was permanently erased under GDPR Art. 17.")

        if my_pend_ts:
            return max(my_pend_ts)
        tr_row = self._conn.execute(
            "SELECT MAX(pinned_at) FROM tracked_pins WHERE multihash = ?",
            (mh,),
        ).fetchone()
        if tr_row and tr_row[0] is not None:
            return int(tr_row[0])
        cr_row = ProvenanceStore.select_created_at(self._conn, mh).fetchone()
        if cr_row and cr_row[0] is not None:
            return int(float(cr_row[0]))
        return 0

    def _enforce_mint_session_capacity_locked(
        self, sess_id: str, cids: list[str] | tuple[str, ...], up_l: str, now_i: int
    ) -> None:
        ProvenanceStore.prune_expired_upload_sessions(self._conn, now_i)
        if not ProvenanceStore.has_active_session_id_for_uploader(self._conn, sess_id, up_l, now_i):
            if ProvenanceStore.count_active_upload_sessions_for_uploader(self._conn, up_l, now_i) >= 64:
                raise self._MintSessionCapacityError("Per-uploader active mint session cap reached; retry shortly.")
        unique_cids = list(dict.fromkeys(str(c).strip() for c in (cids or []) if str(c or "").strip()))
        existing_rows = ProvenanceStore.count_existing_active_upload_session_rows(
            self._conn, sess_id, up_l, unique_cids, now_i
        )
        new_rows_needed = max(0, len(unique_cids) - existing_rows)
        if new_rows_needed > 0:
            if ProvenanceStore.count_active_upload_sessions_total(self._conn, now_i) + new_rows_needed > 4096:
                raise self._MintSessionCapacityError("Global active mint session cap reached; retry shortly.")

    def upsert_mint_session_state(
        self,
        mint_session_id: str,
        cids: list[str] | tuple[str, ...],
        uploader: str,
        mint_stage: str = "uploaded",
        *,
        commit_hash: str = "",
        commit_tx_hash: str = "",
        register_tx_hash: str = "",
        hold_sec: int = DEFAULT_ORPHAN_PIN_TTL_SEC,
        max_commit_hold_sec: int = DEFAULT_MAX_COMMIT_HOLD_SEC,
        now_ts: int | None = None,
    ) -> dict:
        """
        IPFS-06: Track per-(mint_session_id, cid) pin holds with strict caller ownership enforcement,
        bounded session counts, and finite `max_commit_hold_sec` anchored to the immutable upload origin
        timestamp (so rotating `mintSessionId` can never extend holds infinitely).
        """
        sess_id = str(mint_session_id or "").strip()
        up_l = str(uploader or "").strip().lower()
        stage = str(mint_stage or "uploaded").strip().lower()
        if not sess_id or len(sess_id) > 128 or not up_l:
            raise ValueError("Valid mint_session_id and uploader are required.")
        valid_cids: list[tuple[str, str]] = []
        seen_clean_cids: set[str] = set()
        for raw_c in (cids or []):
            clean_c = validate_cid(str(raw_c or "").strip())
            if clean_c in seen_clean_cids:
                continue
            mh = _try_canonical_multihash(clean_c) or ""
            if mh:
                seen_clean_cids.add(clean_c)
                valid_cids.append((clean_c, mh))
        now_i = int(time.time() if now_ts is None else now_ts)
        eff_hold = max(1, int(hold_sec))
        eff_max_hold = max(eff_hold, int(max_commit_hold_sec))
        mhs = [mh for _, mh in valid_cids]

        with self.pin_lock_pool.acquire_multihashes(mhs):
            with self._lock, _sqlite_write_tx(self._conn):
                if stage in ("cancelled", "abandoned", "registered", "failed"):
                    cur = ProvenanceStore.delete_upload_session_rows(
                        self._conn,
                        sess_id,
                        up_l,
                        [c for c, _ in valid_cids] if valid_cids else None,
                    )
                    return {
                        "mintSessionId": sess_id,
                        "mintStage": stage,
                        "released": int(cur.rowcount or 0),
                        "holdUntil": 0,
                    }
                if not valid_cids:
                    raise ValueError("At least one valid CID is required for active mint session hold.")
                ProvenanceStore.prune_expired_upload_sessions(self._conn, now_i)
                min_hold_until: int | None = None
                pending_writes: list[tuple] = []
                for clean_c, mh in valid_cids:
                    origin_ts = self._verify_mint_state_cid_ownership_locked(mh, up_l)
                    prev = ProvenanceStore.select_upload_session_created_at(self._conn, sess_id, clean_c).fetchone()
                    if prev is not None and str(prev[1] or "").strip().lower() != up_l:
                        raise PermissionError("Mint session ID is owned by another uploader.")
                    prev_created = int(prev[0]) if prev is not None else now_i
                    orig_created = min(prev_created, origin_ts) if origin_ts > 0 else prev_created
                    hold_until = min(now_i + eff_hold, orig_created + eff_max_hold)
                    if hold_until <= now_i:
                        ProvenanceStore.delete_upload_session_rows(
                            self._conn, sess_id, up_l, [c for c, _ in valid_cids]
                        )
                        raise ValueError("Maximum commit hold window expired for CID.")
                    pending_writes.append(
                        (
                            sess_id,
                            clean_c,
                            mh,
                            up_l,
                            stage,
                            str(commit_hash or "")[:128],
                            str(commit_tx_hash or "")[:128],
                            str(register_tx_hash or "")[:128],
                            orig_created,
                            now_i,
                            hold_until,
                        )
                    )
                    if min_hold_until is None or hold_until < min_hold_until:
                        min_hold_until = hold_until
                self._enforce_mint_session_capacity_locked(sess_id, [c for c, _ in valid_cids], up_l, now_i)
                for row_params in pending_writes:
                    ProvenanceStore.upsert_upload_session(self._conn, row_params)
                return {
                    "mintSessionId": sess_id,
                    "mintStage": stage,
                    "heldCount": len(valid_cids),
                    "holdUntil": int(min_hold_until or 0),
                }

    def resume_check_and_hold(
        self,
        mint_session_id: str,
        cids: list[str] | tuple[str, ...],
        uploader: str,
        *,
        kubo_adapter=None,
        commit_hash: str = "",
        commit_tx_hash: str = "",
        hold_sec: int = DEFAULT_ORPHAN_PIN_TTL_SEC,
        max_commit_hold_sec: int = DEFAULT_MAX_COMMIT_HOLD_SEC,
        now_ts: int | None = None,
    ) -> dict:
        """
        IPFS-06: Atomically synchronize resume-mint pin check & lease extension with GdprErasureReconciler
        under `_MultihashPinLockPool` (sorted multihash order). Verifies strict CID ownership BEFORE
        querying Kubo (zero pin-existence oracle) and keeps `pending_uploads.uploaded_at` immutable so
        finite `max_commit_hold_sec` is enforced to the exact second.
        """
        sess_id = str(mint_session_id or "").strip()
        up_l = str(uploader or "").strip().lower()
        if not sess_id or len(sess_id) > 128 or not up_l:
            raise ValueError("Valid mint_session_id and uploader are required.")
        valid_cids: list[tuple[str, str]] = []
        seen_clean_cids: set[str] = set()
        for raw_c in (cids or []):
            clean_c = validate_cid(str(raw_c or "").strip())
            if clean_c in seen_clean_cids:
                continue
            mh = _try_canonical_multihash(clean_c) or ""
            if mh:
                seen_clean_cids.add(clean_c)
                valid_cids.append((clean_c, mh))
        if not valid_cids:
            raise ValueError("At least one valid CID is required for resume_check_and_hold.")
        adapter = kubo_adapter if kubo_adapter is not None else self._kubo_adapter
        now_i = int(time.time() if now_ts is None else now_ts)
        eff_hold = max(1, int(hold_sec))
        eff_max_hold = max(eff_hold, int(max_commit_hold_sec))
        sorted_mhs = sorted({mh for _, mh in valid_cids})

        with self.pin_lock_pool.acquire_multihashes(sorted_mhs):
            # Verify caller ownership & session bounds STRICTLY BEFORE touching Kubo (closes pin-existence oracle!)
            with self._lock:
                for clean_c, mh in valid_cids:
                    self._verify_mint_state_cid_ownership_locked(mh, up_l)
                    prev_chk = ProvenanceStore.select_upload_session_created_at(self._conn, sess_id, clean_c).fetchone()
                    if prev_chk is not None and str(prev_chk[1] or "").strip().lower() != up_l:
                        raise PermissionError("Mint session ID is owned by another uploader.")
                for mh in sorted_mhs:
                    self._session_inflight_mhs[mh] = int(self._session_inflight_mhs.get(mh, 0)) + 1
            try:
                live_pin_cids: set[str] | None = None
                live_pin_mhs: set[str] | None = None
                if adapter is not None:
                    list_fn = getattr(adapter, "list_recursive_pins", None)
                    if callable(list_fn):
                        try:
                            raw_pins = list(list_fn() or [])
                            if any(not isinstance(pc, str) for pc in raw_pins):
                                raise TypeError("Non-string pin entry returned by Kubo list_recursive_pins.")
                            live_pin_cids = set(raw_pins)
                            live_pin_mhs = {
                                m for m in (_try_canonical_multihash(pc) for pc in raw_pins) if m
                            }
                        except Exception as exc:
                            _log_gateway_error("Upstream Kubo list_recursive_pins failed during mint-state resume", exc)
                            raise self._UpstreamStorageError("Upstream storage unavailable.") from exc
                missing: list[str] = []
                for clean_c, mh in valid_cids:
                    if live_pin_cids is not None:
                        if clean_c not in live_pin_cids and (live_pin_mhs is None or mh not in live_pin_mhs):
                            missing.append(clean_c)
                    elif adapter is not None and callable(getattr(adapter, "has_pin", None)):
                        try:
                            has_p = bool(adapter.has_pin(clean_c))
                        except Exception as exc:
                            _log_gateway_error(
                                f"Upstream Kubo has_pin failed during mint-state resume for CID {clean_c[:32]}",
                                exc,
                            )
                            raise self._UpstreamStorageError("Upstream storage unavailable.") from exc
                        if not has_p:
                            missing.append(clean_c)

                with self._lock, _sqlite_write_tx(self._conn):
                    if missing:
                        ProvenanceStore.delete_upload_session_rows(
                            self._conn, sess_id, up_l, [c for c, _ in valid_cids]
                        )
                        return {
                            "mintSessionId": sess_id,
                            "pinsAlive": False,
                            "missingCids": missing,
                            "holdUntil": 0,
                        }
                    self._enforce_mint_session_capacity_locked(sess_id, [c for c, _ in valid_cids], up_l, now_i)
                    # Verify none of the session entries have exceeded finite max_commit_hold_sec
                    min_hold_until: int | None = None
                    computed_holds: list[tuple[str, str, int, int]] = []
                    for clean_c, mh in valid_cids:
                        origin_ts = self._verify_mint_state_cid_ownership_locked(mh, up_l)
                        prev = ProvenanceStore.select_upload_session_created_at(self._conn, sess_id, clean_c).fetchone()
                        if prev is not None and str(prev[1] or "").strip().lower() != up_l:
                            raise PermissionError("Mint session ID is owned by another uploader.")
                        prev_created = int(prev[0]) if prev is not None else now_i
                        orig_created = min(prev_created, origin_ts) if origin_ts > 0 else prev_created
                        hold_until = min(now_i + eff_hold, orig_created + eff_max_hold)
                        if hold_until <= now_i:
                            missing.append(clean_c)
                        computed_holds.append((clean_c, mh, orig_created, hold_until))
                        if min_hold_until is None or hold_until < min_hold_until:
                            min_hold_until = hold_until
                    if missing:
                        ProvenanceStore.delete_upload_session_rows(
                            self._conn, sess_id, up_l, [c for c, _ in valid_cids]
                        )
                        return {
                            "mintSessionId": sess_id,
                            "pinsAlive": False,
                            "missingCids": missing,
                            "holdUntil": 0,
                            "reason": "max_commit_hold_expired",
                        }
                    for clean_c, mh, orig_created, hold_until in computed_holds:
                        ProvenanceStore.upsert_upload_session(
                            self._conn,
                            (
                                sess_id,
                                clean_c,
                                mh,
                                up_l,
                                "committed",
                                str(commit_hash or "")[:128],
                                str(commit_tx_hash or "")[:128],
                                "",
                                orig_created,
                                now_i,
                                hold_until,
                            ),
                        )
                    return {
                        "mintSessionId": sess_id,
                        "pinsAlive": True,
                        "missingCids": [],
                        "holdUntil": int(min_hold_until or 0),
                    }
            finally:
                with self._lock:
                    for mh in sorted_mhs:
                        rem = int(self._session_inflight_mhs.get(mh, 0)) - 1
                        if rem <= 0:
                            self._session_inflight_mhs.pop(mh, None)
                        else:
                            self._session_inflight_mhs[mh] = rem

    def check_registered_pins(
        self,
        data_id: int | str,
        cids: list[str] | tuple[str, ...],
        uploader: str,
        *,
        kubo_adapter=None,
        registry_adapter=None,
    ) -> dict:
        """
        IPFS-06: Read-only 3-CID pin verification for an already-registered on-chain dataset.
        Queries on-chain ownership & anchored CIDs via `registry_adapter` (never requiring
        upload_provenance or upload_sessions), then inspects Kubo recursive pins under short-lived
        _MultihashPinLockPool lock without mutating SQLite or checking hold_until.
        """
        up_l = str(uploader or "").strip().lower()
        if not up_l:
            raise ValueError("Valid uploader is required.")
        if isinstance(data_id, bool) or data_id is None or isinstance(data_id, float):
            raise ValueError("Positive integer dataId is required for check_registered_pins.")
        if isinstance(data_id, str) and not data_id.strip().isdigit():
            raise ValueError("Positive integer dataId is required for check_registered_pins.")
        try:
            did = int(data_id)
        except Exception as exc:
            raise ValueError("Positive integer dataId is required for check_registered_pins.") from exc
        if did <= 0 or did >= (1 << 256):
            raise ValueError("Positive integer dataId is required for check_registered_pins.")

        valid_cids: list[tuple[str, str]] = []
        seen_clean_cids: set[str] = set()
        for raw_c in (cids or []):
            clean_c = validate_cid(str(raw_c or "").strip())
            if clean_c in seen_clean_cids:
                continue
            mh = _try_canonical_multihash(clean_c) or ""
            if mh:
                seen_clean_cids.add(clean_c)
                valid_cids.append((clean_c, mh))
        if not valid_cids or len(valid_cids) > 16:
            raise ValueError("Field 'cids' must contain 1..16 valid canonical CIDs.")

        if registry_adapter is None:
            raise self._UpstreamStorageError("Registry adapter unavailable.")

        get_dataset_fn = getattr(registry_adapter, "get_dataset", None)
        get_genomic_fn = getattr(registry_adapter, "get_genomic_data", None)
        query_fn = get_dataset_fn if callable(get_dataset_fn) else get_genomic_fn if callable(get_genomic_fn) else None
        if query_fn is None:
            raise self._UpstreamStorageError("Registry adapter unavailable.")

        try:
            ds = query_fn(did)
        except Exception as exc:
            err_l = str(exc).lower()
            if "datanotfound" in err_l or "execution reverted" in err_l:
                raise PermissionError("Dataset is not registered on-chain.") from exc
            _log_gateway_error(f"Upstream RPC dataset lookup failed for dataId={did}", exc)
            raise self._UpstreamStorageError("Upstream RPC unavailable.") from exc

        if not isinstance(ds, dict) or int(ds.get("dataId") or 0) <= 0:
            raise PermissionError("Dataset is not registered on-chain.")

        current_owner = str(ds.get("currentOwner") or "").strip().lower()
        original_creator = str(ds.get("originalCreator") or "").strip().lower()
        if not original_creator and up_l != current_owner:
            token_id = int(ds.get("tokenId") or 0)
            get_creator_fn = getattr(registry_adapter, "get_original_creator", None)
            if token_id > 0 and callable(get_creator_fn):
                try:
                    original_creator = str(get_creator_fn(token_id) or "").strip().lower()
                except Exception as exc:
                    _log_gateway_error(f"Upstream RPC creator lookup failed for tokenId={token_id}", exc)
                    raise self._UpstreamStorageError("Upstream RPC unavailable.") from exc

        allowed_owners = {a for a in (current_owner, original_creator) if a}
        if not allowed_owners or up_l not in allowed_owners:
            raise PermissionError("Caller is not authorized for this registered dataset.")

        ds_cids = [
            str(ds.get("rawCid") or ds.get("rawCiphertextCid") or "").strip(),
            str(ds.get("summaryCid") or ds.get("summaryCiphertextCid") or "").strip(),
            str(ds.get("metadataCid") or "").strip(),
        ]
        allowed_cids = {c for c in ds_cids if c}
        allowed_mhs = {m for m in (_try_canonical_multihash(c) for c in allowed_cids) if m}
        for clean_c, mh in valid_cids:
            if (mh not in allowed_mhs) and (clean_c not in allowed_cids):
                raise PermissionError("Requested CID does not belong to this registered dataset.")

        ds_valid_cids: list[tuple[str, str]] = []
        seen_ds_mhs: set[str] = set()
        for dc in ds_cids:
            if not dc:
                continue
            dmh = _try_canonical_multihash(dc)
            if not dmh:
                raise self._UpstreamStorageError("Incomplete or malformed on-chain dataset CID bundle.")
            if dmh not in seen_ds_mhs:
                seen_ds_mhs.add(dmh)
                ds_valid_cids.append((dc, dmh))
        if len(ds_valid_cids) < 3:
            raise self._UpstreamStorageError("Incomplete on-chain dataset CID bundle (expected 3 distinct CIDs).")

        adapter = kubo_adapter if kubo_adapter is not None else self._kubo_adapter
        if adapter is None:
            raise self._UpstreamStorageError("Upstream storage unavailable.")

        sorted_mhs = sorted({mh for _, mh in ds_valid_cids} | {mh for _, mh in valid_cids})
        with self.pin_lock_pool.acquire_multihashes(sorted_mhs):
            live_pin_cids: set[str] | None = None
            live_pin_mhs: set[str] | None = None
            list_fn = getattr(adapter, "list_recursive_pins", None)
            has_pin_fn = getattr(adapter, "has_pin", None)
            if callable(list_fn):
                try:
                    raw_pins = list(list_fn() or [])
                    if any(not isinstance(pc, str) for pc in raw_pins):
                        raise TypeError("Non-string pin entry returned by Kubo list_recursive_pins.")
                    live_pin_cids = set(raw_pins)
                    live_pin_mhs = {
                        m for m in (_try_canonical_multihash(pc) for pc in raw_pins) if m
                    }
                except Exception as exc:
                    _log_gateway_error("Upstream Kubo list_recursive_pins failed during check_registered_pins", exc)
                    raise self._UpstreamStorageError("Upstream storage unavailable.") from exc
            elif not callable(has_pin_fn):
                raise self._UpstreamStorageError("Upstream storage unavailable.")

            missing: list[str] = []
            for clean_c, mh in ds_valid_cids:
                if live_pin_cids is not None:
                    if clean_c not in live_pin_cids and (live_pin_mhs is None or mh not in live_pin_mhs):
                        missing.append(clean_c)
                else:
                    try:
                        has_p = bool(has_pin_fn(clean_c))
                    except Exception as exc:
                        _log_gateway_error(
                            f"Upstream Kubo has_pin failed during check_registered_pins for CID {clean_c[:32]}",
                            exc,
                        )
                        raise self._UpstreamStorageError("Upstream storage unavailable.") from exc
                    if not has_p:
                        missing.append(clean_c)

        pins_alive = len(missing) == 0
        return {
            "dataId": did,
            "ipfsStatus": "available" if pins_alive else "missing",
            "pinsAlive": pins_alive,
            "missingCids": missing,
        }

    def handle_mint_state_payload(
        self,
        uploader: str,
        payload: dict,
        *,
        kubo_adapter=None,
        registry_adapter=None,
        default_hold_sec: int = DEFAULT_ORPHAN_PIN_TTL_SEC,
        max_commit_hold_sec: int = DEFAULT_MAX_COMMIT_HOLD_SEC,
        now_ts: int | None = None,
    ) -> tuple[int, dict]:
        """Validate and dispatch POST /api/v0/upload/mint-state JSON body (keeps server.py compact)."""
        if not isinstance(payload, dict):
            return 400, {"error": "Expected JSON object body for mint-state."}
        sess_id = str(payload.get("mintSessionId") or payload.get("mint_session_id") or "").strip()
        action = str(payload.get("action") or "state").strip().lower()
        raw_cids = payload.get("cids")
        cids = [] if raw_cids is None else raw_cids
        if not isinstance(cids, list) or len(cids) > 16:
            return 400, {"error": "Field 'cids' must be a list of 1..16 canonical CIDs."}
        req_hold = payload.get("holdSec")
        eff_hold = default_hold_sec
        if req_hold is not None:
            if isinstance(req_hold, bool):
                return 400, {"error": "Invalid holdSec parameter."}
            try:
                eff_hold = max(1, min(int(req_hold), int(max_commit_hold_sec)))
            except Exception:
                return 400, {"error": "Invalid holdSec parameter."}
        try:
            if action == "check_registered_pins":
                raw_did = payload.get("dataId") if "dataId" in payload else payload.get("data_id")
                res = self.check_registered_pins(
                    raw_did,
                    cids,
                    uploader,
                    kubo_adapter=kubo_adapter,
                    registry_adapter=registry_adapter,
                )
                return 200, res
            if action == "resume_check_and_hold":
                res = self.resume_check_and_hold(
                    sess_id,
                    cids,
                    uploader,
                    kubo_adapter=kubo_adapter,
                    commit_hash=str(payload.get("commitHash") or ""),
                    commit_tx_hash=str(payload.get("commitTxHash") or ""),
                    hold_sec=eff_hold,
                    max_commit_hold_sec=max_commit_hold_sec,
                    now_ts=now_ts,
                )
                return 200, res
            stage = str(payload.get("mintStage") or payload.get("stage") or "uploaded").strip().lower()
            res = self.upsert_mint_session_state(
                sess_id,
                cids,
                uploader,
                stage,
                commit_hash=str(payload.get("commitHash") or ""),
                commit_tx_hash=str(payload.get("commitTxHash") or ""),
                register_tx_hash=str(payload.get("registerTxHash") or ""),
                hold_sec=eff_hold,
                max_commit_hold_sec=max_commit_hold_sec,
                now_ts=now_ts,
            )
            return 200, res
        except PermissionError as perr:
            return 403, {"error": str(perr)}
        except self._MintSessionCapacityError as cerr:
            return 429, {"error": str(cerr)}
        except self._UpstreamStorageError:
            return 502, {"error": "Upstream storage unavailable."}
        except ValueError as verr:
            return 400, {"error": str(verr)}
        except Exception as exc:
            _log_gateway_error("Unexpected mint-state payload error", exc)
            return 502, {"error": "Upstream storage unavailable."}

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
