"""GenoChain gateway — GDPR Art. 17 erasure reconciler and orphan-pin GC.

Split from the original single-file `deploy/ipfs_access_gateway.py` (Wave 10 RC4 Phase 3a, AST-identical),
then Phase 3b routed every provenance SQL statement through `provenance_store.ProvenanceStore`,
verified by scripts/audit/verify_gateway_split_ast.py --allow-delta (verbatim SQL parity).
"""
import time
import hashlib
import threading
from ._common import (
    DEFAULT_ORPHAN_PIN_TTL_SEC,
    MAX_STREAM_BYTES,
    REORG_LOOKBACK_BLOCKS,
    STREAM_CHUNK_BYTES,
    _log_gateway_error,
)
from .cid import (
    _normalize_sha256_hex,
    _try_canonical_multihash,
    extract_canonical_multihash,
    validate_cid,
)
from .provenance_store import (
    ProvenanceStore,
    _MultihashPinLockPool,
    _ensure_column,
    _open_sqlite_db,
    _sqlite_write_tx,
)
from .upload_limiter import UploadRateLimiter
from .catalog_index import PublicMetadataCatalogIndex, _resolve_item_original_creator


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
        self._pin_lock_pool = (
            upload_limiter.pin_lock_pool
            if (upload_limiter is not None and hasattr(upload_limiter, "pin_lock_pool"))
            else _MultihashPinLockPool()
        )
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
                ProvenanceStore.create_meta_table(self._conn)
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
            meta = dict(ProvenanceStore.select_meta_all(self._conn).fetchall())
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
            row = ProvenanceStore.select_meta_value(self._conn, "gc_generation").fetchone()
            db_gen = int(row[0]) if row and str(row[0]).lstrip("-").isdigit() else 0
            new_gen = max(self._gc_generation, db_gen) + 1
            self._gc_generation = new_gen
            self._gc_pending = True
            ProvenanceStore.upsert_meta_many(self._conn, [("gc_pending", "1"), ("gc_generation", str(new_gen))])
            return new_gen

    def _read_gc_generation_locked(self) -> tuple[bool, int]:
        rows = dict(
            ProvenanceStore.select_gc_state(self._conn).fetchall()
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
            ProvenanceStore.upsert_meta_many(self._conn, pairs)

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
                    ProvenanceStore.delete_by_multihashes(self._conn, [(m,) for m in multihashes])
                if shas:
                    ProvenanceStore.delete_by_shas(self._conn, [(s,) for s in shas])

    def _get_upload_provenance_map(self, multihashes: set[str]) -> dict[str, str]:
        if not multihashes:
            return {}
        out: dict[str, str] = {}
        with self._lock:
            for mh in multihashes:
                row = ProvenanceStore.select_authoritative_uploader(self._conn, mh).fetchone()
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
                rows = ProvenanceStore.select_direct_uploaders_by_sha(self._conn, sha).fetchall()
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
            row = ProvenanceStore.select_details(self._conn, mh).fetchone()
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
                if p_ver > ProvenanceStore.UNVERIFIED and p_up and p_up not in ds_idents:
                    continue
                if p_ver == ProvenanceStore.DIRECT and p_sha != expected_sha:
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
                for (mh_val,) in ProvenanceStore.select_direct_multihashes_by_sha(self._conn, sha).fetchall():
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
                    for pmh, pup in ProvenanceStore.select_authoritative_uploaders_in(self._conn, tuple(chunk)).fetchall():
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
            if pin_gen_before is not None and ProvenanceStore.read_pin_generation(self._conn) != pin_gen_before:
                return 0, False
            for lmh in leaf_mhs:
                live_owners = live_owners_by_mh.get(lmh)
                if not live_owners:
                    continue
                row = ProvenanceStore.select_uploader_level(self._conn, lmh).fetchone()
                if row is None or int(row[1] or 0) != ProvenanceStore.CHILD:
                    continue
                cur_up = str(row[0] or "").strip().lower()
                if not cur_up or cur_up in live_owners:
                    continue
                pref = (preferred_owner_by_mh or {}).get(lmh)
                new_owner = pref if (pref and pref in live_owners) else sorted(live_owners)[0]
                cur = ProvenanceStore.transfer_child_leaf_from(self._conn, (new_owner, now_f, lmh, cur_up))
                if cur.rowcount and cur.rowcount > 0:
                    ProvenanceStore.delete_leaf_purge(self._conn, lmh)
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
                    row = ProvenanceStore.select_created_at(self._conn, mh_s).fetchone()
                    existing_ts = float(row[0]) if row and row[0] is not None else 0.0
                    cap_ts = max(now_f, existing_ts)
                existing_q = ProvenanceStore.select_purge(self._conn, mh_s).fetchone()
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
                    ProvenanceStore.update_purge(self._conn, (merged_ts, merged_leaf, merged_owner_f, mh_s))
                else:
                    owner_tokens = {o.strip().lower() for o in eff_owner_f.split(",") if o.strip()}
                    norm_owner_f = ",".join(sorted(owner_tokens)) if leaf_flag == 1 else ""
                    ProvenanceStore.insert_purge(self._conn, (mh_s, cap_ts, leaf_flag, norm_owner_f))

    def _flush_pending_provenance_purges(self) -> int:
        """
        Delete queued upload_provenance rows ONLY AFTER Kubo repo/gc physically purged blocks,
        while preserving provenance for any multihash concurrently re-pinned, pending, or
        referenced by an active non-revoked on-chain dataset owned/created by that uploader.
        """
        with self._lock:
            pending_rows = ProvenanceStore.select_all_purges(self._conn).fetchall()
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
                pin_gen_before = ProvenanceStore.read_pin_generation(self._conn)
            still_ref_leaf_mhs, still_ref_leaf_ok = self._collect_still_referenced_mhs(
                out_owners_by_mh=still_ref_leaf_owners,
                out_preferred_owner_by_mh=still_ref_leaf_preferred,
            )

        flushed = 0
        now_f = float(self._now_fn())
        with self._lock, _sqlite_write_tx(self._conn):
            rows = ProvenanceStore.select_all_purges(self._conn).fetchall()
            if not rows:
                return 0
            pin_gen_after = ProvenanceStore.read_pin_generation(self._conn) if checked_leaf_mhs else 0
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
                prov_row = ProvenanceStore.select_details(self._conn, mh_s).fetchone()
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
                    prov_ver > ProvenanceStore.UNVERIFIED
                    and not unauthorized_erased_alias
                    and bool(prov_up and prov_up in anchored_owners_by_mh.get(mh_s, set()))
                )
                if still_pinned is None and still_pending is None and not has_authorized_active_anchor:
                    if is_leaf_only:
                        if mh_s not in still_ref_leaf_mhs and bool(prov_up) and (
                            prov_ver == ProvenanceStore.CHILD
                            or (prov_ver == ProvenanceStore.UNVERIFIED and (not allowed_leaf_owners or prov_up in allowed_leaf_owners))
                        ):
                            cur = ProvenanceStore.delete_non_direct_owned_before(self._conn, (mh_s, prov_up, q_ts))
                            if cur.rowcount and cur.rowcount > 0:
                                flushed += 1
                        elif mh_s in still_ref_leaf_mhs and prov_ver == ProvenanceStore.CHILD and bool(prov_up):
                            # SW-V7-S2-M02 T4d + TW-V8-S2-L01: Shared leaf is still referenced by another live owner's root;
                            # transfer upload_provenance away from the revoked/transferred-out uploader to the lowest active
                            # dataId's current live nftOwner so multi-hop transfers never strand a sha_verified=2 leaf.
                            live_owners = still_ref_leaf_owners.get(mh_s) or set()
                            if live_owners and prov_up not in live_owners:
                                pref_owner = still_ref_leaf_preferred.get(mh_s)
                                new_owner = (
                                    pref_owner if (pref_owner and pref_owner in live_owners) else sorted(live_owners)[0]
                                )
                                ProvenanceStore.transfer_child_leaf_from(self._conn, (new_owner, now_f, mh_s, prov_up))
                    else:
                        ProvenanceStore.delete_created_before(self._conn, (mh_s, q_ts))
                        flushed += 1
                ProvenanceStore.delete_purge_queued_before(self._conn, (mh_s, q_ts))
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
                # IPFS-06 + L3-L2 + Swarm L3-F03: Synchronize orphan-pin check + Kubo unpin_cid +
                # post-unpin TOCTOU re-check under the shared per-multihash lock pool so resume_check_and_hold
                # and reconcile_orphan_uploads execute in strict atomic order per multihash!
                with self._pin_lock_pool.acquire_multihashes([mh_s] if mh_s else []):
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
                        has_active_sess_pre = ProvenanceStore.has_active_upload_session(self._conn, mh_s, now) if mh_s else False
                    if (
                        has_active_sess_pre
                        or cur_row is None
                        or int(cur_row[0]) > cutoff
                        or (mh_pre_pending is not None and mh_pre_pending[0] is not None and int(mh_pre_pending[0]) > cutoff)
                        or (mh_pre_tracked is not None and mh_pre_tracked[0] is not None and int(mh_pre_tracked[0]) > cutoff)
                    ):
                        continue
                    # Swarm L3-F03: Never unpin a multihash while an upload, rollback guard, or resume-hold is in-flight!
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
                        # IPFS-06 + L3-L2 + L3-01 + Swarm L3-F03 post-unpin TOCTOU recovery: if an identical-CID
                        # re-upload, an active pending_upload_sessions hold (even cross-process), an in-flight
                        # claim, OR an on-chain registerGenomicData anchor landed during the Kubo unpin HTTP call,
                        # restore EVERY unpinned alias immediately and skip tracked_pins deletion / provenance purge!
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
                            has_active_sess_post = (
                                ProvenanceStore.has_active_upload_session(self._conn, mh_s, now) if mh_s else False
                            )
                        concurrently_refreshed = (
                            has_active_sess_post
                            or (post_pending is not None and int(post_pending[0]) > cutoff)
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

        with self._lock, _sqlite_write_tx(self._conn):
            ProvenanceStore.prune_expired_upload_sessions(self._conn, now)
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
                orphan_pin_gen_before = ProvenanceStore.read_pin_generation(self._conn)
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
                        leaf_pin_gen_before = ProvenanceStore.read_pin_generation(self._conn)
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
