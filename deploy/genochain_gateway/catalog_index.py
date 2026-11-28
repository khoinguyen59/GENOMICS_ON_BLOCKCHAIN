"""GenoChain gateway — Public metadata catalog index and dataset ownership helpers.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import time
import threading
from collections import OrderedDict
from ._common import DEFAULT_CATALOG_WAIT_TIMEOUT_SEC
from .cid import _normalize_sha256_hex, _try_canonical_multihash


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
