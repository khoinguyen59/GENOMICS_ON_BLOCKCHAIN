"""GenoChain gateway — Web3 GenomicsRegistry read adapter.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import time
import threading
from web3 import Web3
from ._common import (
    DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC,
    DEFAULT_LOG_CHUNK_SIZE,
    DEFAULT_MIN_UPLOAD_GENO,
    DEFAULT_MIN_UPLOAD_WEI,
    DEFAULT_ZK_VERIFIER_CACHE_TTL_SEC,
    is_block_range_limit_error,
)
from .cid import _normalize_sha256_hex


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
        "accessCount": int(raw[10]) if len(raw) > 10 else 0,
    }


VALID_BLOCK_TAGS = frozenset({"latest", "safe", "finalized"})
DISPATCHER_MAX_BUYERS_PER_SCAN = 64


class DispatcherScanDeferredError(RuntimeError):
    """Raised when GW-04 dispatcher order scan reaches its per-request buyer window cap (HTTP 503 retryable)."""


class Web3RegistryAdapter:
    """Production on-chain adapter querying GenomicsRegistry via Web3.py with fallback RPCs & configurable block tag (GW-04)."""

    def __init__(
        self,
        w3: Web3,
        registry_address: str,
        registry_abi: list,
        *,
        zk_verifier_cache_ttl_sec: float = DEFAULT_ZK_VERIFIER_CACHE_TTL_SEC,
        max_creator_cache_entries: int = 100_000,
        fallback_w3_list: list[Web3] | None = None,
        block_identifier: str = "latest",
    ):
        self.w3 = w3
        self._fallback_w3: list[Web3] = list(fallback_w3_list or [])
        norm_tag = str(block_identifier or "latest").strip().lower()
        self.block_identifier = norm_tag if norm_tag in VALID_BLOCK_TAGS else "latest"
        self.registry_address = Web3.to_checksum_address(registry_address)
        self.registry = w3.eth.contract(address=self.registry_address, abi=registry_abi)
        self._fallback_registries = [
            fw.eth.contract(address=self.registry_address, abi=registry_abi)
            for fw in self._fallback_w3
        ]
        self._abi = registry_abi
        self._cache_lock = threading.Lock()
        self._cached_payment_token: str | None = None
        self._cached_genomic_nft: str | None = None
        self._cached_escrow_engine: str | None = None
        self._cached_zk_verifier: tuple[str, float] | None = None
        self._zk_verifier_cache_ttl = max(1.0, float(zk_verifier_cache_ttl_sec))
        self._max_creator_cache_entries = max(100, int(max_creator_cache_entries))
        self._artifact_hash_cache: dict[int, tuple[str, str]] = {}
        self._empty_artifact_hash_cache: dict[int, float] = {}
        self._empty_artifact_hash_ttl = float(DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC)
        self._original_creator_cache: dict[int, str] = {}
        self._dispatcher_scan_cursors: dict[tuple[int, str], dict] = {}
        self._dispatcher_cursor_ttl = 120.0
        self._max_dispatcher_cursors = 4096
        self._pre_confirm_hook = None

    def _iter_providers(self) -> list[tuple[Web3, object]]:
        pairs: list[tuple[Web3, object]] = [(self.w3, self.registry)]
        fallback_regs = getattr(self, "_fallback_registries", None) or []
        fallback_w3s = getattr(self, "_fallback_w3", None) or []
        for fw, fr in zip(fallback_w3s, fallback_regs):
            pairs.append((fw, fr))
        return pairs

    def _call_with_fallback(self, fn):
        last_exc = None
        tag = getattr(self, "block_identifier", "latest") or "latest"
        for w3_inst, reg_inst in self._iter_providers():
            try:
                return fn(w3_inst, reg_inst, tag)
            except DispatcherScanDeferredError:
                raise
            except Exception as exc:
                err_l = str(exc).lower()
                if "datanotfound" in err_l or "execution reverted" in err_l:
                    raise
                # If a local node doesn't support 'safe'/'finalized', retry once at 'latest' before failing over
                if tag != "latest" and ("invalid block" in err_l or "unknown block" in err_l or "tag" in err_l):
                    try:
                        return fn(w3_inst, reg_inst, "latest")
                    except Exception as exc2:
                        last_exc = exc2
                        continue
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("No RPC provider configured.")

    @staticmethod
    def _call_fn(contract_fn, block_tag, tx_params: dict | None = None):
        call_tx = tx_params or None
        if block_tag is not None and block_tag != "latest":
            try:
                return contract_fn.call(call_tx, block_identifier=block_tag) if call_tx else contract_fn.call(block_identifier=block_tag)
            except TypeError:
                return contract_fn.call(call_tx) if call_tx else contract_fn.call()
        return contract_fn.call(call_tx) if call_tx else contract_fn.call()

    def is_connected(self) -> bool:
        for w3_inst, _ in self._iter_providers():
            try:
                if bool(w3_inst.is_connected()):
                    return True
            except Exception:
                continue
        return False

    def get_block_number(self) -> int:
        return int(self._call_with_fallback(lambda w3_i, _r, _t: w3_i.eth.block_number))

    def _has_fn(self, fn_name: str) -> bool:
        return any(hasattr(r.functions, fn_name) for _, r in self._iter_providers())

    def get_artifact_hashes(self, data_id: int) -> tuple[str, str, str] | None:
        """Query on-chain getArtifactHashes(dataId) -> normalized (rawDataHash, summaryHash, metadataHash)."""
        d_id = int(data_id)
        if d_id <= 0 or not self._has_fn("getArtifactHashes"):
            return None
        raw_h, sum_h, meta_h = self._call_with_fallback(
            lambda _w3, reg_i, tag: self._call_fn(reg_i.functions.getArtifactHashes(d_id), tag)
        )
        return (
            _normalize_sha256_hex(raw_h),
            _normalize_sha256_hex(sum_h),
            _normalize_sha256_hex(meta_h),
        )

    def _attach_artifact_hashes(self, item: dict) -> dict:
        d_id = int(item.get("dataId", 0))
        if d_id <= 0 or not self._has_fn("getArtifactHashes"):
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
        raw = self._call_with_fallback(
            lambda _w3, reg_i, tag: self._call_fn(reg_i.functions.getGenomicData(int(data_id)), tag)
        )
        return self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw))

    def get_all_datasets(self, page_size: int = 100) -> list[dict]:
        """Paginate all on-chain GenomicData structs (getDataItemsPaginated-first, getAllDataItems fallback)."""
        items: list[dict] = []
        if self._has_fn("getDataItemsPaginated"):
            safe_page = max(1, int(page_size))
            offset = 0
            total = None
            while total is None or offset < total:
                page_items, total_raw = self._call_with_fallback(
                    lambda _w3, reg_i, tag, off=offset: self._call_fn(
                        reg_i.functions.getDataItemsPaginated(off, safe_page), tag
                    )
                )
                total = int(total_raw)
                if not page_items:
                    break
                for raw in page_items:
                    items.append(self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw)))
                offset += len(page_items)
            return items
        if self._has_fn("getAllDataItems"):
            all_raw = self._call_with_fallback(
                lambda _w3, reg_i, tag: self._call_fn(reg_i.functions.getAllDataItems(), tag)
            )
            for raw in all_raw:
                items.append(self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw)))
        return items

    def has_active_access(self, data_id: int, buyer: str) -> bool:
        cs_buyer = Web3.to_checksum_address(buyer)
        return bool(
            self._call_with_fallback(
                lambda _w3, reg_i, tag: self._call_fn(reg_i.functions.hasActiveAccess(int(data_id), cs_buyer), tag)
            )
        )

    def _fetch_event_window(self, event_obj, start_blk: int, end_blk: int, argument_filters: dict | None = None) -> list:
        if end_blk < start_blk:
            return []
        try:
            if argument_filters:
                try:
                    return list(event_obj().get_logs(from_block=start_blk, to_block=end_blk, argument_filters=argument_filters))
                except TypeError:
                    return list(event_obj().get_logs(from_block=start_blk, to_block=end_blk))
            return list(event_obj().get_logs(from_block=start_blk, to_block=end_blk))
        except Exception as err:
            if is_block_range_limit_error(err) and end_blk > start_blk:
                mid = (start_blk + end_blk) // 2
                return self._fetch_event_window(event_obj, start_blk, mid, argument_filters) + self._fetch_event_window(
                    event_obj, mid + 1, end_blk, argument_filters
                )
            raise

    def _fetch_access_granted_window(self, reg_inst, start_blk: int, end_blk: int) -> list:
        return self._fetch_event_window(reg_inst.events.AccessGranted, start_blk, end_blk)

    @staticmethod
    def _log_pos(ev) -> tuple[int, int, int]:
        if isinstance(ev, dict):
            return (
                int(ev.get("blockNumber", 0) or 0),
                int(ev.get("transactionIndex", 0) or 0),
                int(ev.get("logIndex", 0) or 0),
            )
        return (
            int(getattr(ev, "blockNumber", 0) or 0),
            int(getattr(ev, "transactionIndex", 0) or 0),
            int(getattr(ev, "logIndex", 0) or 0),
        )

    @staticmethod
    def _event_arg(ev, *names):
        args = ev.get("args") if isinstance(ev, dict) else getattr(ev, "args", None)
        if args is None:
            return None
        for nm in names:
            if isinstance(args, dict):
                if nm in args and args[nm] is not None:
                    return args[nm]
            else:
                val = getattr(args, nm, None)
                if val is not None:
                    return val
        return None

    def _clear_dispatcher_cursor(self, cursor_key: tuple[int, str]) -> None:
        with self._cache_lock:
            self._dispatcher_scan_cursors.pop(cursor_key, None)

    def _save_dispatcher_cursor(self, cursor_key: tuple[int, str], last_pos: tuple[int, int, int], scan_head_blk: int) -> None:
        now_m = time.monotonic()
        with self._cache_lock:
            if len(self._dispatcher_scan_cursors) >= self._max_dispatcher_cursors:
                expired = [
                    k for k, v in self._dispatcher_scan_cursors.items()
                    if (now_m - float(v.get("ts", 0.0))) > self._dispatcher_cursor_ttl
                ]
                for k in expired:
                    self._dispatcher_scan_cursors.pop(k, None)
                while len(self._dispatcher_scan_cursors) >= self._max_dispatcher_cursors:
                    self._dispatcher_scan_cursors.pop(next(iter(self._dispatcher_scan_cursors)))
            self._dispatcher_scan_cursors[cursor_key] = {
                "last_pos": tuple(int(x) for x in last_pos),
                "scan_head_blk": int(scan_head_blk),
                "ts": now_m,
            }

    def _load_dispatcher_cursor(self, cursor_key: tuple[int, str]) -> dict | None:
        now_m = time.monotonic()
        with self._cache_lock:
            rec = self._dispatcher_scan_cursors.get(cursor_key)
            if not rec:
                return None
            if (now_m - float(rec.get("ts", 0.0))) > self._dispatcher_cursor_ttl:
                self._dispatcher_scan_cursors.pop(cursor_key, None)
                return None
            return dict(rec)

    def _get_escrow_engine_contract(self, w3_i, reg_i, at_blk):
        if not hasattr(reg_i.functions, "escrowEngine"):
            return None
        with self._cache_lock:
            eng_addr = self._cached_escrow_engine
        if not eng_addr:
            raw_eng = self._call_fn(reg_i.functions.escrowEngine(), at_blk)
            if raw_eng and int(raw_eng, 16) != 0:
                eng_addr = Web3.to_checksum_address(raw_eng)
                with self._cache_lock:
                    self._cached_escrow_engine = eng_addr
        if not eng_addr or int(eng_addr, 16) == 0:
            return None
        return w3_i.eth.contract(
            address=Web3.to_checksum_address(eng_addr),
            abi=[
                {
                    "inputs": [{"name": "dataId", "type": "uint256"}],
                    "name": "activeEscrowCount",
                    "outputs": [{"name": "count", "type": "uint256"}],
                    "stateMutability": "view",
                    "type": "function",
                },
                {
                    "inputs": [
                        {"name": "dataId", "type": "uint256"},
                        {"name": "buyer", "type": "address"},
                    ],
                    "name": "escrowDeposits",
                    "outputs": [
                        {"name": "buyer", "type": "address"},
                        {"name": "released", "type": "bool"},
                        {"name": "refunded", "type": "bool"},
                        {"name": "capsuleDelivered", "type": "bool"},
                        {"name": "seller", "type": "address"},
                        {"name": "amount", "type": "uint256"},
                        {"name": "depositTime", "type": "uint256"},
                        {"name": "disputeWindow", "type": "uint256"},
                    ],
                    "stateMutability": "view",
                    "type": "function",
                },
            ],
        )

    def _has_genuine_key_rotation(
        self,
        w3_i,
        reg_i,
        d_id: int,
        cs_buyer: str,
        at_blk: int,
        existing_cap: str = "",
    ) -> bool:
        """
        GW-04: Return True ONLY when buyer's live registered RSA public key differs from the key active
        at the FIRST delivery of the current capsuleHash (ignoring replayed emitTransformedCapsule
        CapsuleDelivered events with identical capsuleHash, and rejecting same-key re-registrations).
        """
        if not hasattr(reg_i.functions, "researcherPublicKeys"):
            return False
        live_key = str(self._call_fn(reg_i.functions.researcherPublicKeys(cs_buyer), at_blk) or "")
        if not live_key.strip():
            return False
        live_key_hash = bytes(Web3.keccak(text=live_key))
        if not (hasattr(reg_i, "events") and hasattr(reg_i.events, "CapsuleDelivered")):
            return False
        chunk = max(100, int(DEFAULT_LOG_CHUNK_SIZE))
        min_blk = max(0, int(at_blk) - chunk * 25)
        deliv_events = []
        cur_start = min_blk
        while cur_start <= at_blk:
            cur_end = min(at_blk, cur_start + chunk - 1)
            raw_logs = self._fetch_event_window(
                reg_i.events.CapsuleDelivered,
                cur_start,
                cur_end,
                {"dataId": d_id, "researcher": cs_buyer},
            )
            for ev in raw_logs:
                ev_did = int(self._event_arg(ev, "dataId") or 0)
                ev_res = str(self._event_arg(ev, "researcher") or "").strip().lower()
                if ev_did == d_id and ev_res == cs_buyer.lower():
                    deliv_events.append(ev)
            cur_start = cur_end + 1
        if not deliv_events:
            return False
        deliv_events.sort(key=self._log_pos)

        def _cap_hash_bytes(ev) -> bytes:
            raw_h = self._event_arg(ev, "capsuleHash")
            if isinstance(raw_h, (bytes, bytearray)):
                return bytes(raw_h)
            s = str(raw_h or "").strip().removeprefix("0x").removeprefix("0X")
            return bytes.fromhex(s) if len(s) == 64 else b""

        target_cap_hash = bytes(Web3.keccak(text=existing_cap)) if existing_cap else _cap_hash_bytes(deliv_events[-1])
        if not target_cap_hash:
            target_cap_hash = _cap_hash_bytes(deliv_events[-1])
        # Walk backwards from the latest delivery while capsuleHash is identical so replayed
        # emitTransformedCapsule events (same capsuleHash) never mask an earlier key rotation!
        eff_ev = deliv_events[-1]
        for ev in reversed(deliv_events):
            ev_h = _cap_hash_bytes(ev)
            if ev_h == target_cap_hash:
                eff_ev = ev
            else:
                break
        eff_pos = self._log_pos(eff_ev)
        eff_blk = eff_pos[0]

        delivered_key_hash: bytes | None = None
        if hasattr(reg_i, "events") and hasattr(reg_i.events, "ResearcherKeyRegistered"):
            key_events = []
            k_start = min_blk
            while k_start <= eff_blk:
                k_end = min(eff_blk, k_start + chunk - 1)
                raw_klogs = self._fetch_event_window(
                    reg_i.events.ResearcherKeyRegistered,
                    k_start,
                    k_end,
                    {"researcher": cs_buyer},
                )
                for ev in raw_klogs:
                    ev_res = str(self._event_arg(ev, "researcher") or "").strip().lower()
                    if ev_res == cs_buyer.lower() and self._log_pos(ev) <= eff_pos:
                        key_events.append(ev)
                k_start = k_end + 1
            if key_events:
                key_events.sort(key=self._log_pos)
                deliv_key_str = str(self._event_arg(key_events[-1], "publicKey") or "")
                delivered_key_hash = bytes(Web3.keccak(text=deliv_key_str))

        if delivered_key_hash is None:
            # Zero ResearcherKeyRegistered events in [min_blk, eff_pos] means the key active AT eff_pos
            # was set prior to eff_blk; query eff_blk - 1 (when > 0) so a post-delivery same-block key
            # rotation (eff_blk, tx > eff_tx) never masks the delivered key!
            hist_blk = (eff_blk - 1) if eff_blk > 0 else 0
            try:
                hist_key = str(self._call_fn(reg_i.functions.researcherPublicKeys(cs_buyer), hist_blk) or "")
                delivered_key_hash = bytes(Web3.keccak(text=hist_key))
            except Exception:
                return False

        return live_key_hash != delivered_key_hash

    def _is_buyer_order_undelivered_at(
        self,
        w3_i,
        reg_i,
        eng_i,
        d_id: int,
        cs_buyer: str,
        cs_caller: str,
        at_blk: int,
    ) -> bool:
        # 1. Open escrow deposit (EscrowDeposited): amount > 0, not released, not refunded
        dep = None
        if hasattr(reg_i.functions, "escrowDeposits"):
            try:
                dep = self._call_fn(reg_i.functions.escrowDeposits(d_id, cs_buyer), at_blk)
            except Exception:
                dep = None
        elif eng_i is not None and hasattr(eng_i.functions, "escrowDeposits"):
            try:
                dep = self._call_fn(eng_i.functions.escrowDeposits(d_id, cs_buyer), at_blk)
            except Exception:
                dep = None
        if dep is not None and len(dep) >= 6:
            released = bool(dep[1])
            refunded = bool(dep[2])
            capsule_delivered = bool(dep[3])
            amount = int(dep[5])
            if amount > 0 and not released and not refunded:
                if not capsule_delivered:
                    return True
                existing_cap = ""
                if hasattr(reg_i.functions, "buyerCapsules"):
                    try:
                        existing_cap = str(
                            self._call_fn(reg_i.functions.buyerCapsules(d_id, cs_buyer), at_blk, {"from": cs_caller}) or ""
                        ).strip()
                    except Exception:
                        existing_cap = ""
                if self._has_genuine_key_rotation(w3_i, reg_i, d_id, cs_buyer, at_blk, existing_cap=existing_cap):
                    return True

        # 2. Direct purchase (AccessGranted) or complimentary grant (DirectAccessGranted)
        if hasattr(reg_i.functions, "hasActiveAccess") and bool(self._call_fn(reg_i.functions.hasActiveAccess(d_id, cs_buyer), at_blk)):
            if hasattr(reg_i.functions, "buyerCapsules"):
                existing_cap = str(
                    self._call_fn(reg_i.functions.buyerCapsules(d_id, cs_buyer), at_blk, {"from": cs_caller}) or ""
                ).strip()
                if not existing_cap:
                    return True
                return self._has_genuine_key_rotation(w3_i, reg_i, d_id, cs_buyer, at_blk, existing_cap=existing_cap)
            return True
        return False

    def is_authorized_dispatcher_for_delivery(self, data_id: int, caller: str, item: dict | None = None) -> bool:
        """
        GW-04 / DISP-02: Verify limited ciphertext read permission for an active custodial dispatcher or
        per-dataset worker ONLY when:
          1. At pinned `scan_head_blk`: dataset `status == 0` (Active) and caller is live `capsuleDispatcher`
             (`!dispatcherDisabled[dataId]`) OR `isAuthorizedWorker(dataId, caller) == True`.
          2. Unified descending scan over `EscrowDeposited`, `AccessGranted`, `DirectAccessGranted` ordered by
             `(blockNumber, transactionIndex, logIndex)` finds an undelivered order (or genuine key rotation
             ignoring replayed `CapsuleDelivered` with identical `capsuleHash`).
          3. Hitting the 64-buyer scan cap saves exact `(blockNumber, transactionIndex, logIndex)` cursor and
             raises `DispatcherScanDeferredError` (HTTP 503) so buyer #65 even in the SAME block is resumed next.
          4. Right before returning True (200 OK), fetches a FRESH latest block `confirm_blk` (unless caller pinned
             an explicit integer block tag) and re-verifies Active status, live dispatcher/worker role, AND that
             the matched buyer's order is still undelivered at `confirm_blk`.
        """
        d_id = int(data_id)
        if d_id <= 0 or not caller or not Web3.is_address(caller):
            return False
        cs_caller = Web3.to_checksum_address(caller)
        caller_l = cs_caller.lower()
        cursor_key = (d_id, caller_l)

        def _check(w3_i, reg_i, tag):
            if not hasattr(reg_i.functions, "capsuleDispatcher") and not hasattr(reg_i.functions, "isAuthorizedWorker"):
                if self._has_fn("capsuleDispatcher") or self._has_fn("isAuthorizedWorker"):
                    raise ConnectionError("Primary provider missing dispatcher contract interface")
                return False

            explicit_int_tag = isinstance(tag, int) or (isinstance(tag, str) and tag.isdigit())
            if explicit_int_tag:
                scan_head_blk = int(tag)
            elif tag and tag != "latest":
                try:
                    scan_head_blk = int(w3_i.eth.get_block(tag)["number"])
                except Exception:
                    scan_head_blk = int(w3_i.eth.block_number)
            else:
                scan_head_blk = int(w3_i.eth.block_number)

            def _verify_role_and_active(at_blk: int) -> tuple[bool, int]:
                live_acc_cnt = int((item or {}).get("accessCount", 0) or 0)
                if hasattr(reg_i.functions, "getGenomicData"):
                    # GW-04: NEVER fail open on getGenomicData RPC errors (propagate so fallback RPC
                    # is tried or gateway fails closed with 502 instead of trusting stale pre-scan `item`).
                    gd = _unpack_genomic_data_tuple(self._call_fn(reg_i.functions.getGenomicData(d_id), at_blk))
                    if int(gd.get("status", -1)) != 0:
                        return False, 0
                    live_acc_cnt = int(gd.get("accessCount", 0) or 0)
                elif item is not None and "status" in item and int(item.get("status", -1)) != 0:
                    return False, 0

                is_role = False
                if hasattr(reg_i.functions, "capsuleDispatcher") and hasattr(reg_i.functions, "dispatcherDisabled"):
                    disp_addr = str(self._call_fn(reg_i.functions.capsuleDispatcher(), at_blk) or "").strip()
                    if disp_addr and int(disp_addr, 16) != 0 and disp_addr.lower() == caller_l:
                        if not bool(self._call_fn(reg_i.functions.dispatcherDisabled(d_id), at_blk)):
                            is_role = True
                if not is_role and hasattr(reg_i.functions, "isAuthorizedWorker"):
                    is_role = bool(self._call_fn(reg_i.functions.isAuthorizedWorker(d_id, cs_caller), at_blk))
                return is_role, live_acc_cnt

            role_ok, live_acc_cnt = _verify_role_and_active(scan_head_blk)
            if not role_ok:
                self._clear_dispatcher_cursor(cursor_key)
                return False

            eng_i = self._get_escrow_engine_contract(w3_i, reg_i, scan_head_blk)

            def _read_active_escrow_count(at_blk: int) -> int:
                if hasattr(reg_i.functions, "activeEscrowCount"):
                    return int(self._call_fn(reg_i.functions.activeEscrowCount(d_id), at_blk))
                if eng_i is not None and hasattr(eng_i.functions, "activeEscrowCount"):
                    return int(self._call_fn(eng_i.functions.activeEscrowCount(d_id), at_blk))
                return 0

            active_escrows = _read_active_escrow_count(scan_head_blk)
            if active_escrows <= 0 and live_acc_cnt <= 0:
                self._clear_dispatcher_cursor(cursor_key)
                return False

            ev_ns = getattr(reg_i, "events", None)
            event_specs: list[tuple[object, tuple[str, ...]]] = []
            if ev_ns is not None:
                if hasattr(ev_ns, "EscrowDeposited"):
                    event_specs.append((ev_ns.EscrowDeposited, ("buyer", "user", "researcher")))
                if hasattr(ev_ns, "AccessGranted"):
                    event_specs.append((ev_ns.AccessGranted, ("researcher", "user", "buyer")))
                if hasattr(ev_ns, "DirectAccessGranted"):
                    event_specs.append((ev_ns.DirectAccessGranted, ("recipient", "user", "researcher")))

            # Synthetic mock compatibility: if contract mock has no event interface at all but activeEscrowCount > 0,
            # still enforce fresh confirm_blk re-verification before returning True.
            if not event_specs:
                if active_escrows > 0:
                    if callable(self._pre_confirm_hook):
                        self._pre_confirm_hook(d_id, cs_caller, "", scan_head_blk)
                    confirm_blk = scan_head_blk if explicit_int_tag else int(w3_i.eth.block_number)
                    if not explicit_int_tag and confirm_blk < scan_head_blk:
                        raise ConnectionError(
                            f"Stale lagging RPC block_number during confirm_blk check ({confirm_blk} < {scan_head_blk})."
                        )
                    c_ok, _ = _verify_role_and_active(confirm_blk)
                    if not c_ok or _read_active_escrow_count(confirm_blk) <= 0:
                        self._clear_dispatcher_cursor(cursor_key)
                        return False
                    self._clear_dispatcher_cursor(cursor_key)
                    return True
                return False

            chunk = max(100, int(DEFAULT_LOG_CHUNK_SIZE))
            min_blk = max(0, scan_head_blk - chunk * 25)
            cursor = self._load_dispatcher_cursor(cursor_key)
            # Build ordered descending scan segments: (seg_start, seg_end, upper_pos_exclusive)
            segments: list[tuple[int, int, tuple[int, int, int] | None]] = []
            if cursor is not None:
                prev_head = int(cursor.get("scan_head_blk", scan_head_blk))
                last_pos = tuple(cursor["last_pos"])
                if scan_head_blk > prev_head:
                    segments.append((max(min_blk, prev_head + 1), scan_head_blk, None))
                resume_end = min(scan_head_blk, int(last_pos[0]))
                if resume_end >= min_blk:
                    segments.append((min_blk, resume_end, last_pos))
            else:
                segments.append((min_blk, scan_head_blk, None))

            seen_buyers: set[str] = set()
            last_checked_pos: tuple[int, int, int] | None = None

            for seg_start, seg_end, upper_pos_exclusive in segments:
                cur_end = seg_end
                while cur_end >= seg_start:
                    cur_start = max(seg_start, cur_end - chunk + 1)
                    merged_events: list[tuple[tuple[int, int, int], str]] = []
                    for ev_cls, buyer_fields in event_specs:
                        raw_logs = self._fetch_event_window(ev_cls, cur_start, cur_end, {"dataId": d_id})
                        for ev in raw_logs:
                            ev_did = int(self._event_arg(ev, "dataId") or 0)
                            if ev_did != d_id:
                                continue
                            raw_buyer = str(self._event_arg(ev, *buyer_fields) or "").strip()
                            if not raw_buyer or not Web3.is_address(raw_buyer):
                                continue
                            merged_events.append((self._log_pos(ev), raw_buyer))
                    merged_events.sort(key=lambda pair: pair[0], reverse=True)

                    for pos, raw_buyer in merged_events:
                        if upper_pos_exclusive is not None and pos >= upper_pos_exclusive:
                            continue
                        b_low = raw_buyer.lower()
                        if b_low in seen_buyers:
                            continue
                        if len(seen_buyers) >= DISPATCHER_MAX_BUYERS_PER_SCAN:
                            assert last_checked_pos is not None
                            self._save_dispatcher_cursor(cursor_key, last_checked_pos, scan_head_blk)
                            raise DispatcherScanDeferredError(
                                f"Dispatcher order scan reached {DISPATCHER_MAX_BUYERS_PER_SCAN}-buyer window cap "
                                f"at pos={last_checked_pos}; retry to resume."
                            )
                        seen_buyers.add(b_low)
                        last_checked_pos = pos
                        cs_buyer = Web3.to_checksum_address(raw_buyer)

                        if self._is_buyer_order_undelivered_at(w3_i, reg_i, eng_i, d_id, cs_buyer, cs_caller, scan_head_blk):
                            if callable(self._pre_confirm_hook):
                                self._pre_confirm_hook(d_id, cs_caller, cs_buyer, scan_head_blk)
                            # GW-04: Re-verify at FRESH latest confirm_blk right before returning 200 OK!
                            confirm_blk = scan_head_blk if explicit_int_tag else int(w3_i.eth.block_number)
                            if not explicit_int_tag and confirm_blk < scan_head_blk:
                                raise ConnectionError(
                                    f"Stale lagging RPC block_number during confirm_blk check ({confirm_blk} < {scan_head_blk})."
                                )
                            c_role_ok, _ = _verify_role_and_active(confirm_blk)
                            if not c_role_ok:
                                self._clear_dispatcher_cursor(cursor_key)
                                return False
                            if self._is_buyer_order_undelivered_at(w3_i, reg_i, eng_i, d_id, cs_buyer, cs_caller, confirm_blk):
                                self._clear_dispatcher_cursor(cursor_key)
                                return True
                            # Buyer's order was delivered mid-scan while role & dataset remain active; keep scanning
                    if cur_start == 0 or cur_start <= seg_start:
                        break
                    cur_end = cur_start - 1

            self._clear_dispatcher_cursor(cursor_key)
            return False

        return bool(self._call_with_fallback(_check))

    def get_original_creator(self, token_id: int) -> str | None:
        """Query immutable GenomicNFT.originalCreatorOf(tokenId) with bounded permanent cache & fallback RPC support."""
        tid = int(token_id)
        if tid <= 0 or not any(hasattr(r.functions, "genomicNFT") for _, r in self._iter_providers()):
            return None
        with self._cache_lock:
            cached_creator = self._original_creator_cache.get(tid)
            if cached_creator:
                return cached_creator
            nft_addr = self._cached_genomic_nft
        try:
            def _query_creator(w3_i, reg_i, tag):
                nonlocal nft_addr
                local_nft = nft_addr
                if not local_nft:
                    raw_nft = self._call_fn(reg_i.functions.genomicNFT(), tag)
                    if raw_nft and int(raw_nft, 16) != 0:
                        local_nft = Web3.to_checksum_address(raw_nft)
                        with self._cache_lock:
                            self._cached_genomic_nft = local_nft
                        nft_addr = local_nft
                if local_nft and int(local_nft, 16) != 0:
                    nft = w3_i.eth.contract(
                        address=Web3.to_checksum_address(local_nft),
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
                    return str(self._call_fn(nft.functions.originalCreatorOf(tid), tag) or "").strip()
                return ""

            creator = self._call_with_fallback(_query_creator)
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
        Check on-chain anti-Sybil upload eligibility for `address` across primary + fallback RPCs.
        Returns (eligible, reason, had_rpc_error) so callers NEVER negative-cache transient RPC errors.
        """
        cs_addr = Web3.to_checksum_address(address)
        had_rpc_error = False
        if int(min_wei) > 0:
            try:
                bal_wei = int(
                    self._call_with_fallback(
                        lambda w3_i, _r, tag: w3_i.eth.get_balance(cs_addr, block_identifier=tag)
                        if tag and tag != "latest"
                        else w3_i.eth.get_balance(cs_addr)
                    )
                )
                if bal_wei >= int(min_wei):
                    return True, "native_balance", False
            except Exception:
                had_rpc_error = True
        if int(min_geno) > 0 and any(hasattr(r.functions, "paymentToken") for _, r in self._iter_providers()):
            try:
                def _check_geno(w3_i, reg_i, tag):
                    with self._cache_lock:
                        tok_addr = self._cached_payment_token
                    if not tok_addr:
                        raw_tok = self._call_fn(reg_i.functions.paymentToken(), tag)
                        if raw_tok and int(raw_tok, 16) != 0:
                            tok_addr = Web3.to_checksum_address(raw_tok)
                            with self._cache_lock:
                                self._cached_payment_token = tok_addr
                    if tok_addr and int(tok_addr, 16) != 0:
                        tok = w3_i.eth.contract(
                            address=Web3.to_checksum_address(tok_addr),
                            abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "balanceOf", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}],
                        )
                        return int(self._call_fn(tok.functions.balanceOf(cs_addr), tag))
                    return 0

                if int(self._call_with_fallback(_check_geno)) >= int(min_geno):
                    return True, "geno_balance", False
            except Exception:
                had_rpc_error = True
        if any(hasattr(r.functions, "genomicNFT") for _, r in self._iter_providers()):
            try:
                def _check_nft(w3_i, reg_i, tag):
                    with self._cache_lock:
                        nft_addr = self._cached_genomic_nft
                    if not nft_addr:
                        raw_nft = self._call_fn(reg_i.functions.genomicNFT(), tag)
                        if raw_nft and int(raw_nft, 16) != 0:
                            nft_addr = Web3.to_checksum_address(raw_nft)
                            with self._cache_lock:
                                self._cached_genomic_nft = nft_addr
                    if nft_addr and int(nft_addr, 16) != 0:
                        nft = w3_i.eth.contract(
                            address=Web3.to_checksum_address(nft_addr),
                            abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "balanceOf", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}],
                        )
                        return int(self._call_fn(nft.functions.balanceOf(cs_addr), tag))
                    return 0

                if int(self._call_with_fallback(_check_nft)) > 0:
                    return True, "nft_owner", False
            except Exception:
                had_rpc_error = True
        if any(hasattr(r.functions, "zkVerifier") for _, r in self._iter_providers()):
            try:
                def _check_zk(w3_i, reg_i, tag):
                    now_mono = time.monotonic()
                    zk_addr = None
                    with self._cache_lock:
                        if (
                            self._cached_zk_verifier is not None
                            and (now_mono - self._cached_zk_verifier[1]) < self._zk_verifier_cache_ttl
                        ):
                            zk_addr = self._cached_zk_verifier[0]
                    if not zk_addr:
                        raw_zk = self._call_fn(reg_i.functions.zkVerifier(), tag)
                        if raw_zk and int(raw_zk, 16) != 0:
                            zk_addr = Web3.to_checksum_address(raw_zk)
                            with self._cache_lock:
                                self._cached_zk_verifier = (zk_addr, time.monotonic())
                    if zk_addr and int(zk_addr, 16) != 0:
                        zk = w3_i.eth.contract(
                            address=Web3.to_checksum_address(zk_addr),
                            abi=[{"inputs": [{"name": "a", "type": "address"}], "name": "approvedLabAttestors", "outputs": [{"name": "", "type": "bool"}], "stateMutability": "view", "type": "function"}],
                        )
                        return bool(self._call_fn(zk.functions.approvedLabAttestors(cs_addr), tag))
                    return False

                if bool(self._call_with_fallback(_check_zk)):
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
        def _fetch_for_reg(_w3_i, reg_i, _tag):
            def _bisect(s_b: int, e_b: int) -> list:
                try:
                    return list(reg_i.events.DataStatusUpdated().get_logs(from_block=s_b, to_block=e_b))
                except Exception as err:
                    if is_block_range_limit_error(err) and e_b > s_b:
                        mid = (s_b + e_b) // 2
                        return _bisect(s_b, mid) + _bisect(mid + 1, e_b)
                    raise

            return _bisect(start_blk, end_blk)

        return list(self._call_with_fallback(_fetch_for_reg))

    def get_status_updated_events(self, from_block: int, to_block: int) -> list[dict]:
        if from_block > to_block or not any(
            hasattr(r, "events") and hasattr(r.events, "DataStatusUpdated") for _, r in self._iter_providers()
        ):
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
