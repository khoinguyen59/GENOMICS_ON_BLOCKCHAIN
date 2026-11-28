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
        self._cached_zk_verifier: tuple[str, float] | None = None
        self._zk_verifier_cache_ttl = max(1.0, float(zk_verifier_cache_ttl_sec))
        self._max_creator_cache_entries = max(100, int(max_creator_cache_entries))
        self._artifact_hash_cache: dict[int, tuple[str, str]] = {}
        self._empty_artifact_hash_cache: dict[int, float] = {}
        self._empty_artifact_hash_ttl = float(DEFAULT_EMPTY_ARTIFACT_HASH_CACHE_TTL_SEC)
        self._original_creator_cache: dict[int, str] = {}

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
    def _call_fn(contract_fn, block_tag: str):
        if block_tag and block_tag != "latest":
            try:
                return contract_fn.call(block_identifier=block_tag)
            except TypeError:
                return contract_fn.call()
        return contract_fn.call()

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

    def get_artifact_hashes(self, data_id: int) -> tuple[str, str, str] | None:
        """Query on-chain getArtifactHashes(dataId) -> normalized (rawDataHash, summaryHash, metadataHash)."""
        d_id = int(data_id)
        if d_id <= 0 or not hasattr(self.registry.functions, "getArtifactHashes"):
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
        raw = self._call_with_fallback(
            lambda _w3, reg_i, tag: self._call_fn(reg_i.functions.getGenomicData(int(data_id)), tag)
        )
        return self._attach_artifact_hashes(_unpack_genomic_data_tuple(raw))

    def get_all_datasets(self, page_size: int = 100) -> list[dict]:
        """Paginate all on-chain GenomicData structs (getDataItemsPaginated-first, getAllDataItems fallback)."""
        items: list[dict] = []
        if hasattr(self.registry.functions, "getDataItemsPaginated"):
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
        if hasattr(self.registry.functions, "getAllDataItems"):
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

    def is_authorized_dispatcher_for_delivery(self, data_id: int, caller: str, item: dict | None = None) -> bool:
        """
        DISP-02 (1): Verify limited ciphertext read permission for an active custodial dispatcher or
        per-dataset worker ONLY when:
          1. caller matches live `capsuleDispatcher` (non-zero, with `dispatcherDisabled[dataId] == False`)
             OR `isAuthorizedWorker(dataId, caller) == True` (matching GenomicsRegistry.sol:376-379), AND
          2. `dataId` currently has an active escrow or access order (`activeEscrowCount > 0` or `accessCount > 0`).
        Random EOAs are ALWAYS denied even when `dispatcherDisabled == False`.
        """
        d_id = int(data_id)
        if d_id <= 0 or not caller or not Web3.is_address(caller):
            return False
        cs_caller = Web3.to_checksum_address(caller)
        caller_l = cs_caller.lower()

        def _check(w3_i, reg_i, tag):
            is_role = False
            if hasattr(reg_i.functions, "capsuleDispatcher") and hasattr(reg_i.functions, "dispatcherDisabled"):
                disp_addr = str(self._call_fn(reg_i.functions.capsuleDispatcher(), tag) or "").strip()
                if disp_addr and int(disp_addr, 16) != 0 and disp_addr.lower() == caller_l:
                    disabled = bool(self._call_fn(reg_i.functions.dispatcherDisabled(d_id), tag))
                    if not disabled:
                        is_role = True
            if not is_role and hasattr(reg_i.functions, "isAuthorizedWorker"):
                is_role = bool(self._call_fn(reg_i.functions.isAuthorizedWorker(d_id, cs_caller), tag))
            if not is_role:
                return False
            if hasattr(reg_i.functions, "activeEscrowCount"):
                if int(self._call_fn(reg_i.functions.activeEscrowCount(d_id), tag)) > 0:
                    return True
            acc_cnt = int((item or {}).get("accessCount", 0) or 0)
            return acc_cnt > 0

        return bool(self._call_with_fallback(_check))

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
