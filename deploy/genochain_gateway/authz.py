"""GenoChain gateway — Per-CID access authorization (authorize_cid_access).

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
from ._common import _log_gateway_error
from .cid import (
    _parse_cid_components,
    _try_canonical_multihash,
    _try_cid_mh_and_codec,
    validate_cid,
)
from .catalog_index import PublicMetadataCatalogIndex, _resolve_item_original_creator
from .registry_adapter import DispatcherScanDeferredError


def authorize_cid_access(
    registry_adapter,
    data_id: int,
    cid: str,
    signer_address: str,
    catalog_index: PublicMetadataCatalogIndex | None = None,
    provenance_lookup=None,
) -> tuple[bool, int, str]:
    """
    Enforce on-chain authorization for (dataId, cid, signer_address) with canonical multihash
    matching, upload_provenance front-run protection, and First-Claimant Ownership protection
    against cross-owner CID aliasing/spoofing.
    Returns (allowed, http_status, reason).
    """
    try:
        clean_cid = validate_cid(cid)
        req_codec, req_mh = _parse_cid_components(clean_cid)
    except ValueError as err:
        return False, 400, str(err)

    try:
        item = registry_adapter.get_genomic_data(int(data_id))
    except Exception as err:
        err_l = str(err).lower()
        is_not_found = (
            "datanotfound" in err_l
            or "not found" in err_l
            or "execution reverted" in err_l
            or isinstance(err, KeyError)
        )
        if is_not_found:
            return False, 404, f"Dataset #{data_id} not found."
        _log_gateway_error(f"Dataset #{data_id} RPC lookup failed", err)
        return False, 502, "Upstream RPC unavailable while looking up dataset."

    # F73: Revoked (status == 2) or invalid statuses ALWAYS fail closed 403 (GDPR Art. 17).
    # Paused (status == 1) permits ONLY the authenticated live nftOwner after CID & provenance checks
    # below, while strictly returning 403 to all non-owner buyers.
    status = int(item.get("status", -1))
    if status not in (0, 1):
        status_label = {2: "Revoked"}.get(status, f"status={status}")
        return False, 403, f"Dataset #{data_id} is not Active ({status_label})."

    allowed_mh_codecs: set[tuple[str, int]] = set()
    allowed_mhs: set[str] = set()
    for field_name in ("rawCid", "summaryCid", "metadataCid"):
        parsed_pair = _try_cid_mh_and_codec(item.get(field_name))
        if parsed_pair is not None:
            allowed_mhs.add(parsed_pair[0])
            allowed_mh_codecs.add(parsed_pair)
    if req_mh not in allowed_mhs:
        return False, 403, f"Requested CID does not belong to dataset #{data_id}."
    # F54: Enforce IPLD codec parity alongside canonical multihash (CIDv0 Qm... and CIDv1 bafy... BOTH
    # share dag-pb 0x70, preserving CIDv0<->CIDv1 parity while blocking raw 0x55 protobuf link dumps).
    if (req_mh, req_codec) not in allowed_mh_codecs:
        return False, 403, f"Requested CID codec does not match anchored artifact codec for dataset #{data_id}."

    owner = str(item.get("currentOwner") or "").strip().lower()
    original_creator = _resolve_item_original_creator(registry_adapter, item)

    # Persistent Upload-Provenance First-Claimant Rule (L3-M1 front-run defense + V5-S2-M1):
    # When this gateway authenticated the initial SIWE /api/v0/upload for `req_mh` (sha_verified == 1),
    # the recorded uploader is the canonical First-Claimant owner even if a mempool front-runner registered
    # a dummy dataset at an earlier dataId=N before the victim's dataId=N+1 confirmed on-chain.
    # On-chain metadata backfills (sha_verified == 0) NEVER override authoritative on-chain first_reg_details!
    provenance_uploader = None
    provenance_verified = False
    if callable(provenance_lookup):
        try:
            owner_obj = getattr(provenance_lookup, "__self__", None)
            verified_fn = (
                getattr(owner_obj, "get_upload_provenance_with_verified", None)
                if owner_obj is not None and getattr(provenance_lookup, "__name__", "") == "get_upload_provenance"
                else None
            )
            raw_prov = verified_fn(req_mh) if callable(verified_fn) else provenance_lookup(req_mh)
            if isinstance(raw_prov, tuple) and len(raw_prov) >= 2:
                if raw_prov[0]:
                    provenance_uploader = str(raw_prov[0]).strip().lower()
                    provenance_verified = bool(raw_prov[1])
            elif raw_prov:
                provenance_uploader = str(raw_prov).strip().lower()
                provenance_verified = True
        except Exception:
            provenance_uploader = None
            provenance_verified = False

    if provenance_uploader and provenance_verified:
        is_provenance_backed = (owner == provenance_uploader) or (
            bool(original_creator) and original_creator == provenance_uploader
        )
        if not is_provenance_backed:
            return (
                False,
                403,
                "CID multihash upload provenance belongs to another authenticated uploader (front-run / cross-owner CID aliasing rejected).",
            )
    else:
        # On-chain First-Claimant verification (for CIDs pinned outside /api/v0/upload AND sha_verified == 0 backfills).
        # Because SIWE signature + live get_genomic_data(data_id) ALREADY succeeded, an authoritative
        # catalog refresh bypasses unauthenticated cooldowns AND fails closed (502) if unverifiable on dataId > 1.
        has_catalog_getter = callable(getattr(registry_adapter, "get_all_datasets", None))
        first_claim = None
        catalog_lookup_failed = False
        catalog_timed_out = False
        if catalog_index is not None:
            try:
                first_claim = catalog_index.get_first_registrant_info(req_mh, allow_authoritative_refresh=True)
            except TimeoutError:
                catalog_lookup_failed = True
                catalog_timed_out = True
                first_claim = None
        elif has_catalog_getter:
            try:
                all_ds = sorted(
                    [ds for ds in (registry_adapter.get_all_datasets() or []) if isinstance(ds, dict)],
                    key=lambda d: int(d.get("dataId", 0)),
                )
                for ds in all_ds:
                    ds_mhs = {
                        _try_canonical_multihash(ds.get("rawCid")),
                        _try_canonical_multihash(ds.get("summaryCid")),
                        _try_canonical_multihash(ds.get("metadataCid")),
                    }
                    if req_mh in ds_mhs:
                        first_claim = (
                            int(ds.get("dataId", 0)),
                            str(ds.get("currentOwner") or "").strip().lower(),
                            _resolve_item_original_creator(registry_adapter, ds),
                        )
                        break
            except Exception:
                catalog_lookup_failed = True
                first_claim = None

        if catalog_timed_out:
            return (
                False,
                502,
                f"Catalog refresh timed out while verifying canonical First-Claimant Ownership for dataset #{data_id}.",
            )

        if first_claim is None and has_catalog_getter and (catalog_lookup_failed or int(data_id) > 1):
            return (
                False,
                502,
                f"Unable to verify canonical First-Claimant Ownership for dataset #{data_id} (on-chain catalog unavailable).",
            )

        if first_claim is not None:
            if len(first_claim) >= 3:
                earliest_id, earliest_owner, earliest_creator = first_claim[0], first_claim[1], first_claim[2]
            else:
                earliest_id, earliest_owner = first_claim[0], first_claim[1]
                earliest_creator = ""
            allowed_first = {a for a in (earliest_owner, earliest_creator) if a}
            item_identities = {a for a in (owner, original_creator) if a}
            if int(data_id) != earliest_id and allowed_first and not (item_identities & allowed_first):
                return (
                    False,
                    403,
                    f"CID multihash is canonically owned by earlier dataset #{earliest_id} (cross-owner CID aliasing rejected).",
                )

    if signer_address.lower() == owner:
        return True, 200, "owner"

    # F73: Non-owner buyers are strictly denied on Paused (status == 1) datasets
    if status != 0:
        status_label = {1: "Paused", 2: "Revoked"}.get(status, f"status={status}")
        return False, 403, f"Dataset #{data_id} is not Active ({status_label})."

    try:
        has_access = bool(registry_adapter.has_active_access(int(data_id), signer_address))
    except Exception as err:
        _log_gateway_error(f"On-chain hasActiveAccess lookup failed for dataset #{data_id}", err)
        return False, 502, "Upstream RPC unavailable while verifying access license."

    if not has_access:
        disp_check_fn = getattr(registry_adapter, "is_authorized_dispatcher_for_delivery", None)
        if callable(disp_check_fn):
            try:
                is_disp_ok = bool(disp_check_fn(int(data_id), signer_address, item))
            except TypeError:
                try:
                    is_disp_ok = bool(disp_check_fn(int(data_id), signer_address))
                except DispatcherScanDeferredError as defer_err:
                    return False, 503, str(defer_err)
            except DispatcherScanDeferredError as defer_err:
                return False, 503, str(defer_err)
            except Exception as err:
                _log_gateway_error(f"On-chain dispatcher auth lookup failed for dataset #{data_id}", err)
                return False, 502, "Upstream RPC unavailable while verifying dispatcher role."
            if is_disp_ok:
                return True, 200, "authorized_dispatcher"
        return False, 403, f"Signer {signer_address} does not hold an active license for dataset #{data_id}."

    return True, 200, "licensed_buyer"
