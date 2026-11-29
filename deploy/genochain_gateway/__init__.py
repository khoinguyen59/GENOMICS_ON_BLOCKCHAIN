"""GenoChain Private IPFS Access-Control & GDPR Art. 17 Gateway package (Wave 10 RC4 split).

`deploy/ipfs_access_gateway.py` remains the stable entrypoint/facade and re-exports every original
top-level name. Submodules are imported here in dependency order (a strict DAG: each module only
imports names from modules listed before it).
"""
from . import _common, cid, provenance_store, netutil, upload_limiter, siwe, registry_adapter  # noqa: F401
from . import catalog_index, kubo_adapter, authz, gdpr_reconciler, download_guard, server, cli  # noqa: F401
