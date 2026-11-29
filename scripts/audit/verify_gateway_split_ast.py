#!/usr/bin/env python3
"""Wave 10 RC4 Phase 3a — prove the gateway split is a pure mechanical move.

Compares a pre-split snapshot of `deploy/ipfs_access_gateway.py` against the `deploy/genochain_gateway/`
package + facade and fails unless ALL of the following hold:

  1. Every top-level definition (def / class / assignment) of the original appears exactly once in the
     package, and `ast.dump(before) == ast.dump(after)` for each one (only the explicitly declared,
     documented deltas in `INTENTIONAL_DELTAS` are applied to the *before* source first).
  2. No symbol is missing, duplicated across modules, or newly introduced (besides imports/docstrings).
  3. The total AST node count of all moved definitions is identical.
  4. Every original global name referenced by a module resolves in that module's namespace (no latent
     NameError), and intra-package imports form a DAG in `__init__` order.
  5. The facade re-exports every original top-level name (definitions AND imported names) with object
     identity, both as `ipfs_access_gateway` (deploy/ on sys.path) and `deploy.ipfs_access_gateway`
     (repo root on sys.path), and still ends with `if __name__ == "__main__": main()`.

Usage:
  python scripts/audit/verify_gateway_split_ast.py --before <snapshot.py> [--after deploy/genochain_gateway]
         [--facade deploy/ipfs_access_gateway.py] [--allow-delta]
`--allow-delta` (Phase 3b+) reports, instead of failing on, definitions whose body changed; symbol
completeness, facade identity, and NameError checks still fail hard.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ORDER = ["_common", "cid", "provenance_store", "netutil", "upload_limiter", "siwe", "registry_adapter",
         "catalog_index", "kubo_adapter", "authz", "gdpr_reconciler", "download_guard", "server", "cli"]

# Explicitly audited post-split symbol additions permitted ONLY under `--allow-delta` (Wave 10 DAO + Cluster C9a):
# maps symbol -> expected defining submodule so undeclared symbols or wrong-module placements still fail hard.
ALLOWED_DELTA_SYMBOL_MODULES = {
    "ProvenanceStore": "provenance_store",
    "_MultihashPinLockPool": "provenance_store",
    "DEFAULT_MAX_COMMIT_HOLD_SEC": "_common",
    "DEFAULT_MAX_NONCES_PER_SUBNET": "_common",
    "DEFAULT_UPLOAD_MAX_NONCES_PER_SUBNET": "_common",
    "DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC": "_common",
    "DEFAULT_SLOW_READ_GRACE_SEC": "_common",
    "VALID_BLOCK_TAGS": "registry_adapter",
    "DISPATCHER_MAX_BUYERS_PER_SCAN": "registry_adapter",
    "DispatcherScanDeferredError": "registry_adapter",
    "normalize_rate_limit_ip_key": "netutil",
    "normalize_subnet_quota_key": "netutil",
    "_LOCAL_DEV_DOMAIN_STATE": "siwe",
    "_set_active_local_dev_domain": "siwe",
    "_get_active_local_dev_domain": "siwe",
    "_format_eip4361_iso8601": "siwe",
    "_resolve_eip4361_domain_and_uri": "siwe",
    "compute_default_global_download_cap": "download_guard",
    "DownloadStreamGuard": "download_guard",
}

# (symbol, exact source substring in the original, replacement, justification)
INTENTIONAL_DELTAS = [
    (
        "main",
        "base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))",
        "base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
        "cli.py lives one directory deeper (deploy/genochain_gateway/); keeps base_dir == repo root so "
        "frontend/src/contracts/*.json resolve exactly as before (Docker: /app).",
    ),
]


def defined_names(node) -> list[str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        return [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]
    return []


def import_names(node) -> list[str]:
    if isinstance(node, ast.Import):
        return [(a.asname or a.name).split(".")[0] for a in node.names]
    if isinstance(node, ast.ImportFrom):
        return [a.asname or a.name for a in node.names]
    return []


def is_docstring(node) -> bool:
    return isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)


def is_main_guard(node) -> bool:
    return isinstance(node, ast.If) and "__main__" in ast.unparse(node.test)


def collect(src: str, label: str):
    tree = ast.parse(src)
    defs, imports, other = {}, set(), []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports |= set(import_names(node))
            continue
        if is_docstring(node) or is_main_guard(node):
            continue
        names = defined_names(node)
        if not names:
            other.append(ast.unparse(node)[:80])
            continue
        key = ",".join(names)
        if key in defs:
            raise SystemExit(f"[FAIL] duplicate top-level definition {key!r} in {label}")
        defs[key] = node
    return defs, imports, other, tree


def node_count(node) -> int:
    return sum(1 for _ in ast.walk(node))


_PROV_TABLE_RE = __import__("re").compile(r"\b(upload_provenance|pending_provenance_purges|gdpr_meta)\b")
# Documented SQL parameterizations (literal -> bound parameter, identical semantics).
SQL_EQUIVALENTS = {
    "SELECT v FROM gdpr_meta WHERE k = 'gc_generation'": "SELECT v FROM gdpr_meta WHERE k = ?",
}


def _norm_sql(s: str) -> str:
    return " ".join(s.split()).replace("( ", "(").replace(" )", ")")


def _package_sql_strings(pkg: Path) -> set[str]:
    """All string constants in the package + the ProvenanceStore class-level composed SQL constants."""
    out: set[str] = set()
    for p in sorted(pkg.glob("*.py")):
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8-sig"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                out.add(_norm_sql(node.value))
            elif isinstance(node, ast.JoinedStr):
                out.add(_norm_sql("".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)))
    probe = (
        "import importlib,json,sys;sys.path.insert(0,sys.argv[1]);"
        "m=importlib.import_module('genochain_gateway.provenance_store');"
        "C=getattr(m,'ProvenanceStore',None);"
        "print(json.dumps([v for k,v in (vars(C).items() if C else []) if k.endswith('_SQL') and isinstance(v,str)]))"
    )
    res = subprocess.run([sys.executable, "-c", probe, str(pkg.parent)], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        out |= {_norm_sql(s) for s in json.loads(res.stdout.strip().splitlines()[-1])}
    return out


def sql_parity(before_src: str, pkg: Path) -> list[str]:
    originals = []
    for node in ast.walk(ast.parse(before_src)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany") and node.args:
            a0 = node.args[0]
            if isinstance(a0, ast.JoinedStr):
                s = "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in a0.values)
            else:
                try:
                    s = ast.literal_eval(a0)
                except Exception:
                    continue
            if isinstance(s, str) and _PROV_TABLE_RE.search(s):
                originals.append(_norm_sql(s))
    available = _package_sql_strings(pkg)
    missing = []
    for s in sorted(set(originals)):
        target = _norm_sql(SQL_EQUIVALENTS.get(s, s))
        if target not in available:
            missing.append(s[:140])
    return missing


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", default=str(REPO / "deploy" / "genochain_gateway"))
    ap.add_argument("--facade", default=str(REPO / "deploy" / "ipfs_access_gateway.py"))
    ap.add_argument("--allow-delta", action="store_true")
    args = ap.parse_args(argv)
    failures: list[str] = []
    notes: list[str] = []

    before_src = Path(args.before).read_text(encoding="utf-8-sig")
    b_defs, b_imports, b_other, _ = collect(before_src, "before")
    if b_other:
        failures.append(f"before: unexpected non-definition top-level statements {b_other}")
    original_globals = set(b_imports) | {n for k in b_defs for n in k.split(",")}

    # Apply declared deltas to the before source of the affected symbols.
    patched = {}
    for sym, old, new, why in INTENTIONAL_DELTAS:
        node = b_defs.get(sym)
        if node is None:
            failures.append(f"delta target {sym} missing in before snapshot")
            continue
        seg = ast.get_source_segment(before_src, node)
        if seg is None or seg.count(old) != 1:
            failures.append(f"delta for {sym}: expected exactly one occurrence of the original snippet")
            continue
        patched[sym] = ast.parse(seg.replace(old, new)).body[0]
        notes.append(f"declared delta [{sym}]: {why}")

    pkg = Path(args.after)
    a_defs: dict[str, tuple[str, ast.AST]] = {}
    module_names: dict[str, set] = {}
    module_imports: dict[str, list[str]] = {}
    for mod in ORDER:
        path = pkg / f"{mod}.py"
        if not path.is_file():
            failures.append(f"missing module {path}")
            continue
        src = path.read_text(encoding="utf-8-sig")
        defs, imps, other, tree = collect(src, mod)
        if other:
            failures.append(f"{mod}: non-definition top-level statements {other}")
        module_names[mod] = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        module_imports[mod] = []
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                module_imports[mod].append(node.module)
        for key, node in defs.items():
            if key in a_defs:
                failures.append(f"symbol {key!r} defined in both {a_defs[key][0]} and {mod}")
            a_defs[key] = (mod, node)

    missing = sorted(set(b_defs) - set(a_defs))
    extra = sorted(set(a_defs) - set(b_defs))
    if missing:
        failures.append(f"missing symbols after split: {missing}")
    # Phase 3b+ / Cluster C9a: under `--allow-delta`, ONLY explicitly declared DAO & C9a symbols in their exact
    # expected module are permitted; any undeclared symbol or strict mode (`--allow-delta` omitted) fails hard.
    allowed_extra = [
        k for k in extra
        if args.allow_delta and ALLOWED_DELTA_SYMBOL_MODULES.get(k) == a_defs[k][0]
    ]
    other_extra = [k for k in extra if k not in allowed_extra]
    if allowed_extra:
        notes.append(f"declared post-split symbols (allowed with --allow-delta): {allowed_extra}")
    if other_extra:
        failures.append(f"new symbols introduced by split: {other_extra}")
    original_globals |= set(allowed_extra)

    identical, changed = 0, []
    b_nodes = a_nodes = 0
    for key, bnode in b_defs.items():
        if key not in a_defs:
            continue
        ref = patched.get(key, bnode)
        anode = a_defs[key][1]
        b_nodes += node_count(ref)
        a_nodes += node_count(anode)
        if ast.dump(ref) == ast.dump(anode):
            identical += 1
        else:
            changed.append(f"{a_defs[key][0]}.{key}")
    if changed:
        (notes if args.allow_delta else failures).append(f"AST differs for {len(changed)} symbol(s): {changed}")
    if b_nodes != a_nodes and not args.allow_delta:
        failures.append(f"total AST node count differs: before={b_nodes} after={a_nodes}")

    # DAG check on intra-package imports.
    for mod, deps in module_imports.items():
        for dep in deps:
            if dep not in ORDER or ORDER.index(dep) >= ORDER.index(mod):
                failures.append(f"{mod} imports from .{dep}, which is not earlier in the DAG order")

    # Runtime checks in fresh interpreters (both import styles + per-module name resolution).
    probe = r"""
import importlib, json, sys
mode, deploy_dir, repo, names_json, modnames_json, order_json = sys.argv[1:7]
names = json.loads(names_json); modnames = json.loads(modnames_json); order = json.loads(order_json)
if mode == "flat":
    sys.path.insert(0, deploy_dir); fac = importlib.import_module("ipfs_access_gateway"); pkgname = "genochain_gateway"
else:
    sys.path.insert(0, repo); fac = importlib.import_module("deploy.ipfs_access_gateway"); pkgname = "deploy.genochain_gateway"
out = {"missing_facade": [], "identity": [], "unresolved": []}
mods = {m: importlib.import_module(f"{pkgname}.{m}") for m in order}
owner = {}
for m, mod in mods.items():
    for n, _ in vars(mod).items():
        owner.setdefault(n, [])
for n in names:
    if not hasattr(fac, n):
        out["missing_facade"].append(n)
for m, used in modnames.items():
    mod = mods[m]
    for n in used:
        if not hasattr(mod, n):
            out["unresolved"].append(f"{m}.{n}")
for m, mod in mods.items():
    for n in names:
        if n in vars(mod) and hasattr(fac, n) and getattr(mod, "__name__") and not n.startswith("__"):
            v = vars(mod)[n]
            if getattr(v, "__module__", None) == mod.__name__ and getattr(fac, n) is not v:
                out["identity"].append(f"{m}.{n}")
print(json.dumps(out))
"""
    builtin_names = set(dir(builtins))
    modnames = {
        m: sorted((used & original_globals) - builtin_names)
        for m, used in module_names.items()
    }
    for mode in ("flat", "package"):
        res = subprocess.run(
            [sys.executable, "-c", probe, mode, str(Path(args.facade).parent), str(REPO),
             json.dumps(sorted(original_globals)), json.dumps(modnames), json.dumps(ORDER)],
            capture_output=True, text=True, cwd=str(REPO),
        )
        if res.returncode != 0:
            failures.append(f"{mode} import probe crashed: {res.stderr.strip()[-800:]}")
            continue
        out = json.loads(res.stdout.strip().splitlines()[-1])
        for k, v in out.items():
            if v:
                failures.append(f"{mode} import: {k} -> {v[:20]}")

    facade_src = Path(args.facade).read_text(encoding="utf-8-sig")
    ftree = ast.parse(facade_src)
    if not (ftree.body and is_main_guard(ftree.body[-1]) and "main()" in ast.unparse(ftree.body[-1])):
        failures.append("facade must end with `if __name__ == \"__main__\": main()`")

    # Phase 3b SQL parity: every provenance SQL statement of the original must exist verbatim (whitespace-
    # normalized) in the package (DAO), so routing through ProvenanceStore cannot silently change SQL.
    sql_missing = sql_parity(before_src, pkg)
    if sql_missing:
        failures.append(f"provenance SQL drift: {len(sql_missing)} original statement(s) missing from package: {sql_missing[:5]}")
    else:
        notes.append("provenance SQL parity: every original provenance statement is present verbatim in the package")

    print("=== Gateway split AST-equivalence verification ===")
    print(f"before symbols={len(b_defs)} after symbols={len(a_defs)} identical={identical} "
          f"changed={len(changed)} ast_nodes before={b_nodes} after={a_nodes} modules={len(module_names)}")
    for n in notes:
        print(f"[NOTE] {n}")
    for f in failures:
        print(f"[FAIL] {f}")
    print(f"GATEWAY_SPLIT_AST {'PASS' if not failures else 'FAIL'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
