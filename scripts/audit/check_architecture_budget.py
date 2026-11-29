#!/usr/bin/env python3
"""Wave 10 (RC2 + RC4) architecture & complexity budget guard.

Fails (exit 1) when any structural budget frozen by docs/specs/07_escrow_pause_state_machine_spec.md or
the Wave 10 gateway split is exceeded:

Escrow (contracts/registry/GenomicsEscrowEngine.sol)
  * zero `for` / `while` / `do` loops in the deadline functions (and in the whole engine),
  * `struct PauseState` has <= 11 fields and contains no `mapping` (nested or otherwise).
GenomicsRegistry
  * live deploy initcode (artifact `bytecode` + 96 B constructor args) leaves >= 500 B headroom under the
    EIP-3860 limit of 49,152 B (requires compiled Hardhat artifacts; fails closed when missing).
Gateway (deploy/genochain_gateway/ + deploy/ipfs_access_gateway.py facade)
  * every module <= 2,500 lines,
  * provenance SQL (string literals naming `upload_provenance` / `pending_provenance_purges` / `gdpr_meta` /
    `sha_verified`) and literal `sha_verified` level comparisons appear ONLY inside
    deploy/genochain_gateway/provenance_store.py (AST-based: comments/docstrings/identifiers are not SQL).

Usage: python scripts/audit/check_architecture_budget.py [--repo-root PATH] [--selftest]
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tempfile
from pathlib import Path

EIP3860_INITCODE_LIMIT = 49_152
REGISTRY_CONSTRUCTOR_ARG_BYTES = 96
MIN_REGISTRY_DEPLOY_HEADROOM = 500
MAX_PAUSESTATE_FIELDS = 11
MAX_GATEWAY_MODULE_LINES = 2_500
ESCROW_REL = Path("contracts/registry/GenomicsEscrowEngine.sol")
REGISTRY_ARTIFACT_REL = Path("artifacts/contracts/GenomicsRegistry.sol/GenomicsRegistry.json")
GATEWAY_PKG_REL = Path("deploy/genochain_gateway")
GATEWAY_FACADE_REL = Path("deploy/ipfs_access_gateway.py")
DAO_MODULE = "provenance_store.py"
EXPECTED_GATEWAY_MODULES = {
    "__init__.py", "_common.py", "cid.py", "netutil.py", "provenance_store.py", "upload_limiter.py",
    "siwe.py", "registry_adapter.py", "catalog_index.py", "kubo_adapter.py", "authz.py",
    "gdpr_reconciler.py", "download_guard.py", "server.py", "cli.py",
}
DEADLINE_EXTRA_FUNCS = {"_effectiveGrantExpiry", "_requireStuckPausedEligible"}
MIN_DEADLINE_FUNCS = 4
LOOP_RE = re.compile(r"\b(for|while)\s*\(|\bdo\s*\{")


def strip_solidity_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            seg = src[i: n if j < 0 else j + 2]
            out.append("\n" * seg.count("\n"))
            i = n if j < 0 else j + 2
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def _block_after(src: str, start: int) -> tuple[str, int] | None:
    open_i = src.find("{", start)
    if open_i < 0:
        return None
    depth = 0
    for k in range(open_i, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[open_i + 1:k], k
    return None


def solidity_functions(src: str) -> dict[str, str]:
    funcs = {}
    for m in re.finditer(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", src):
        # Interface/abstract declarations end with ';' before any '{'.
        semi = src.find(";", m.end())
        brace = src.find("{", m.end())
        if brace < 0 or (0 <= semi < brace):
            continue
        blk = _block_after(src, m.end())
        if blk:
            funcs[m.group(1)] = blk[0]
    return funcs


def check_escrow(root: Path) -> list[str]:
    errs = []
    path = root / ESCROW_REL
    if not path.is_file():
        return [f"escrow: missing {ESCROW_REL}"]
    src = strip_solidity_comments(path.read_text(encoding="utf-8"))
    funcs = solidity_functions(src)
    deadline_funcs = {n: b for n, b in funcs.items() if "deadline" in n.lower() or n in DEADLINE_EXTRA_FUNCS}
    if len(deadline_funcs) < MIN_DEADLINE_FUNCS:
        errs.append(f"escrow: only {len(deadline_funcs)} deadline functions found (expected >= {MIN_DEADLINE_FUNCS}); guard would be vacuous")
    for name, body in sorted(deadline_funcs.items()):
        if LOOP_RE.search(body):
            errs.append(f"escrow: loop found in deadline function {name}()")
    total_loops = len(LOOP_RE.findall(src))
    if total_loops:
        errs.append(f"escrow: {total_loops} for/while/do loop(s) in GenomicsEscrowEngine.sol (budget 0)")
    m = re.search(r"\bstruct\s+PauseState\s*\{", src)
    if not m:
        errs.append("escrow: struct PauseState not found")
    else:
        blk = _block_after(src, m.start())
        body = blk[0] if blk else ""
        fields = [f.strip() for f in body.split(";") if f.strip()]
        if len(fields) > MAX_PAUSESTATE_FIELDS:
            errs.append(f"escrow: PauseState has {len(fields)} fields (budget <= {MAX_PAUSESTATE_FIELDS})")
        if re.search(r"\bmapping\s*\(", body):
            errs.append("escrow: PauseState contains a mapping (nested mappings forbidden)")
        print(f"[escrow] deadline functions={sorted(deadline_funcs)} loops=0? {total_loops == 0} PauseState fields={len(fields)}")
    return errs


def check_registry(root: Path) -> list[str]:
    art = root / REGISTRY_ARTIFACT_REL
    if not art.is_file():
        return [f"registry: missing compiled artifact {REGISTRY_ARTIFACT_REL} (run `npx hardhat compile` first; fail-closed)"]
    data = json.loads(art.read_text(encoding="utf-8"))
    init_hex = data.get("bytecode", "")
    if not (isinstance(init_hex, str) and init_hex.startswith("0x") and len(init_hex) > 2):
        return ["registry: artifact has empty initcode"]
    init_size = (len(init_hex) - 2) // 2
    deploy = init_size + REGISTRY_CONSTRUCTOR_ARG_BYTES
    headroom = EIP3860_INITCODE_LIMIT - deploy
    print(f"[registry] DeployInit={deploy} B (init {init_size} + {REGISTRY_CONSTRUCTOR_ARG_BYTES} B args) headroom={headroom} B (budget >= {MIN_REGISTRY_DEPLOY_HEADROOM})")
    if headroom < MIN_REGISTRY_DEPLOY_HEADROOM:
        return [f"registry: deploy headroom {headroom} B < {MIN_REGISTRY_DEPLOY_HEADROOM} B"]
    return []


def check_gateway(root: Path) -> list[str]:
    errs = []
    pkg = root / GATEWAY_PKG_REL
    if not pkg.is_dir():
        return [f"gateway: package {GATEWAY_PKG_REL} missing"]
    present = {p.name for p in pkg.glob("*.py")}
    missing = sorted(EXPECTED_GATEWAY_MODULES - present)
    if missing:
        errs.append(f"gateway: missing modules {missing}")
    files = sorted(pkg.glob("*.py")) + [root / GATEWAY_FACADE_REL]
    for f in files:
        if not f.is_file():
            errs.append(f"gateway: missing {f.relative_to(root)}")
            continue
        text = f.read_text(encoding="utf-8")
        n = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
        rel = f.relative_to(root).as_posix()
        print(f"[gateway] {rel}: {n} lines")
        if n > MAX_GATEWAY_MODULE_LINES:
            errs.append(f"gateway: {rel} has {n} lines (budget <= {MAX_GATEWAY_MODULE_LINES})")
        if f.name == DAO_MODULE and f.parent == pkg:
            continue
        errs += provenance_leaks(text, rel)
    return errs


_PROV_SQL_RE = re.compile(r"\b(upload_provenance|pending_provenance_purges|gdpr_meta|sha_verified)\b")


def provenance_leaks(text: str, rel: str) -> list[str]:
    """AST scan of a non-DAO module.

    Violations: (a) any non-docstring string constant naming a provenance table or the `sha_verified`
    column (i.e. provenance SQL outside the DAO); (b) any comparison of a `*sha_verified*` name/attribute
    against a numeric literal (level semantics must come from ProvenanceStore.DIRECT/CHILD/UNVERIFIED).
    Comments, docstrings, and identifiers such as `get_upload_provenance` are not SQL and are allowed.
    """
    errs = []
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [f"gateway: {rel} does not parse: {exc}"]
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            m = _PROV_SQL_RE.search(node.value)
            if m:
                errs.append(f"gateway: provenance SQL literal '{m.group(1)}' outside {DAO_MODULE}: {rel}:{node.lineno}")
        elif isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            names = [ast.unparse(o) for o in operands if isinstance(o, (ast.Name, ast.Attribute, ast.Subscript))]
            has_lit = any(isinstance(o, ast.Constant) and isinstance(o.value, int) and not isinstance(o.value, bool) for o in operands)
            if has_lit and any("sha_verified" in n for n in names):
                errs.append(f"gateway: literal sha_verified comparison outside {DAO_MODULE}: {rel}:{node.lineno}")
    return errs


def run(root: Path) -> int:
    errs = check_escrow(root) + check_registry(root) + check_gateway(root)
    for e in errs:
        print(f"[FAIL] {e}")
    print(f"ARCHITECTURE_BUDGET {'PASS' if not errs else 'FAIL'} ({len(errs)} violation(s))")
    return 0 if not errs else 1


def selftest() -> int:
    """Synthetic negative tests: every budget must fail when violated."""
    ok = True
    good_sol = """contract X { struct PauseState { uint256 a; uint256 b; }
      function _escrowDeadlines() internal { uint x = 1; }
      function _escrowLockDeadline() internal { }
      function _baseEscrowLockDeadline() internal { }
      function _effectiveGrantExpiry() internal { } }"""
    cases = {
        "loop in deadline fn": good_sol.replace("uint x = 1;", "for (uint i; i < 2; ++i) {}"),
        "too many PauseState fields": good_sol.replace("uint256 b;", " ".join(f"uint256 f{i};" for i in range(11))),
        "mapping in PauseState": good_sol.replace("uint256 b;", "mapping(uint256 => uint256) m;"),
        "vacuous (renamed deadline fns)": good_sol.replace("Deadline", "Dl").replace("_effectiveGrantExpiry", "_x"),
    }
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / ESCROW_REL).parent.mkdir(parents=True)
        (root / ESCROW_REL).write_text(good_sol, encoding="utf-8")
        base = check_escrow(root)
        print(f"selftest baseline escrow errors: {base}")
        ok &= base == []
        for name, src in cases.items():
            (root / ESCROW_REL).write_text(src, encoding="utf-8")
            res = check_escrow(root)
            print(f"selftest {'PASS' if res else 'FAIL'}: {name} -> {res}")
            ok &= bool(res)
        # comment-only loop must NOT trip the guard
        (root / ESCROW_REL).write_text(good_sol.replace("uint x = 1;", "// for (uint i;;) {}\n/* while (true) {} */"), encoding="utf-8")
        res = check_escrow(root)
        print(f"selftest {'PASS' if not res else 'FAIL'}: commented loops ignored -> {res}")
        ok &= not res
        # registry headroom
        art = root / REGISTRY_ARTIFACT_REL
        art.parent.mkdir(parents=True)
        art.write_text(json.dumps({"bytecode": "0x" + "00" * (EIP3860_INITCODE_LIMIT - 96 - 499)}), encoding="utf-8")
        res = check_registry(root)
        print(f"selftest {'PASS' if res else 'FAIL'}: 499 B headroom rejected")
        ok &= bool(res)
        art.write_text(json.dumps({"bytecode": "0x" + "00" * (EIP3860_INITCODE_LIMIT - 96 - 500)}), encoding="utf-8")
        res = check_registry(root)
        print(f"selftest {'PASS' if not res else 'FAIL'}: 500 B headroom accepted")
        ok &= not res
        # gateway literal outside DAO + oversize module
        pkg = root / GATEWAY_PKG_REL
        pkg.mkdir(parents=True)
        for mod in EXPECTED_GATEWAY_MODULES:
            (pkg / mod).write_text("x = 1\n", encoding="utf-8")
        (root / GATEWAY_FACADE_REL).write_text("from genochain_gateway import *\n", encoding="utf-8")
        (pkg / DAO_MODULE).write_text("SQL = 'SELECT sha_verified FROM upload_provenance'\n", encoding="utf-8")
        res = check_gateway(root)
        print(f"selftest {'PASS' if not res else 'FAIL'}: literals inside DAO accepted")
        ok &= not res
        (pkg / "server.py").write_text("q = 'DELETE FROM pending_provenance_purges'\n", encoding="utf-8")
        res = check_gateway(root)
        print(f"selftest {'PASS' if res else 'FAIL'}: provenance SQL outside DAO rejected")
        ok &= bool(res)
        (pkg / "server.py").write_text(
            '"""Docstring may mention upload_provenance.sha_verified."""\n'
            "# comment: upload_provenance sha_verified gdpr_meta\n"
            "def get_upload_provenance(sha_verified=True):\n    return sha_verified\n",
            encoding="utf-8",
        )
        res = check_gateway(root)
        print(f"selftest {'PASS' if not res else 'FAIL'}: comments/docstrings/identifiers/kwarg names allowed -> {res}")
        ok &= not res
        (pkg / "server.py").write_text("def f(row_sha_verified):\n    return row_sha_verified == 2\n", encoding="utf-8")
        res = check_gateway(root)
        print(f"selftest {'PASS' if res else 'FAIL'}: literal sha_verified comparison outside DAO rejected")
        ok &= bool(res)
        (pkg / "server.py").write_text("x = 1\n" * (MAX_GATEWAY_MODULE_LINES + 1), encoding="utf-8")
        res = check_gateway(root)
        print(f"selftest {'PASS' if res else 'FAIL'}: oversize module rejected")
        ok &= bool(res)
    print(f"SELFTEST {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    return run(Path(args.repo_root))


if __name__ == "__main__":
    sys.exit(main())
