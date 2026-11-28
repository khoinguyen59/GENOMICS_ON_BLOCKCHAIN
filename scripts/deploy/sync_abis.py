import argparse
import json
import os
import sys


def sync(check_only: bool = False) -> int:
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    contracts = [
        ("GenomicToken", os.path.join(base_dir, "frontend", "src", "contracts", "GenomicTokenABI.json")),
        ("GenomicNFT", os.path.join(base_dir, "frontend", "src", "contracts", "GenomicNFTABI.json")),
        ("GenomicsRegistry", os.path.join(base_dir, "frontend", "src", "contracts", "GenomicsRegistryABI.json")),
        ("GenomicZkVerifier", os.path.join(base_dir, "frontend", "src", "contracts", "GenomicZkVerifierABI.json")),
        ("GenomicTimelock", os.path.join(base_dir, "frontend", "src", "contracts", "GenomicTimelockABI.json")),
    ]
    failures = []
    for cname, dest in contracts:
        art_path = os.path.join(base_dir, "artifacts", "contracts", f"{cname}.sol", f"{cname}.json")
        if not os.path.exists(art_path):
            print(f"[FAIL] Artifact not found: {art_path}")
            failures.append(cname)
            continue
        with open(art_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        abi = data.get("abi", [])
        if check_only:
            if not os.path.exists(dest):
                print(f"[FAIL] Missing synced ABI file: {dest}")
                failures.append(cname)
                continue
            with open(dest, "r", encoding="utf-8") as f:
                existing = json.load(f)
            if existing != abi:
                print(f"[FAIL] ABI drift detected for {cname}: {dest} does not match compiled artifact. Run python scripts/deploy/sync_abis.py")
                failures.append(cname)
                continue
            print(f"[OK] {cname} ABI matches compiled artifact ({len(abi)} entries)")
        else:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8", newline="\n") as f:
                json.dump(abi, f, indent=2)
                f.write("\n")
            print(f"[OK] Synced {cname} ABI ({len(abi)} entries) -> {dest}")
    return 1 if failures else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sync or verify compiled contract ABIs in frontend/src/contracts/")
    parser.add_argument("--check", action="store_true", help="Verify ABIs match artifacts without modifying files (exit 1 on drift)")
    args = parser.parse_args()
    sys.exit(sync(check_only=args.check))
