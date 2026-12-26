"""Cross-language parity: Python and Node must agree on validation reports and hashes byte for byte."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = ROOT / "cli" / "delegation_manifest.py"
NODE = ROOT / "cli" / "delegation-manifest.mjs"


def call(cmd, *args):
    return subprocess.run([*cmd, *map(str, args)], capture_output=True)


def main() -> int:
    failures = 0
    checked = 0
    for f in sorted((ROOT / "vectors").glob("*/*.json")):
        for command in ("validate", "hash"):
            a = call([sys.executable, str(PY)], command, f)
            b = call(["node", str(NODE)], command, f)
            checked += 1
            if a.returncode != b.returncode or a.stdout != b.stdout:
                failures += 1
                print(f"MISMATCH {command} {f.relative_to(ROOT)}")
    index = json.loads((ROOT / "vectors" / "index.json").read_text())
    print(f"parity {'PASS' if failures == 0 else 'FAIL'}: {checked} comparisons across {len(index['cases'])} vectors")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
