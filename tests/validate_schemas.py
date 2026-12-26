"""Check vectors against the JSON Schema where the schema alone can decide (requires jsonschema)."""
import json
import sys
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
schema = json.loads((ROOT / "schemas" / "agent-delegation-manifest.v1.schema.json").read_text())
jsonschema.Draft202012Validator.check_schema(schema)
v = jsonschema.Draft202012Validator(schema)
# Invalid vectors that break semantic rules (chain continuity, hash, dates, delegation types)
# are schema-valid by design; the CLIs reject them.
SEMANTIC_ONLY = {
    "invalid/broken-delegation-chain.json",
    "invalid/chain-ends-at-other-agent.json",
    "invalid/delegation-type-mismatch.json",
    "invalid/expires-before-issued.json",
    "invalid/tampered-spend-cap.json",
}
failures = 0
for case in json.loads((ROOT / "vectors" / "index.json").read_text())["cases"]:
    errors = list(v.iter_errors(json.loads((ROOT / "vectors" / case["file"]).read_text())))
    expect_valid = case["expect"] == "PASS" or case["file"] in SEMANTIC_ONLY
    ok = (not errors) == expect_valid
    failures += 0 if ok else 1
    print(f"{case['file']}: schema {'valid' if not errors else 'invalid'} ({'ok' if ok else 'UNEXPECTED'})")
print("schema validation", "PASS" if failures == 0 else "FAIL")
sys.exit(0 if failures == 0 else 1)
