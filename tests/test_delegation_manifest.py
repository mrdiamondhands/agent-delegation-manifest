"""Tests for the Python agent delegation manifest validator."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

import delegation_manifest as d  # noqa: E402

CLI = ROOT / "cli" / "delegation_manifest.py"
NODE_CLI = ROOT / "cli" / "delegation-manifest.mjs"
VECTORS = ROOT / "vectors"
VALID = VECTORS / "valid" / "direct-human-delegation.json"


def run(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True, text=True)


def run_node(*args):
    return subprocess.run(["node", str(NODE_CLI), *map(str, args)], capture_output=True, text=True)


class TestCanonical(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(d.canonical_json({"b": 1, "a": "café 😀"}), '{"a":"café 😀","b":1}')
        self.assertEqual(d.canonical_json({"\U0001F600": 1, "\uFF21": 2}), '{"\uFF21":2,"\U0001F600":1}')
        with self.assertRaises(d.ManifestError):
            d.canonical_json({"n": 0.5})

    def test_matches_receipt_reference(self):
        ref = ROOT.parent / "sha256-compliance-receipts" / "cli" / "receipts.py"
        if not ref.exists():
            self.skipTest("sibling checkout not present")
        import importlib.util

        spec = importlib.util.spec_from_file_location("ref_receipts", ref)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        m = d.load_json(VALID)
        self.assertEqual(d.canonical_json(m), mod.canonical_json(mod.normalize_numbers(m)))

    def test_hash_excludes_manifest_sha256(self):
        m = d.load_json(VALID)
        h = d.manifest_hash(m)
        m2 = copy.deepcopy(m)
        m2["manifest_sha256"] = "f" * 64
        self.assertEqual(d.manifest_hash(m2), h)
        self.assertEqual(h, m["manifest_sha256"])


class TestCli(unittest.TestCase):
    def test_valid_passes(self):
        for f in sorted((VECTORS / "valid").glob("*.json")):
            res = run("validate", f)
            self.assertEqual(res.returncode, 0, f.name + res.stdout)

    def test_invalid_fails(self):
        for f in sorted((VECTORS / "invalid").glob("*.json")):
            res = run("validate", f)
            self.assertEqual(res.returncode, 1, f.name + res.stdout)

    def test_missing_file_exit_2(self):
        self.assertEqual(run("validate", VECTORS / "nope.json").returncode, 2)

    def test_duplicate_key_exit_2(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "dup.json"
            f.write_text('{"schema_version": "1.0", "schema_version": "1.0"}', encoding="utf-8")
            self.assertEqual(run("validate", f).returncode, 2)

    def test_seal_roundtrip(self):
        m = json.loads(VALID.read_text(encoding="utf-8"))
        del m["manifest_sha256"]
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "unsealed.json"
            out = Path(t) / "sealed.json"
            src.write_text(json.dumps(m), encoding="utf-8")
            res = run("seal", src, "--out", out)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(out.read_text())["manifest_sha256"], json.loads(VALID.read_text())["manifest_sha256"])
            self.assertEqual(run("validate", out).returncode, 0)
            node_out = Path(t) / "sealed-node.json"
            res = run_node("seal", src, "--out", node_out)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out.read_bytes(), node_out.read_bytes())

    def test_seal_rejects_invalid_structure(self):
        m = json.loads((VECTORS / "invalid" / "missing-kill-switch-owner.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "bad.json"
            src.write_text(json.dumps(m), encoding="utf-8")
            self.assertEqual(run("seal", src).returncode, 2)

    def test_vectors(self):
        ok, results = d.verify_vectors()
        self.assertTrue(ok, results)
        self.assertEqual(len(results), 14)
        self.assertEqual(run("verify-vectors").returncode, 0)
        self.assertEqual(run_node("verify-vectors").returncode, 0)


class TestParity(unittest.TestCase):
    def test_hash_parity_and_validation_parity(self):
        files = sorted(VECTORS.glob("*/*.json"))
        self.assertGreaterEqual(len(files), 14)
        for f in files:
            py = run("validate", f)
            nd = run_node("validate", f)
            self.assertEqual(py.returncode, nd.returncode, f.name)
            self.assertEqual(json.loads(py.stdout), json.loads(nd.stdout), f.name)
            hp = run("hash", f)
            hn = run_node("hash", f)
            self.assertEqual(hp.returncode, hn.returncode, f.name)
            self.assertEqual(hp.stdout, hn.stdout, f.name)

    def test_parity_script(self):
        res = subprocess.run([sys.executable, str(ROOT / "tests" / "parity.py")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class TestSchema(unittest.TestCase):
    def test_valid_vectors_match_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "agent-delegation-manifest.v1.schema.json").read_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        v = jsonschema.Draft202012Validator(schema)
        for f in sorted((VECTORS / "valid").glob("*.json")):
            v.validate(json.loads(f.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
