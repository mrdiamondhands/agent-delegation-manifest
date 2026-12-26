import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { canonicalJson, manifestHash, validateManifest, loadJson, verifyVectors } from "../cli/delegation-manifest.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "cli", "delegation-manifest.mjs");
const PY_CLI = path.join(ROOT, "cli", "delegation_manifest.py");
const VECTORS = path.join(ROOT, "vectors");
const node = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
const py = (...args) => spawnSync("python3", [PY_CLI, ...args], { encoding: "utf8" });

test("canonical JSON rules", () => {
  assert.equal(canonicalJson({ b: 1, a: "café 😀" }), '{"a":"café 😀","b":1}');
  assert.equal(canonicalJson({ "\u{1F600}": 1, "\uFF21": 2 }), '{"\uFF21":2,"\u{1F600}":1}');
  assert.throws(() => canonicalJson({ n: 0.5 }));
});

test("valid vectors pass and invalid vectors fail", () => {
  for (const f of fs.readdirSync(path.join(VECTORS, "valid"))) {
    assert.equal(node("validate", path.join(VECTORS, "valid", f)).status, 0, f);
  }
  for (const f of fs.readdirSync(path.join(VECTORS, "invalid"))) {
    assert.equal(node("validate", path.join(VECTORS, "invalid", f)).status, 1, f);
  }
});

test("hash excludes manifest_sha256 and matches stored value", () => {
  const m = loadJson(path.join(VECTORS, "valid", "direct-human-delegation.json"));
  assert.equal(manifestHash(m), m.manifest_sha256);
  assert.equal(validateManifest(m).length, 0);
  m.manifest_sha256 = "f".repeat(64);
  assert.notEqual(manifestHash(m), m.manifest_sha256);
  assert.equal(validateManifest(m).length, 1);
});

test("tampering with any authority field changes the hash", () => {
  const file = path.join(VECTORS, "valid", "direct-human-delegation.json");
  const m = loadJson(file);
  const before = manifestHash(m);
  m.human_authority.kill_switch_owner.principal_id = "human:someone-else";
  assert.notEqual(manifestHash(m), before);
});

test("python and node agree byte for byte", () => {
  for (const dir of ["valid", "invalid"]) {
    for (const f of fs.readdirSync(path.join(VECTORS, dir))) {
      const file = path.join(VECTORS, dir, f);
      const a = py("validate", file);
      const b = node("validate", file);
      assert.equal(a.status, b.status, f);
      assert.equal(a.stdout, b.stdout, f);
      assert.equal(py("hash", file).stdout, node("hash", file).stdout, f);
    }
  }
});

test("bundled vectors match expectations", () => {
  const [ok, results] = verifyVectors();
  assert.ok(ok, JSON.stringify(results));
  assert.equal(results.length, 14);
});

test("missing file exits 2", () => {
  assert.equal(node("validate", path.join(VECTORS, "missing.json")).status, 2);
});
