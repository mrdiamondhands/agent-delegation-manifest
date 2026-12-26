#!/usr/bin/env python3
"""agent-delegation-manifest (Python): validate agent delegation manifests and hash them.

A manifest records who delegated authority to an AI agent, the tools, scopes,
and spend caps it may use, any delegation chain, and the named human who holds
kill-switch and override authority.

Canonical JSON and SHA-256 follow sha256-compliance-receipts v1 and
human-override-log-spec v1, so a manifest hash can be recorded in a receipt
payload or alongside an override log.

Commands: validate, hash, seal, verify-vectors

A documented authority record for an AI agent, not legal advice or a certification.
Python standard library only.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
SCOPE_NOTICE = "A documented authority record for an AI agent, not legal advice or a certification."
MAX_SAFE_INT = 9007199254740991
ROOT = Path(__file__).resolve().parent.parent

TOP_FIELDS = (
    "schema_version", "manifest_id", "tenant_id", "issued_at", "expires_at", "agent",
    "delegator", "delegation_chain", "permissions", "human_authority", "hash_algorithm",
    "scope_notice", "manifest_sha256",
)
PRINCIPAL_TYPES = ("human", "organization", "agent", "vendor")
DELEGATION_TYPES = ("human-to-agent", "organization-to-agent", "agent-to-agent", "vendor-to-agent", "vendor-to-vendor", "human-to-vendor", "organization-to-vendor")
PERIODS = ("per-action", "per-day", "per-month", "total")

RE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,119}$")
RE_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RE_SCOPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$")
RE_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
RE_SHA = re.compile(r"^[0-9a-f]{64}$")
RE_CUR = re.compile(r"^[A-Z]{3}$")


class ManifestError(ValueError):
    """Input or usage error (exit code 2)."""


# ------------------------------------------------------------ canonical JSON

def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise ManifestError(f"{path}: integer is outside the safe range for cross-language hashing")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ManifestError(f"{path}: non-finite numbers are not allowed")
        if value == 0.0 or (value.is_integer() and abs(value) <= MAX_SAFE_INT):
            return
        raise ManifestError(f"{path}: non-integer numbers are not allowed in canonical JSON")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _check(v, f"{path}.{k}")
        return
    raise ManifestError(f"{path}: unsupported JSON value type {type(value).__name__}")


def _normalize(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float):
        if value == 0.0:
            return 0
        return int(value) if value.is_integer() else value
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items()}
    return value


def canonical_json(obj: Any) -> str:
    _check(obj, "$")
    return json.dumps(_normalize(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ManifestError(f"duplicate object key {json.dumps(k)}")
        out[k] = v
    return out


def load_json(path: str | Path) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{path}: not valid UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_pairs)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{path}: invalid JSON: {exc.msg} at line {exc.lineno}") from exc


def manifest_hash(manifest: dict[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


# ------------------------------------------------------------ validation

def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _utc_ok(v: Any) -> bool:
    if not isinstance(v, str) or not RE_UTC.match(v):
        return False
    try:
        _dt.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


class _V:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def obj(self, value: Any, path: str, fields: tuple[str, ...]) -> bool:
        if not isinstance(value, dict):
            self.err(f"{path}: must be an object")
            return False
        ok = True
        for k in sorted(set(value) - set(fields)):
            self.err(f"{path}: unknown field {json.dumps(k)}")
            ok = False
        for k in fields:
            if k not in value:
                self.err(f"{path}: missing required field {k}")
                ok = False
        return ok

    def string(self, value: Any, path: str, regex: re.Pattern[str] | None = None, max_len: int = 200) -> None:
        if not isinstance(value, str) or not value or len(value) > max_len:
            self.err(f"{path}: must be a string of 1 to {max_len} characters")
        elif regex is not None and not regex.match(value):
            self.err(f"{path}: has an invalid format")

    def enum(self, value: Any, path: str, allowed: tuple[str, ...]) -> None:
        if value not in allowed:
            self.err(f"{path}: must be one of {', '.join(allowed)}")

    def scopes(self, value: Any, path: str, min_items: int = 0) -> None:
        if not isinstance(value, list):
            self.err(f"{path}: must be an array")
            return
        if len(value) < min_items:
            self.err(f"{path}: must have at least {min_items} item(s)")
        seen = set()
        for i, s in enumerate(value):
            self.string(s, f"{path}[{i}]", RE_SCOPE, 120)
            if isinstance(s, str):
                if s in seen:
                    self.err(f"{path}: duplicate scope {json.dumps(s)}")
                seen.add(s)

    def human(self, value: Any, path: str) -> None:
        if self.obj(value, path, ("principal_id", "display_name", "role")):
            self.string(value["principal_id"], f"{path}.principal_id", RE_ID, 120)
            self.string(value["display_name"], f"{path}.display_name")
            self.string(value["role"], f"{path}.role")


def validate_manifest(m: Any, check_hash: bool = True) -> list[str]:
    v = _V()
    if not v.obj(m, "manifest", TOP_FIELDS):
        return v.errors
    if m["schema_version"] != "1.0":
        v.err('manifest: schema_version must be "1.0"')
    v.string(m["manifest_id"], "manifest.manifest_id", RE_ID, 120)
    v.string(m["tenant_id"], "manifest.tenant_id", RE_TENANT, 64)
    if not _utc_ok(m["issued_at"]):
        v.err("manifest.issued_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ")
    if m["expires_at"] is not None:
        if not _utc_ok(m["expires_at"]):
            v.err("manifest.expires_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ or null")
        elif _utc_ok(m["issued_at"]) and m["expires_at"] <= m["issued_at"]:
            v.err("manifest.expires_at: must be later than issued_at")

    agent_id = None
    if v.obj(m["agent"], "manifest.agent", ("agent_id", "agent_name", "operator")):
        v.string(m["agent"]["agent_id"], "manifest.agent.agent_id", RE_ID, 120)
        v.string(m["agent"]["agent_name"], "manifest.agent.agent_name")
        v.string(m["agent"]["operator"], "manifest.agent.operator")
        agent_id = m["agent"]["agent_id"]

    delegator_id = delegator_type = None
    if v.obj(m["delegator"], "manifest.delegator", ("principal_id", "principal_type", "display_name")):
        v.string(m["delegator"]["principal_id"], "manifest.delegator.principal_id", RE_ID, 120)
        v.enum(m["delegator"]["principal_type"], "manifest.delegator.principal_type", PRINCIPAL_TYPES)
        v.string(m["delegator"]["display_name"], "manifest.delegator.display_name")
        delegator_id = m["delegator"]["principal_id"]
        delegator_type = m["delegator"]["principal_type"]

    chain = m["delegation_chain"]
    if not isinstance(chain, list) or not chain:
        v.err("manifest.delegation_chain: must be a non-empty array")
    else:
        prev_to = None
        chain_fields = ("step", "from_principal", "from_type", "to_principal", "to_type", "delegation_type", "granted_at", "scopes")
        for i, link in enumerate(chain):
            p = f"manifest.delegation_chain[{i}]"
            if not v.obj(link, p, chain_fields):
                prev_to = None
                continue
            if not _is_int(link["step"]) or link["step"] != i:
                v.err(f"{p}.step: must equal {i}")
            v.string(link["from_principal"], f"{p}.from_principal", RE_ID, 120)
            v.string(link["to_principal"], f"{p}.to_principal", RE_ID, 120)
            v.enum(link["from_type"], f"{p}.from_type", PRINCIPAL_TYPES)
            v.enum(link["to_type"], f"{p}.to_type", PRINCIPAL_TYPES)
            v.enum(link["delegation_type"], f"{p}.delegation_type", DELEGATION_TYPES)
            if not _utc_ok(link["granted_at"]):
                v.err(f"{p}.granted_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ")
            v.scopes(link["scopes"], f"{p}.scopes")
            if i == 0:
                if delegator_id is not None and link["from_principal"] != delegator_id:
                    v.err(f"{p}.from_principal: must equal delegator.principal_id")
                if delegator_type is not None and link["from_type"] != delegator_type:
                    v.err(f"{p}.from_type: must equal delegator.principal_type")
            elif prev_to is not None and link["from_principal"] != prev_to:
                v.err(f"{p}.from_principal: must equal the previous link's to_principal")
            dt = link["delegation_type"]
            if dt == "agent-to-agent" and (link["from_type"] != "agent" or link["to_type"] != "agent"):
                v.err(f"{p}: agent-to-agent requires from_type and to_type agent")
            if dt == "vendor-to-agent" and (link["from_type"] != "vendor" or link["to_type"] != "agent"):
                v.err(f"{p}: vendor-to-agent requires from_type vendor and to_type agent")
            if dt == "vendor-to-vendor" and (link["from_type"] != "vendor" or link["to_type"] != "vendor"):
                v.err(f"{p}: vendor-to-vendor requires from_type and to_type vendor")
            if dt == "human-to-agent" and (link["from_type"] != "human" or link["to_type"] != "agent"):
                v.err(f"{p}: human-to-agent requires from_type human and to_type agent")
            if dt == "organization-to-agent" and (link["from_type"] != "organization" or link["to_type"] != "agent"):
                v.err(f"{p}: organization-to-agent requires from_type organization and to_type agent")
            if dt == "human-to-vendor" and (link["from_type"] != "human" or link["to_type"] != "vendor"):
                v.err(f"{p}: human-to-vendor requires from_type human and to_type vendor")
            if dt == "organization-to-vendor" and (link["from_type"] != "organization" or link["to_type"] != "vendor"):
                v.err(f"{p}: organization-to-vendor requires from_type organization and to_type vendor")
            prev_to = link["to_principal"]
        last = chain[-1]
        if isinstance(last, dict) and agent_id is not None and last.get("to_principal") != agent_id:
            v.err("manifest.delegation_chain: the last link must end at agent.agent_id")
        if isinstance(last, dict) and "to_type" in last and last.get("to_type") != "agent":
            v.err("manifest.delegation_chain: the last link must end at an agent")

    perms = m["permissions"]
    if v.obj(perms, "manifest.permissions", ("tools", "spend_caps")):
        tools = perms["tools"]
        if not isinstance(tools, list):
            v.err("manifest.permissions.tools: must be an array")
        else:
            ids = set()
            for i, t in enumerate(tools):
                p = f"manifest.permissions.tools[{i}]"
                if not v.obj(t, p, ("tool_id", "scopes", "requires_human_approval")):
                    continue
                v.string(t["tool_id"], f"{p}.tool_id", RE_ID, 120)
                if isinstance(t["tool_id"], str):
                    if t["tool_id"] in ids:
                        v.err(f"{p}.tool_id: duplicate tool {json.dumps(t['tool_id'])}")
                    ids.add(t["tool_id"])
                v.scopes(t["scopes"], f"{p}.scopes", 1)
                if not isinstance(t["requires_human_approval"], bool):
                    v.err(f"{p}.requires_human_approval: must be true or false")
        caps = perms["spend_caps"]
        if not isinstance(caps, list):
            v.err("manifest.permissions.spend_caps: must be an array")
        else:
            for i, c in enumerate(caps):
                p = f"manifest.permissions.spend_caps[{i}]"
                if not v.obj(c, p, ("currency", "max_amount_minor", "period")):
                    continue
                if not isinstance(c["currency"], str) or not RE_CUR.match(c["currency"]):
                    v.err(f"{p}.currency: must be a 3-letter uppercase currency code")
                amt = c["max_amount_minor"]
                if not _is_int(amt) or amt < 0 or amt > MAX_SAFE_INT:
                    v.err(f"{p}.max_amount_minor: must be a non-negative integer in minor units")
                v.enum(c["period"], f"{p}.period", PERIODS)

    ha = m["human_authority"]
    if v.obj(ha, "manifest.human_authority", ("kill_switch_owner", "override_owners", "containment_actions_preapproved")):
        v.human(ha["kill_switch_owner"], "manifest.human_authority.kill_switch_owner")
        owners = ha["override_owners"]
        if not isinstance(owners, list) or not owners:
            v.err("manifest.human_authority.override_owners: must name at least one human")
        else:
            for i, o in enumerate(owners):
                v.human(o, f"manifest.human_authority.override_owners[{i}]")
        v.scopes(ha["containment_actions_preapproved"], "manifest.human_authority.containment_actions_preapproved")

    if m["hash_algorithm"] != "sha256":
        v.err('manifest: hash_algorithm must be "sha256"')
    if m["scope_notice"] != SCOPE_NOTICE:
        v.err("manifest: scope_notice does not match the v1 text")
    if not isinstance(m["manifest_sha256"], str) or not RE_SHA.match(m["manifest_sha256"]):
        v.err("manifest.manifest_sha256: must be 64 lowercase hex characters")
    elif check_hash:
        try:
            expected = manifest_hash(m)
        except ManifestError as exc:
            v.err(f"manifest: cannot be canonicalized: {exc}")
        else:
            if expected != m["manifest_sha256"]:
                v.err("manifest.manifest_sha256: does not match the canonical JSON of the manifest")
    return v.errors


def seal(m: Any) -> dict[str, Any]:
    if not isinstance(m, dict):
        raise ManifestError("manifest must be a JSON object")
    out = dict(m)
    out["manifest_sha256"] = "0" * 64
    errors = validate_manifest(out, check_hash=False)
    if errors:
        raise ManifestError("; ".join(errors))
    out["manifest_sha256"] = manifest_hash(out)
    return out


def verify_vectors(vdir: Path | None = None) -> tuple[bool, list[dict[str, Any]]]:
    vdir = vdir or ROOT / "vectors"
    index = load_json(vdir / "index.json")
    results = []
    ok_all = True
    for case in index["cases"]:
        m = load_json(vdir / case["file"])
        errors = validate_manifest(m)
        got = "PASS" if not errors else "FAIL"
        h = None
        if not errors:
            h = manifest_hash(m)
        ok = got == case["expect"] and (case.get("manifest_sha256") is None or case["manifest_sha256"] == h)
        ok_all = ok_all and ok
        results.append({"case": case["file"], "expect": case["expect"], "got": got, "manifest_sha256": h, "ok": ok})
    return ok_all, results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="delegation_manifest.py", description="Validate and hash agent delegation manifests.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("validate", "hash"):
        sp = sub.add_parser(name)
        sp.add_argument("file")
    sp = sub.add_parser("seal", help="validate structure and write the manifest with its computed manifest_sha256")
    sp.add_argument("file")
    sp.add_argument("--out")
    sp = sub.add_parser("verify-vectors")
    sp.add_argument("--vectors-dir")
    args = ap.parse_args(argv)
    try:
        if args.command == "verify-vectors":
            ok, results = verify_vectors(Path(args.vectors_dir) if args.vectors_dir else None)
            print(json.dumps({"result": "PASS" if ok else "FAIL", "cases": results}, indent=2))
            return 0 if ok else 1
        m = load_json(args.file)
        if args.command == "validate":
            errors = validate_manifest(m)
            report = {"result": "PASS" if not errors else "FAIL", "errors": errors}
            if not errors:
                report["manifest_sha256"] = m["manifest_sha256"]
            print(json.dumps(report, indent=2))
            return 0 if not errors else 1
        if args.command == "hash":
            if not isinstance(m, dict):
                raise ManifestError("manifest must be a JSON object")
            print(manifest_hash(m))
            return 0
        if args.command == "seal":
            out = seal(m)
            text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            return 0
    except ManifestError as exc:
        print(json.dumps({"result": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
