#!/usr/bin/env node
/**
 * agent-delegation-manifest (Node.js): validate agent delegation manifests and hash them.
 *
 * Canonical JSON and SHA-256 follow sha256-compliance-receipts v1 and
 * human-override-log-spec v1.
 *
 * Commands: validate, hash, seal, verify-vectors
 *
 * A documented authority record for an AI agent, not legal advice or a certification.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const VERSION = "0.1.0";
export const SCOPE_NOTICE = "A documented authority record for an AI agent, not legal advice or a certification.";
const MAX_SAFE_INT = 9007199254740991;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");

const TOP_FIELDS = [
  "schema_version", "manifest_id", "tenant_id", "issued_at", "expires_at", "agent",
  "delegator", "delegation_chain", "permissions", "human_authority", "hash_algorithm",
  "scope_notice", "manifest_sha256",
];
const PRINCIPAL_TYPES = ["human", "organization", "agent", "vendor"];
const DELEGATION_TYPES = ["human-to-agent", "organization-to-agent", "agent-to-agent", "vendor-to-agent", "vendor-to-vendor", "human-to-vendor", "organization-to-vendor"];
const PERIODS = ["per-action", "per-day", "per-month", "total"];

const RE_ID = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,119}$/;
const RE_TENANT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RE_SCOPE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$/;
const RE_UTC = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RE_SHA = /^[0-9a-f]{64}$/;
const RE_CUR = /^[A-Z]{3}$/;

export class ManifestError extends Error {}

// ------------------------------------------------------------ canonical JSON

function compareCodePoints(a, b) {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function check(value, p) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ManifestError(p + ": non-finite numbers are not allowed");
    if (!Number.isInteger(value)) throw new ManifestError(p + ": non-integer numbers are not allowed in canonical JSON");
    if (Math.abs(value) > MAX_SAFE_INT) throw new ManifestError(p + ": integer is outside the safe range for cross-language hashing");
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => check(item, p + "[" + i + "]"));
    return;
  }
  if (typeof value === "object") {
    for (const k of Object.keys(value)) check(value[k], p + "." + k);
    return;
  }
  throw new ManifestError(p + ": unsupported JSON value type");
}

function serialize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]";
  const keys = Object.keys(value).sort(compareCodePoints);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}";
}

export function canonicalJson(value) {
  check(value, "$");
  return serialize(value);
}

function checkDuplicateKeys(text) {
  let i = 0;
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) i++;
  };
  const str = () => {
    let out = "";
    i++;
    while (i < text.length) {
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const n = text[i + 1];
        if (n === "u") {
          out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
          i += 6;
        } else {
          out += n;
          i += 2;
        }
        continue;
      }
      out += c;
      i++;
    }
    return out;
  };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const seen = new Set();
      ws();
      if (text[i] === "}") {
        i++;
        return;
      }
      for (;;) {
        ws();
        const key = str();
        if (seen.has(key)) throw new ManifestError("duplicate object key " + JSON.stringify(key));
        seen.add(key);
        ws();
        i++;
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++;
        return;
      }
    }
    if (c === "[") {
      i++;
      ws();
      if (text[i] === "]") {
        i++;
        return;
      }
      for (;;) {
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++;
        return;
      }
    }
    if (c === '"') {
      str();
      return;
    }
    while (i < text.length && !",]} \t\n\r".includes(text[i])) i++;
  };
  value();
}

export function loadJson(file) {
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch (exc) {
    throw new ManifestError("cannot read " + file + ": " + (exc.code || exc.message));
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new ManifestError(file + ": not valid UTF-8");
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (exc) {
    throw new ManifestError(file + ": invalid JSON: " + exc.message);
  }
  checkDuplicateKeys(text);
  return parsed;
}

export function manifestHash(manifest) {
  const body = {};
  for (const k of Object.keys(manifest)) if (k !== "manifest_sha256") body[k] = manifest[k];
  return createHash("sha256").update(canonicalJson(body), "utf8").digest("hex");
}

// ------------------------------------------------------------ validation

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isInt = (v) => typeof v === "number" && Number.isInteger(v);
const q = (s) => JSON.stringify(s);

function utcOk(v) {
  if (typeof v !== "string" || !RE_UTC.test(v)) return false;
  const d = new Date(v);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 19) + "Z" === v;
}

class V {
  constructor() {
    this.errors = [];
  }
  err(msg) {
    this.errors.push(msg);
  }
  obj(value, p, fields) {
    if (!isObject(value)) {
      this.err(p + ": must be an object");
      return false;
    }
    let ok = true;
    for (const k of Object.keys(value).filter((k) => !fields.includes(k)).sort()) {
      this.err(p + ": unknown field " + q(k));
      ok = false;
    }
    for (const k of fields) {
      if (!(k in value)) {
        this.err(p + ": missing required field " + k);
        ok = false;
      }
    }
    return ok;
  }
  string(value, p, regex = null, maxLen = 200) {
    if (typeof value !== "string" || value.length === 0 || [...value].length > maxLen) {
      this.err(p + ": must be a string of 1 to " + maxLen + " characters");
    } else if (regex !== null && !regex.test(value)) {
      this.err(p + ": has an invalid format");
    }
  }
  enum(value, p, allowed) {
    if (!allowed.includes(value)) this.err(p + ": must be one of " + allowed.join(", "));
  }
  scopes(value, p, minItems = 0) {
    if (!Array.isArray(value)) {
      this.err(p + ": must be an array");
      return;
    }
    if (value.length < minItems) this.err(p + ": must have at least " + minItems + " item(s)");
    const seen = new Set();
    value.forEach((s, i) => {
      this.string(s, p + "[" + i + "]", RE_SCOPE, 120);
      if (typeof s === "string") {
        if (seen.has(s)) this.err(p + ": duplicate scope " + q(s));
        seen.add(s);
      }
    });
  }
  human(value, p) {
    if (this.obj(value, p, ["principal_id", "display_name", "role"])) {
      this.string(value.principal_id, p + ".principal_id", RE_ID, 120);
      this.string(value.display_name, p + ".display_name");
      this.string(value.role, p + ".role");
    }
  }
}

export function validateManifest(m, checkHash = true) {
  const v = new V();
  if (!v.obj(m, "manifest", TOP_FIELDS)) return v.errors;
  if (m.schema_version !== "1.0") v.err('manifest: schema_version must be "1.0"');
  v.string(m.manifest_id, "manifest.manifest_id", RE_ID, 120);
  v.string(m.tenant_id, "manifest.tenant_id", RE_TENANT, 64);
  if (!utcOk(m.issued_at)) v.err("manifest.issued_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");
  if (m.expires_at !== null) {
    if (!utcOk(m.expires_at)) v.err("manifest.expires_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ or null");
    else if (utcOk(m.issued_at) && m.expires_at <= m.issued_at) v.err("manifest.expires_at: must be later than issued_at");
  }

  let agentId = null;
  if (v.obj(m.agent, "manifest.agent", ["agent_id", "agent_name", "operator"])) {
    v.string(m.agent.agent_id, "manifest.agent.agent_id", RE_ID, 120);
    v.string(m.agent.agent_name, "manifest.agent.agent_name");
    v.string(m.agent.operator, "manifest.agent.operator");
    agentId = m.agent.agent_id;
  }

  let delegatorId = null;
  let delegatorType = null;
  if (v.obj(m.delegator, "manifest.delegator", ["principal_id", "principal_type", "display_name"])) {
    v.string(m.delegator.principal_id, "manifest.delegator.principal_id", RE_ID, 120);
    v.enum(m.delegator.principal_type, "manifest.delegator.principal_type", PRINCIPAL_TYPES);
    v.string(m.delegator.display_name, "manifest.delegator.display_name");
    delegatorId = m.delegator.principal_id;
    delegatorType = m.delegator.principal_type;
  }

  const chain = m.delegation_chain;
  if (!Array.isArray(chain) || chain.length === 0) {
    v.err("manifest.delegation_chain: must be a non-empty array");
  } else {
    let prevTo = null;
    const fields = ["step", "from_principal", "from_type", "to_principal", "to_type", "delegation_type", "granted_at", "scopes"];
    chain.forEach((link, i) => {
      const p = "manifest.delegation_chain[" + i + "]";
      if (!v.obj(link, p, fields)) {
        prevTo = null;
        return;
      }
      if (!isInt(link.step) || link.step !== i) v.err(p + ".step: must equal " + i);
      v.string(link.from_principal, p + ".from_principal", RE_ID, 120);
      v.string(link.to_principal, p + ".to_principal", RE_ID, 120);
      v.enum(link.from_type, p + ".from_type", PRINCIPAL_TYPES);
      v.enum(link.to_type, p + ".to_type", PRINCIPAL_TYPES);
      v.enum(link.delegation_type, p + ".delegation_type", DELEGATION_TYPES);
      if (!utcOk(link.granted_at)) v.err(p + ".granted_at: must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");
      v.scopes(link.scopes, p + ".scopes");
      if (i === 0) {
        if (delegatorId !== null && link.from_principal !== delegatorId) v.err(p + ".from_principal: must equal delegator.principal_id");
        if (delegatorType !== null && link.from_type !== delegatorType) v.err(p + ".from_type: must equal delegator.principal_type");
      } else if (prevTo !== null && link.from_principal !== prevTo) {
        v.err(p + ".from_principal: must equal the previous link's to_principal");
      }
      const dt = link.delegation_type;
      if (dt === "agent-to-agent" && (link.from_type !== "agent" || link.to_type !== "agent")) v.err(p + ": agent-to-agent requires from_type and to_type agent");
      if (dt === "vendor-to-agent" && (link.from_type !== "vendor" || link.to_type !== "agent")) v.err(p + ": vendor-to-agent requires from_type vendor and to_type agent");
      if (dt === "vendor-to-vendor" && (link.from_type !== "vendor" || link.to_type !== "vendor")) v.err(p + ": vendor-to-vendor requires from_type and to_type vendor");
      if (dt === "human-to-agent" && (link.from_type !== "human" || link.to_type !== "agent")) v.err(p + ": human-to-agent requires from_type human and to_type agent");
      if (dt === "organization-to-agent" && (link.from_type !== "organization" || link.to_type !== "agent")) v.err(p + ": organization-to-agent requires from_type organization and to_type agent");
      if (dt === "human-to-vendor" && (link.from_type !== "human" || link.to_type !== "vendor")) v.err(p + ": human-to-vendor requires from_type human and to_type vendor");
      if (dt === "organization-to-vendor" && (link.from_type !== "organization" || link.to_type !== "vendor")) v.err(p + ": organization-to-vendor requires from_type organization and to_type vendor");
      prevTo = link.to_principal;
    });
    const last = chain[chain.length - 1];
    if (isObject(last) && agentId !== null && last.to_principal !== agentId) v.err("manifest.delegation_chain: the last link must end at agent.agent_id");
    if (isObject(last) && "to_type" in last && last.to_type !== "agent") v.err("manifest.delegation_chain: the last link must end at an agent");
  }

  const perms = m.permissions;
  if (v.obj(perms, "manifest.permissions", ["tools", "spend_caps"])) {
    const tools = perms.tools;
    if (!Array.isArray(tools)) {
      v.err("manifest.permissions.tools: must be an array");
    } else {
      const ids = new Set();
      tools.forEach((t, i) => {
        const p = "manifest.permissions.tools[" + i + "]";
        if (!v.obj(t, p, ["tool_id", "scopes", "requires_human_approval"])) return;
        v.string(t.tool_id, p + ".tool_id", RE_ID, 120);
        if (typeof t.tool_id === "string") {
          if (ids.has(t.tool_id)) v.err(p + ".tool_id: duplicate tool " + q(t.tool_id));
          ids.add(t.tool_id);
        }
        v.scopes(t.scopes, p + ".scopes", 1);
        if (typeof t.requires_human_approval !== "boolean") v.err(p + ".requires_human_approval: must be true or false");
      });
    }
    const caps = perms.spend_caps;
    if (!Array.isArray(caps)) {
      v.err("manifest.permissions.spend_caps: must be an array");
    } else {
      caps.forEach((c, i) => {
        const p = "manifest.permissions.spend_caps[" + i + "]";
        if (!v.obj(c, p, ["currency", "max_amount_minor", "period"])) return;
        if (typeof c.currency !== "string" || !RE_CUR.test(c.currency)) v.err(p + ".currency: must be a 3-letter uppercase currency code");
        const amt = c.max_amount_minor;
        if (!isInt(amt) || amt < 0 || amt > MAX_SAFE_INT) v.err(p + ".max_amount_minor: must be a non-negative integer in minor units");
        v.enum(c.period, p + ".period", PERIODS);
      });
    }
  }

  const ha = m.human_authority;
  if (v.obj(ha, "manifest.human_authority", ["kill_switch_owner", "override_owners", "containment_actions_preapproved"])) {
    v.human(ha.kill_switch_owner, "manifest.human_authority.kill_switch_owner");
    const owners = ha.override_owners;
    if (!Array.isArray(owners) || owners.length === 0) v.err("manifest.human_authority.override_owners: must name at least one human");
    else owners.forEach((o, i) => v.human(o, "manifest.human_authority.override_owners[" + i + "]"));
    v.scopes(ha.containment_actions_preapproved, "manifest.human_authority.containment_actions_preapproved");
  }

  if (m.hash_algorithm !== "sha256") v.err('manifest: hash_algorithm must be "sha256"');
  if (m.scope_notice !== SCOPE_NOTICE) v.err("manifest: scope_notice does not match the v1 text");
  if (typeof m.manifest_sha256 !== "string" || !RE_SHA.test(m.manifest_sha256)) {
    v.err("manifest.manifest_sha256: must be 64 lowercase hex characters");
  } else if (checkHash) {
    let expected;
    try {
      expected = manifestHash(m);
    } catch (exc) {
      v.err("manifest: cannot be canonicalized: " + exc.message);
      return v.errors;
    }
    if (expected !== m.manifest_sha256) v.err("manifest.manifest_sha256: does not match the canonical JSON of the manifest");
  }
  return v.errors;
}

export function seal(m) {
  if (!isObject(m)) throw new ManifestError("manifest must be a JSON object");
  const out = { ...m, manifest_sha256: "0".repeat(64) };
  const errors = validateManifest(out, false);
  if (errors.length) throw new ManifestError(errors.join("; "));
  out.manifest_sha256 = manifestHash(out);
  return out;
}

export function verifyVectors(dir) {
  const vdir = dir || path.join(ROOT, "vectors");
  const index = loadJson(path.join(vdir, "index.json"));
  const results = [];
  let allOk = true;
  for (const c of index.cases) {
    const m = loadJson(path.join(vdir, c.file));
    const errors = validateManifest(m);
    const got = errors.length ? "FAIL" : "PASS";
    const h = errors.length ? null : manifestHash(m);
    const ok = got === c.expect && (c.manifest_sha256 === undefined || c.manifest_sha256 === null || c.manifest_sha256 === h);
    allOk = allOk && ok;
    results.push({ case: c.file, expect: c.expect, got, manifest_sha256: h, ok });
  }
  return [allOk, results];
}

// ------------------------------------------------------------ CLI

const USAGE = `agent-delegation-manifest ${VERSION}

  node cli/delegation-manifest.mjs validate FILE
  node cli/delegation-manifest.mjs hash FILE
  node cli/delegation-manifest.mjs seal FILE [--out FILE]
  node cli/delegation-manifest.mjs verify-vectors [--vectors-dir DIR]
`;

export function main(argv) {
  if (argv.includes("--version")) {
    console.log(VERSION);
    return 0;
  }
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(USAGE);
    return argv.length === 0 ? 2 : 0;
  }
  const [command, ...rest] = argv;
  const positional = [];
  const opts = {};
  try {
    for (let i = 0; i < rest.length; i++) {
      if (rest[i].startsWith("--")) {
        if (i + 1 >= rest.length) throw new ManifestError("missing value for " + rest[i]);
        opts[rest[i].slice(2)] = rest[++i];
      } else positional.push(rest[i]);
    }
    if (command === "verify-vectors") {
      const [ok, results] = verifyVectors(opts["vectors-dir"]);
      console.log(JSON.stringify({ result: ok ? "PASS" : "FAIL", cases: results }, null, 2));
      return ok ? 0 : 1;
    }
    if (!["validate", "hash", "seal"].includes(command)) throw new ManifestError("unknown command " + command);
    if (positional.length !== 1) throw new ManifestError(command + " needs one FILE");
    const m = loadJson(positional[0]);
    if (command === "validate") {
      const errors = validateManifest(m);
      const report = { result: errors.length ? "FAIL" : "PASS", errors };
      if (!errors.length) report.manifest_sha256 = m.manifest_sha256;
      console.log(JSON.stringify(report, null, 2));
      return errors.length ? 1 : 0;
    }
    if (command === "hash") {
      if (!isObject(m)) throw new ManifestError("manifest must be a JSON object");
      console.log(manifestHash(m));
      return 0;
    }
    const out = seal(m);
    const text = JSON.stringify(out, null, 2) + "\n";
    if (opts.out) fs.writeFileSync(opts.out, text, "utf8");
    else process.stdout.write(text);
    return 0;
  } catch (exc) {
    if (exc instanceof ManifestError) {
      console.error(JSON.stringify({ result: "ERROR", error: exc.message }));
      return 2;
    }
    throw exc;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(main(process.argv.slice(2)));
}
