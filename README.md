# agent-delegation-manifest

Open JSON schema and validator CLIs from Hi Vibes LLC for recording **who delegated authority to an AI agent**, what that agent may do, and **which named human can override or stop it**.

A manifest records:

- the agent and the principal that delegated authority to it (a human, an organization, another agent, or a vendor);
- the delegation chain, including agent-to-agent and vendor links, checked link by link;
- the tools the agent may use, their scopes, and whether each tool requires human approval;
- spend caps, in integer minor currency units;
- the named human who holds kill-switch authority, the named humans who may override, and the containment actions they are authorized to take;
- a deterministic SHA-256 hash of the manifest.

A documented authority record for an AI agent, not legal advice or a certification.

## Why

CISA's alert ["Defending Against Malicious Use of Agentic Offensive Frameworks"](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) (published November 30, 2026; updated December 8 and December 15, 2026) recommends least privilege for accounts, roles, and processes, including service principals, rehearsed incident playbooks, and designating authorized users to perform preapproved and tested containment actions.

This project gives that record a small, checkable format. A manifest shows what was recorded. It does not show that the delegation was lawful, that the controls work, or that any organization meets a CISA recommendation. CISA does not endorse this project.

## Files

| Path | Purpose |
|---|---|
| `schemas/agent-delegation-manifest.v1.schema.json` | JSON Schema Draft 2020-12 |
| `cli/delegation_manifest.py` | Python validator (standard library only) |
| `cli/delegation-manifest.mjs` | Node.js validator (`node:crypto` only) |
| `vectors/valid/`, `vectors/invalid/` | 3 valid and 11 invalid vectors |
| `vectors/index.json` | Expected result for each vector, with the expected hash for valid vectors |

## Commands

```bash
python3 cli/delegation_manifest.py validate vectors/valid/direct-human-delegation.json
node cli/delegation-manifest.mjs validate vectors/valid/direct-human-delegation.json

# SHA-256 of the canonical manifest with manifest_sha256 omitted
python3 cli/delegation_manifest.py hash manifest.json

# Validate structure and write the manifest with its computed manifest_sha256
python3 cli/delegation_manifest.py seal unsealed.json --out manifest.json

python3 cli/delegation_manifest.py verify-vectors
node cli/delegation-manifest.mjs verify-vectors
python3 tests/parity.py
```

Exit codes: `0` pass, `1` validation failed, `2` input or usage error.

## Hashing

`manifest_sha256` is SHA-256 over the canonical JSON of the manifest with `manifest_sha256` omitted.

Canonical JSON is the rule set used by [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) and [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec): UTF-8, object keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only. Spend caps use integer minor units so the hash is identical across languages.

Because the hash uses the same canonical form, it can be recorded in a receipt payload, for example as `{"event_type": "delegation_manifest", "manifest_id": "...", "manifest_sha256": "..."}`, or kept next to an override log entry that records a halt or override by the named human. The manifest hash can also be signed with a detached v1.1 post-quantum signature sidecar by signing a receipt that carries it.

The Python and Node CLIs produce byte-for-byte identical hashes and identical validation reports. `tests/parity.py` checks this for every vector.

## Checks beyond JSON Schema

The validators apply the schema rules and also check:

- link `step` values run 0, 1, 2, ...;
- link 0 starts at `delegator.principal_id` with `delegator.principal_type`;
- each later link starts where the previous link ended;
- the last link ends at `agent.agent_id`, and ends at an agent;
- `delegation_type` matches the `from_type` and `to_type` of its link;
- `expires_at` is later than `issued_at`;
- tool ids and scopes are not duplicated;
- `manifest_sha256` matches the recomputed hash;
- duplicate object keys in the JSON input are rejected.

## Vectors

| Vector | Expected |
|---|---|
| valid/direct-human-delegation.json | PASS |
| valid/vendor-and-agent-chain.json | PASS |
| valid/unicode-no-expiry.json | PASS |
| invalid/tampered-spend-cap.json | FAIL |
| invalid/missing-kill-switch-owner.json | FAIL |
| invalid/no-override-owner.json | FAIL |
| invalid/broken-delegation-chain.json | FAIL |
| invalid/chain-ends-at-other-agent.json | FAIL |
| invalid/unknown-top-level-field.json | FAIL |
| invalid/non-integer-spend.json | FAIL |
| invalid/expires-before-issued.json | FAIL |
| invalid/approval-flag-not-boolean.json | FAIL |
| invalid/delegation-type-mismatch.json | FAIL |
| invalid/wrong-scope-notice.json | FAIL |

## Tests

```bash
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
```

## Limits

A manifest is a record of stated authority. It does not enforce permissions, stop an agent, or prove that a named person agreed. Enforcement belongs to the systems that run the agent.

## Publisher

Hi Vibes LLC · hivibes@agenttavern.si · License: MIT

- https://hivibesllc.com
- https://humanintheloop.bot
