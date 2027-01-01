# agent-delegation-manifest

<p align="center">
  <a href="https://github.com/mrdiamondhands/agent-delegation-manifest/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/mrdiamondhands/agent-delegation-manifest/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mrdiamondhands/agent-delegation-manifest/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/mrdiamondhands/agent-delegation-manifest/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/mrdiamondhands/agent-delegation-manifest/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/mrdiamondhands/agent-delegation-manifest/total"></a>
  <a href="https://github.com/mrdiamondhands/agent-delegation-manifest/releases"><img alt="GitHub release" src="https://img.shields.io/github/v/release/mrdiamondhands/agent-delegation-manifest"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/mrdiamondhands/agent-delegation-manifest"></a>
  <a href="llms.txt"><img alt="Docs" src="https://img.shields.io/badge/docs-llms.txt-blue"></a>
  <a href="https://x.com/HiVibesLLC"><img alt="X" src="https://img.shields.io/badge/X-HiVibesLLC-black"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Get started</b></a> ·
  <a href="llms.txt">Docs</a> ·
  <a href="https://hivibesllc.com/tools">All Hi Vibes tools</a> ·
  <a href="https://x.com/HiVibesLLC">X</a>
</p>

agent-delegation-manifest is a free, open JSON schema and a pair of small command-line checkers from Hi Vibes LLC. It is for teams that give an AI agent permission to act and need a written record of who granted that permission, which tools and spend limits the agent may use, and which named person can override or stop it. Anyone can recompute the SHA-256 hash of a manifest and see whether the file still matches what was recorded. The checkers run on your machine, need no API keys, and are MIT licensed. A documented authority record for an AI agent, not legal advice or a certification.

## Quickstart

Python 3.10 or later, or Node.js 18 or later. No install and no third-party packages.

Clone this repository, then check a sample manifest:

```bash
git clone https://github.com/mrdiamondhands/agent-delegation-manifest.git
cd agent-delegation-manifest
python3 cli/delegation_manifest.py validate vectors/valid/direct-human-delegation.json
```

Expected output from a real run on 1 January 2027:

```text
{
  "result": "PASS",
  "errors": [],
  "manifest_sha256": "7270545c0bca3466c2e1f33cd6fcbbf1cc6899395f6790bafcbf1f3e39427aa6"
}
```

The same check with Node.js:

```bash
node cli/delegation-manifest.mjs validate vectors/valid/direct-human-delegation.json
```

```text
{
  "result": "PASS",
  "errors": [],
  "manifest_sha256": "7270545c0bca3466c2e1f33cd6fcbbf1cc6899395f6790bafcbf1f3e39427aa6"
}
```

A manifest that is missing the named kill-switch owner is rejected:

```bash
python3 cli/delegation_manifest.py validate vectors/invalid/missing-kill-switch-owner.json
```

```text
{
  "result": "FAIL",
  "errors": [
    "manifest.human_authority: missing required field kill_switch_owner",
    "manifest.manifest_sha256: does not match the canonical JSON of the manifest"
  ]
}
```

Exit codes: `0` pass, `1` validation failed, `2` input or usage error.

This repository is not published on PyPI or npm. Clone it, or download the GitHub release `v0.1.0`.

## What it does

A manifest records:

- the agent and the principal that delegated authority to it (a human, an organization, another agent, or a vendor);
- the delegation chain, including agent-to-agent and vendor links, checked link by link;
- the tools the agent may use, their scopes, and whether each tool requires human approval;
- spend caps, in integer minor currency units;
- the named human who holds kill-switch authority, the named humans who may override, and the containment actions they are authorized to take;
- a deterministic SHA-256 hash of the manifest.

| Command | What it does |
|---|---|
| `validate FILE` | Check structure, chain rules, and the stored hash |
| `hash FILE` | Print SHA-256 of the canonical manifest with `manifest_sha256` omitted |
| `seal FILE --out manifest.json` | Validate structure and write the manifest with its computed `manifest_sha256` |
| `verify-vectors` | Check every sample file in `vectors/` against the expected result |

## Files

| Path | Purpose |
|---|---|
| `schemas/agent-delegation-manifest.v1.schema.json` | JSON Schema Draft 2020-12 |
| `cli/delegation_manifest.py` | Python validator (standard library only) |
| `cli/delegation-manifest.mjs` | Node.js validator (`node:crypto` only) |
| `vectors/valid/`, `vectors/invalid/` | 3 valid and 11 invalid vectors |
| `vectors/index.json` | Expected result for each vector, with the expected hash for valid vectors |
| `llms.txt` | Short machine-readable notes for this repository |

## Hashing

`manifest_sha256` is SHA-256 over the canonical JSON of the manifest with `manifest_sha256` omitted.

Canonical JSON is the rule set used by [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) and [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec): UTF-8, object keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only. Spend caps use integer minor units so the hash is identical across languages.

Because the hash uses the same canonical form, it can be recorded in a receipt payload, for example as `{"event_type": "delegation_manifest", "manifest_id": "...", "manifest_sha256": "..."}`, or kept next to an override log entry that records a halt or override by the named human. The manifest hash can also be signed with a detached v1.1 post-quantum signature sidecar by signing a receipt that carries it.

The Python and Node CLIs produce byte-for-byte identical hashes and identical validation reports. `tests/parity.py` checks this for every vector.

Recompute the hash yourself:

```bash
python3 cli/delegation_manifest.py hash vectors/valid/direct-human-delegation.json
```

```text
7270545c0bca3466c2e1f33cd6fcbbf1cc6899395f6790bafcbf1f3e39427aa6
```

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

## Why

CISA's alert ["Defending Against Malicious Use of Agentic Offensive Frameworks"](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) (published November 30, 2026; updated December 8 and December 15, 2026) recommends least privilege for accounts, roles, and processes, including service principals, rehearsed incident playbooks, and designating authorized users to perform preapproved and tested containment actions.

This project gives that record a small, checkable format. A manifest shows what was recorded. It does not show that the delegation was lawful, that the controls work, or that any organization meets a CISA recommendation. This project is independent of CISA.

## Tests

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
python3 tests/validate_schemas.py
python3 cli/delegation_manifest.py verify-vectors
node cli/delegation-manifest.mjs verify-vectors
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_wording.py
```

## Limits

A manifest is a record of stated authority. It does not enforce permissions, stop an agent, or prove that a named person agreed. Enforcement belongs to the systems that run the agent.

This repository is not published on PyPI or npm. The GitHub release is `v0.1.0`.

Not legal advice. Hi Vibes LLC is not a law firm.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

Published by Hi Vibes LLC · [hivibesllc.com](https://hivibesllc.com) · [humanintheloop.bot](https://humanintheloop.bot)

## Related Hi Vibes tools

| Tool | What it does |
|---|---|
| [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp) | Read-only MCP server for AI hiring scope checks and citation format checks |
| [pqc-receipt-signer](https://github.com/mrdiamondhands/pqc-receipt-signer) | Detached ML-DSA-65 post-quantum signatures for receipts |
| [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) | SHA-256 hash-chained receipts and an offline verifier |
| [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec) | Records who owns each decision and every human override |
| [mcp-tool-manifest-auditor](https://github.com/mrdiamondhands/mcp-tool-manifest-auditor) | Read-only audit of MCP tool manifests |
| [eval-guardrail-hitl-adapter](https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter) | Turns eval and guardrail failures into human-review tickets |

## Want a person to review your setup?

The $495 Hi Vibes AI agent audit checks how your AI agents are set up, what they can do, who approves their actions, and how they are stopped, and gives you a written report. [Open the $495 AI agent audit](https://buy.stripe.com/bJeeVcdgh4YLcVW5LJ3kt3s). Company site: [hivibesllc.com](https://hivibesllc.com).
