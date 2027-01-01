# Contributing

Thank you for helping with agent-delegation-manifest.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep the checkers local. Do not add network calls, stored state, or API keys.
3. Keep the Python and Node.js validators in lockstep. `tests/parity.py` must still pass.
4. If you change the schema or a vector, update `vectors/index.json` and keep the expected hashes in sync.
5. Run the same checks CI runs:

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
node --check cli/delegation-manifest.mjs
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
python3 tests/validate_schemas.py
python3 cli/delegation_manifest.py verify-vectors
node cli/delegation-manifest.mjs verify-vectors
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_wording.py
python3 scripts/prove_repo_checks.py
```

6. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must keep the "Not legal advice" line and follow the Hi Vibes wording rules.

By contributing, you agree that your contribution is licensed under the MIT License.
