# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a local JSON schema and a pair of command-line validators. The Python and Node.js checkers read files on your machine, make no network calls, store nothing beyond the files you ask them to write, and need no API keys.

A SHA-256 hash shows whether a recorded manifest changed. It does not hide the contents of the file. Do not put secrets in a manifest if the file will be shared.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans Python, JavaScript, and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for pip, npm, and GitHub Actions. A person reviews those pull requests.

## Supported versions

Security fixes land on the current source version, 0.1.0, and on `main`.

Not legal advice. Hi Vibes LLC is not a law firm.
