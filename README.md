# senku-kit

[![CI](https://github.com/Senku-exe/senku-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Senku-exe/senku-kit/actions/workflows/ci.yml)
[![Security](https://github.com/Senku-exe/senku-kit/actions/workflows/security.yml/badge.svg)](https://github.com/Senku-exe/senku-kit/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-34d399?style=flat-square)](pyproject.toml)

**Unified Senku.exe suite launcher, environment doctor, repository security hygiene auditor, and deterministic CycloneDX 1.5 SBOM generator.** Pure Python standard library (`dependencies = []`).

## Install

```bash
pip install git+https://github.com/Senku-exe/senku-kit.git
```

## Quick Start

```bash
# Browse all 19 zero-dependency Senku.exe tools
senku-kit list
senku-kit list --domain security --format markdown
senku-kit info eval-ledger

# Inspect local Python, git/gh binaries, and installed tools
senku-kit doctor

# Generate install command (dry run by default; add --execute to install)
senku-kit install lock-audit policy-gate
senku-kit install --domain "AI Safety"

# Audit any repository (hygiene, Python AST risks, workflow safety & secrets)
senku-kit audit .
senku-kit audit . --format sarif --strict

# Generate deterministic CycloneDX 1.5 SBOM + SHA-256 manifest
senku-kit sbom . --output sbom.cdx.json --checksums SHA256SUMS.txt
```

## GitHub Composite Action

```yaml
- uses: Senku-exe/senku-kit@v0.1.0
  with:
    path: .
    format: text
    strict: "false"
```

## Checks Performed by `senku-kit audit`

| Rule | Severity | Description |
| :--- | :---: | :--- |
| `HYG-001..005` | warning/error | `README.md`, `LICENSE`, `SECURITY.md`, `dependabot.yml`, workflows |
| `AST-001..005` | error | `eval`/`exec`, `os.system`, `pickle.load*`, `tempfile.mktemp`, `subprocess(shell=True)` |
| `WF-001..004` | warning/error | Missing `permissions:`, `write-all`, `pull_request_target`, unpinned Actions |
| `SEC-001..005` | error | High-confidence AWS keys, GitHub PATs, PEM private keys, Slack tokens |

## Security & Disclosure

See [SECURITY.md](SECURITY.md) or the [Senku.exe Org Security Policy](https://github.com/Senku-exe/.github/blob/main/SECURITY.md).
