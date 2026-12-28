# Contributing to `senku-kit`

Unified Senku.exe suite launcher, environment doctor, repo security hygiene auditor, and deterministic CycloneDX SBOM generator.

This project follows the [Senku.exe Contributing Guidelines](https://github.com/Senku-exe/.github/blob/main/CONTRIBUTING.md).

## Local Setup & Verification

```bash
git clone https://github.com/Senku-exe/senku-kit.git
cd senku-kit
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Standards

- Keep runtime dependencies at zero (`dependencies = []`).
- Preserve deterministic outputs and clear CLI exit codes.
- Add unit tests for every bug fix or feature.
- Never commit secrets, tokens, or `.env` values.
