"""Deterministic CycloneDX 1.5 JSON SBOM and SHA-256 manifest generator."""

from __future__ import annotations

import hashlib
import pathlib
import re
import sys
from typing import Any

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build", "node_modules", "security-artifacts"}


def _read_pyproject(root: pathlib.Path) -> tuple[str, str, str, list[str]]:
    name = root.name
    version = "0.0.0"
    license_id = "MIT"
    deps: list[str] = []
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return name, version, license_id, deps
    text = pyproject.read_text(encoding="utf-8")
    if sys.version_info >= (3, 11):
        import tomllib

        data = tomllib.loads(text)
        proj = data.get("project", {})
        name = str(proj.get("name", name))
        version = str(proj.get("version", version))
        lic = proj.get("license", license_id)
        license_id = str(lic.get("text", license_id)) if isinstance(lic, dict) else str(lic)
        deps = [str(d) for d in proj.get("dependencies", [])]
    else:
        for key in ("name", "version", "license"):
            m = re.search(rf'^{key}\s*=\s*"([^"]+)"', text, re.MULTILINE)
            if m:
                if key == "name":
                    name = m.group(1)
                elif key == "version":
                    version = m.group(1)
                elif key == "license":
                    license_id = m.group(1)
    return name, version, license_id, deps


def generate_sbom(path: str | pathlib.Path) -> tuple[dict[str, Any], list[str]]:
    root = pathlib.Path(path).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    name, version, license_id, deps = _read_pyproject(root)

    sha_lines: list[str] = []
    hash_root = root / "src" if (root / "src").is_dir() else root
    for p in sorted(hash_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        sha_lines.append(f"{digest}  {rel.as_posix()}")

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": name,
                "version": version,
                "licenses": [{"license": {"id": license_id}}],
                "properties": [
                    {"name": "senku:sourceFilesHashed", "value": str(len(sha_lines))},
                    {"name": "senku:zeroDependency", "value": "true" if not deps else "false"},
                ],
            }
        },
        "components": [{"type": "library", "name": dep} for dep in sorted(deps)],
    }
    return sbom, sha_lines
