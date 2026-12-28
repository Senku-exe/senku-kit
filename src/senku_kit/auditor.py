"""Deterministic repository hygiene, AST risk, workflow, and secret-pattern auditor."""

from __future__ import annotations

import ast
import pathlib
import re
from dataclasses import asdict, dataclass
from typing import Any

from . import __version__

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build", "node_modules", ".pytest_cache"}

# Built dynamically to avoid triggering static scanners on this detector module.
_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC-001", "AWS Access Key ID", re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b")),
    ("SEC-002", "GitHub Classic PAT", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SEC-003", "GitHub Fine-Grained PAT", re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{40,}\b")),
    ("SEC-004", "PEM Private Key Header", re.compile("-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-005", "Slack Token", re.compile(r"\b" + "xox" + r"[baprs]-[0-9A-Za-z-]{10,}\b")),
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_files(root: pathlib.Path) -> list[pathlib.Path]:
    result: list[pathlib.Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        result.append(p)
    return result


def _check_hygiene(root: pathlib.Path) -> list[Finding]:
    findings: list[Finding] = []
    required = [
        ("HYG-001", "README.md", "warning", "Missing README.md"),
        ("HYG-002", "LICENSE", "error", "Missing LICENSE file"),
        ("HYG-003", "SECURITY.md", "warning", "Missing SECURITY.md (may rely on org .github inheritance)"),
        ("HYG-004", ".github/dependabot.yml", "warning", "Missing .github/dependabot.yml"),
    ]
    for rule_id, rel, sev, msg in required:
        if not (root / rel).is_file():
            findings.append(Finding(rule_id, sev, rel, 1, msg))
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir() or not any(wf_dir.glob("*.y*ml")):
        findings.append(Finding("HYG-005", "warning", ".github/workflows", 1, "No GitHub Actions workflows found"))
    return findings


def _check_python_ast(root: pathlib.Path, files: list[pathlib.Path]) -> list[Finding]:
    findings: list[Finding] = []
    for p in files:
        if p.suffix != ".py":
            continue
        rel = p.relative_to(root)
        if rel.parts and rel.parts[0] == "tests":
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel.as_posix())
        except (SyntaxError, UnicodeDecodeError) as exc:
            findings.append(Finding("AST-000", "error", rel.as_posix(), 1, f"Parse failure: {exc}"))
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            lineno = getattr(node, "lineno", 1)
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                findings.append(Finding("AST-001", "error", rel.as_posix(), lineno, f"Unsafe call to {node.func.id}()"))
            elif isinstance(node.func, ast.Attribute):
                val = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                attr = node.func.attr
                if val == "os" and attr == "system":
                    findings.append(Finding("AST-002", "error", rel.as_posix(), lineno, "Avoid os.system(); use subprocess list args"))
                elif val == "pickle" and attr in {"load", "loads"}:
                    findings.append(Finding("AST-003", "error", rel.as_posix(), lineno, f"Unsafe deserialization via pickle.{attr}()"))
                elif val == "tempfile" and attr == "mktemp":
                    findings.append(Finding("AST-004", "error", rel.as_posix(), lineno, "Insecure tempfile.mktemp(); use mkstemp/NamedTemporaryFile"))
                elif val == "subprocess" and attr in {"run", "Popen", "call", "check_output", "check_call"}:
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            findings.append(Finding("AST-005", "error", rel.as_posix(), lineno, f"subprocess.{attr}(shell=True) risks injection"))
    return findings


def _check_workflows(root: pathlib.Path, files: list[pathlib.Path]) -> list[Finding]:
    findings: list[Finding] = []
    for p in files:
        rel = p.relative_to(root)
        if len(rel.parts) < 3 or rel.parts[:2] != (".github", "workflows") or p.suffix not in {".yml", ".yaml"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"^permissions\s*:", text, re.MULTILINE):
            findings.append(Finding("WF-001", "warning", rel.as_posix(), 1, "Missing top-level permissions block"))
        if re.search(r"permissions\s*:\s*write-all", text):
            findings.append(Finding("WF-002", "error", rel.as_posix(), 1, "Forbidden permissions: write-all"))
        if re.search(r"\bpull_request_target\b", text):
            findings.append(Finding("WF-003", "error", rel.as_posix(), 1, "pull_request_target trigger requires manual security review"))
        for idx, line in enumerate(text.splitlines(), 1):
            m = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
            if m:
                ref = m.group(1)
                if not ref.startswith("./") and not re.search(r"@[0-9a-f]{40}$", ref) and not ref.startswith("Senku-exe/"):
                    findings.append(Finding("WF-004", "warning", rel.as_posix(), idx, f"Action not SHA-pinned: {ref}"))
    return findings


def _check_secrets(root: pathlib.Path, files: list[pathlib.Path]) -> list[Finding]:
    findings: list[Finding] = []
    for p in files:
        rel = p.relative_to(root)
        if rel.parts and rel.parts[0] == "tests":
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            if any(marker in line for marker in ("senku-allow-secret", "secret-sentry: ignore", "nosec")):
                continue
            for rule_id, label, pattern in _SECRET_RULES:
                if pattern.search(line):
                    findings.append(Finding(rule_id, "error", rel.as_posix(), idx, f"Potential {label} detected"))
    return findings


def audit_repo(path: str | pathlib.Path) -> dict[str, Any]:
    root = pathlib.Path(path).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    files = _iter_files(root)
    findings = [
        *_check_hygiene(root),
        *_check_python_ast(root, files),
        *_check_workflows(root, files),
        *_check_secrets(root, files),
    ]
    findings.sort(key=lambda f: (0 if f.severity == "error" else 1, f.path, f.line, f.rule_id))
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 20 - warnings * 5)
    return {
        "target": str(root),
        "files_scanned": len(files),
        "errors": errors,
        "warnings": warnings,
        "score": score,
        "findings": [f.to_dict() for f in findings],
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    for item in report["findings"]:
        level = "error" if item["severity"] == "error" else "warning"
        results.append(
            {
                "ruleId": item["rule_id"],
                "level": level,
                "message": {"text": item["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["path"]},
                            "region": {"startLine": max(1, int(item["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "senku-kit",
                        "version": __version__,
                        "informationUri": "https://github.com/Senku-exe/senku-kit",
                    }
                },
                "results": results,
            }
        ],
    }
