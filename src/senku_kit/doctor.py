"""Environment diagnostics for Python, Git, GitHub CLI, and installed Senku.exe tools."""

from __future__ import annotations

import importlib.metadata as metadata
import shutil
import sys
from typing import Any

from .catalog import TOOLS


def run_doctor() -> dict[str, Any]:
    installed: list[dict[str, str]] = []
    missing: list[str] = []
    for tool in TOOLS:
        try:
            ver = metadata.version(tool.name)
            installed.append(
                {
                    "name": tool.name,
                    "version": ver,
                    "on_path": "yes" if shutil.which(tool.cli) else "no",
                }
            )
        except metadata.PackageNotFoundError:
            missing.append(tool.name)

    return {
        "python": {
            "version": sys.version.split()[0],
            "executable": sys.executable,
            "supported": sys.version_info >= (3, 10),
        },
        "binaries": {
            "git": bool(shutil.which("git")),
            "gh": bool(shutil.which("gh")),
            "pip": bool(shutil.which("pip") or shutil.which("pip3")),
        },
        "installed_count": len(installed),
        "total_catalog": len(TOOLS),
        "installed": installed,
        "missing": missing,
    }
