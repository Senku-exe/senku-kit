"""CLI entry point for senku-kit."""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
from typing import Sequence

from . import __version__
from .auditor import audit_repo, to_sarif
from .catalog import TOOLS, get_tool, list_tools
from .doctor import run_doctor
from .sbom import generate_sbom


def _cmd_list(args: argparse.Namespace) -> int:
    tools = list_tools(args.domain)
    if args.format == "json":
        print(json.dumps([t.to_dict() for t in tools], indent=2))
    elif args.format == "markdown":
        print("| Tool | Version | Domain | Action | Description |")
        print("| :--- | :---: | :--- | :---: | :--- |")
        for t in tools:
            act = "Yes" if t.has_action else "-"
            print(f"| `{t.name}` | `{t.version}` | {t.domain} | {act} | {t.description} |")
    else:
        for t in tools:
            print(f"{t.name:<18} v{t.version:<6} [{t.domain}] - {t.description}")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    tool = get_tool(args.name)
    if tool is None:
        print(f"Error: unknown tool '{args.name}'", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(tool.to_dict(), indent=2))
    else:
        print(f"{tool.name} v{tool.version}")
        print(f"  Domain:  {tool.domain}")
        print(f"  CLI:     {tool.cli}")
        print(f"  Action:  {'yes' if tool.has_action else 'no'}")
        print(f"  Repo:    {tool.repo_url}")
        print(f"  Install: pip install {tool.install_spec}")
        print(f"  Summary: {tool.description}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor()
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        py = report["python"]
        print(f"Python:    {py['version']} ({'OK' if py['supported'] else 'UNSUPPORTED'})")
        print(f"Binaries:  git={report['binaries']['git']} gh={report['binaries']['gh']} pip={report['binaries']['pip']}")
        print(f"Installed: {report['installed_count']}/{report['total_catalog']} Senku.exe tools")
        for item in report["installed"]:
            print(f"  + {item['name']} v{item['version']} (PATH: {item['on_path']})")
    return 0 if report["python"]["supported"] else 1


def _cmd_install(args: argparse.Namespace) -> int:
    if args.all:
        targets = list(TOOLS)
    elif args.domain:
        targets = list_tools(args.domain)
    else:
        targets = []
        for name in args.tools:
            spec = get_tool(name)
            if spec is None:
                print(f"Error: unknown tool '{name}'", file=sys.stderr)
                return 1
            targets.append(spec)
    if not targets:
        print("Error: specify tool names, --domain, or --all", file=sys.stderr)
        return 1
    specs = [t.install_spec for t in targets]
    cmd = [sys.executable, "-m", "pip", "install", *specs]
    if not args.execute:
        print("Dry run (pass --execute to run):")
        print(" ", " ".join(cmd))
        return 0
    proc = subprocess.run(cmd, check=False)
    return proc.returncode


def _cmd_audit(args: argparse.Namespace) -> int:
    report = audit_repo(args.path)
    if args.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"Target:   {report['target']}")
        print(f"Scanned:  {report['files_scanned']} files")
        print(f"Score:    {report['score']}/100 ({report['errors']} errors, {report['warnings']} warnings)")
        for f in report["findings"]:
            print(f"  [{f['severity'].upper()}] {f['rule_id']} {f['path']}:{f['line']} - {f['message']}")
    if report["errors"] > 0:
        return 1
    if args.strict and report["warnings"] > 0:
        return 1
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    sbom, sha_lines = generate_sbom(args.path)
    rendered = json.dumps(sbom, indent=2) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Wrote SBOM to {args.output}")
    else:
        print(rendered, end="")
    if args.checksums:
        pathlib.Path(args.checksums).write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        print(f"Wrote {len(sha_lines)} SHA-256 digests to {args.checksums}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="senku-kit", description="Senku.exe unified CLI suite manager, auditor & SBOM generator.")
    parser.add_argument("--version", action="version", version=f"senku-kit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List cataloged Senku.exe tools")
    p_list.add_argument("--domain", help="Filter by domain substring")
    p_list.add_argument("--format", choices=("table", "json", "markdown"), default="table")
    p_list.set_defaults(func=_cmd_list)

    p_info = sub.add_parser("info", help="Show details for a tool")
    p_info.add_argument("name")
    p_info.add_argument("--format", choices=("text", "json"), default="text")
    p_info.set_defaults(func=_cmd_info)

    p_doc = sub.add_parser("doctor", help="Inspect Python, binaries, and installed Senku.exe tools")
    p_doc.add_argument("--format", choices=("text", "json"), default="text")
    p_doc.set_defaults(func=_cmd_doctor)

    p_inst = sub.add_parser("install", help="Generate or execute pip install command for Senku.exe tools")
    p_inst.add_argument("tools", nargs="*")
    p_inst.add_argument("--domain")
    p_inst.add_argument("--all", action="store_true")
    p_inst.add_argument("--execute", action="store_true", help="Actually invoke pip install")
    p_inst.set_defaults(func=_cmd_install)

    p_aud = sub.add_parser("audit", help="Audit a repository for hygiene, AST risks, workflow safety & secrets")
    p_aud.add_argument("path", nargs="?", default=".")
    p_aud.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_aud.add_argument("--strict", action="store_true", help="Fail on warnings as well as errors")
    p_aud.set_defaults(func=_cmd_audit)

    p_sbom = sub.add_parser("sbom", help="Generate deterministic CycloneDX 1.5 SBOM & SHA256SUMS")
    p_sbom.add_argument("path", nargs="?", default=".")
    p_sbom.add_argument("--output", help="Write CycloneDX JSON to file")
    p_sbom.add_argument("--checksums", help="Write SHA256SUMS.txt to file")
    p_sbom.set_defaults(func=_cmd_sbom)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
