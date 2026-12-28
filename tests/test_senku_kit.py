"""Unit tests for senku-kit."""

from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from senku_kit import __version__
from senku_kit.auditor import audit_repo, to_sarif
from senku_kit.catalog import TOOLS, get_tool, list_tools
from senku_kit.cli import main
from senku_kit.doctor import run_doctor
from senku_kit.sbom import generate_sbom


class TestCatalog(unittest.TestCase):
    def test_catalog_completeness_and_uniqueness(self) -> None:
        names = [t.name for t in TOOLS]
        self.assertEqual(len(names), 19)
        self.assertEqual(len(names), len(set(names)))
        self.assertIsNotNone(get_tool("senku-kit"))
        self.assertIsNotNone(get_tool("lock-audit"))
        self.assertIsNotNone(get_tool("policy-gate"))
        self.assertIsNone(get_tool("nonexistent-tool"))

    def test_domain_filter(self) -> None:
        sec = list_tools("Platform")
        self.assertEqual([t.name for t in sec], ["senku-kit", "lock-audit", "policy-gate"])


class TestDoctor(unittest.TestCase):
    def test_doctor_reports_supported_python(self) -> None:
        report = run_doctor()
        self.assertTrue(report["python"]["supported"])
        self.assertEqual(report["total_catalog"], 19)
        self.assertIn("git", report["binaries"])


class TestAuditorAndSbom(unittest.TestCase):
    def test_clean_repo_scores_100(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\npermissions:\n  contents: read\njobs:\n  t:\n    steps:\n      - uses: Senku-exe/.github/.github/workflows/reusable-python-ci.yml@main\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nversion = "0.1.0"\nlicense = "MIT"\ndependencies = []\n',
                encoding="utf-8",
            )

            report = audit_repo(root)
            self.assertEqual(report["errors"], 0)
            self.assertEqual(report["warnings"], 0)
            self.assertEqual(report["score"], 100)

            sbom, sha_lines = generate_sbom(root)
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.5")
            self.assertEqual(sbom["metadata"]["component"]["name"], "demo")
            self.assertEqual(len(sha_lines), 1)
            self.assertTrue(sha_lines[0].endswith("src/app.py"))

    def test_detects_ast_workflow_and_secret_issues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "bad.py").write_text(
                "import os, pickle, subprocess\n"
                "eval('1+1')\n"
                "os.system('echo hi')\n"
                "pickle.loads(b'')\n"
                "subprocess.run('ls', shell=True)\n",
                encoding="utf-8",
            )
            fake_aws = "AKIA" + "0123456789ABCDEF"
            (root / "config.txt").write_text(f"token={fake_aws}\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "bad.yml").write_text(
                "on: pull_request_target\npermissions: write-all\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )

            report = audit_repo(root)
            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("AST-001", rule_ids)
            self.assertIn("AST-002", rule_ids)
            self.assertIn("AST-003", rule_ids)
            self.assertIn("AST-005", rule_ids)
            self.assertIn("SEC-001", rule_ids)
            self.assertIn("WF-002", rule_ids)
            self.assertIn("WF-003", rule_ids)
            self.assertIn("WF-004", rule_ids)

            sarif = to_sarif(report)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], __version__)


class TestCLI(unittest.TestCase):
    def test_list_json_and_install_dry_run(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["list", "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 19)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = main(["install", "eval-ledger", "lock-audit"])
        self.assertEqual(rc2, 0)
        self.assertIn("Dry run", buf2.getvalue())

    def test_audit_sarif_exit_code_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "bad.py").write_text("exec('x=1')\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["audit", tmp, "--format", "sarif"])
            self.assertEqual(rc, 1)
            sarif = json.loads(buf.getvalue())
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
