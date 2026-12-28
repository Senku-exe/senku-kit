"""Embedded catalog of all 19 zero-dependency Senku.exe tools."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    version: str
    domain: str
    cli: str
    description: str
    has_action: bool = False

    @property
    def repo_url(self) -> str:
        return f"https://github.com/Senku-exe/{self.name}"

    @property
    def install_spec(self) -> str:
        return f"git+{self.repo_url}.git"

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["repo_url"] = self.repo_url
        data["install_spec"] = self.install_spec
        return data


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("senku-kit", "0.1.0", "Platform & Security", "senku-kit", "Unified suite launcher, doctor, repo hygiene auditor, and CycloneDX SBOM generator.", True),
    ToolSpec("lock-audit", "0.1.0", "Platform & Security", "lock-audit", "Offline supply-chain & lockfile auditor with typosquat checks, diffs, and SARIF.", True),
    ToolSpec("policy-gate", "0.1.0", "Platform & Security", "policy-gate", "CI governance & GitHub Actions least-privilege, injection, and CODEOWNERS gate.", True),
    ToolSpec("quantum-lint", "0.1.0", "Quantum & Scientific", "quantum-lint", "OpenQASM 2.0 quantum circuit linter, entanglement analyzer, and statevector checker.", False),
    ToolSpec("tensor-forge", "0.1.0", "Quantum & Scientific", "tensor-forge", "Symbolic 7D SI dimensional analysis, homogeneity checker, and unit converter.", False),
    ToolSpec("spec-diff", "0.5.0", "Quantum & Scientific", "spec-diff", "Deterministic CSV/TSV scientific dataset diffing and numeric drift checker.", True),
    ToolSpec("bayesian-watch", "0.1.0", "Quantum & Scientific", "bayesian-watch", "Online Welford statistics, EWMA/CUSUM drift alarms, and conjugate Bayesian updater.", False),
    ToolSpec("prompt-firewall", "0.1.0", "AI Safety & Audit", "prompt-firewall", "Offline prompt-injection, Unicode smuggling, and jailbreak static analyzer.", False),
    ToolSpec("eval-ledger", "0.7.0", "AI Safety & Audit", "eval-ledger", "SHA-256 hash-chained benchmark & agent eval regression ledger for CI.", True),
    ToolSpec("mem-witness", "0.1.0", "AI Safety & Audit", "mem-witness", "Domain-separated SHA-256 Merkle tree and tamper-evident audit bundle verifier.", False),
    ToolSpec("secret-sentry", "0.1.0", "AI Safety & Audit", "secret-sentry", "Shannon-entropy and signature-based secret scanner with redaction.", False),
    ToolSpec("env-doctor", "0.5.0", "CI & Observability", "env-doctor", ".env parser, parity checker, key-only diff, and secret-pattern linter.", True),
    ToolSpec("log-prism", "0.5.0", "CI & Observability", "log-prism", "JSONL/NDJSON structured log slicer, error-rate gate, and latency percentiles.", True),
    ToolSpec("chrono-guard", "0.1.0", "CI & Observability", "chrono-guard", "Flaky-test root-cause analyzer with Wilson score intervals and runtime drift.", False),
    ToolSpec("ast-xray", "0.1.0", "CI & Observability", "ast-xray", "Python AST complexity, nesting depth, mutable defaults, and Tarjan import cycles.", False),
    ToolSpec("dag-smith", "0.1.0", "Algorithms & Systems", "dag-smith", "Task DAG planner with Kahn cycle detection, CPM, waves, and Mermaid export.", False),
    ToolSpec("schema-oracle", "0.1.0", "Algorithms & Systems", "schema-oracle", "JSON Schema inferrer, breaking-change diff classifier, and boundary payload gen.", False),
    ToolSpec("graph-pulse", "0.1.0", "Algorithms & Systems", "graph-pulse", "Directed weighted graph engine with Dijkstra shortest path and PageRank.", False),
    ToolSpec("rate-sim", "0.1.0", "Algorithms & Systems", "rate-sim", "Discrete-event rate-limiter simulator for Token Bucket, Leaky Bucket, and Sliding Window.", False),
)


def list_tools(domain: str | None = None) -> list[ToolSpec]:
    if not domain:
        return list(TOOLS)
    needle = domain.strip().lower()
    return [t for t in TOOLS if needle in t.domain.lower()]


def get_tool(name: str) -> ToolSpec | None:
    target = name.strip().lower()
    for tool in TOOLS:
        if tool.name.lower() == target or tool.cli.lower() == target:
            return tool
    return None
