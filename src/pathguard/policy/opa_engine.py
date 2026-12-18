"""Evaluate attack-path findings against Rego policies with the ``opa`` binary.

The engine never uses a shell: it runs ``opa eval`` with an argument vector,
a fixed timeout and a temp-file input, then parses OPA's JSON output into a
``PolicyDecision``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from pathguard.models import AttackPath, PolicyDecision, PolicyViolation

DEFAULT_QUERY = "data.pathguard.attack_path.decision"
DEFAULT_TIMEOUT_S = 30.0
OPA_ENV_VAR = "PATHGUARD_OPA"


class OpaError(RuntimeError):
    """OPA could not evaluate the policy (missing binary, bad policy, timeout)."""


class OpaUnavailableError(OpaError):
    """No usable ``opa`` binary was found."""


def find_opa(explicit: str | Path | None = None) -> Path:
    """Locate opa: explicit argument, then ``$PATHGUARD_OPA``, then ``$PATH``."""
    candidates: list[str] = []
    if explicit:
        candidates.append(str(explicit))
    if os.environ.get(OPA_ENV_VAR):
        candidates.append(os.environ[OPA_ENV_VAR])
    found = shutil.which("opa")
    if found:
        candidates.append(found)
    for cand in candidates:
        path = Path(cand).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return path.resolve()
    raise OpaUnavailableError(
        "opa binary not found. Install it (https://www.openpolicyagent.org/docs/latest/#1-download-opa),"
        f" set ${OPA_ENV_VAR}, pass --opa-binary, or run PathGuard via Docker, which bundles opa."
    )


def path_to_policy_input(path: AttackPath) -> dict[str, Any]:
    return {
        "id": path.id,
        "entry": path.entry,
        "target": path.target,
        "target_kind": path.target_kind,
        "target_criticality": path.target_criticality,
        "entry_public": path.entry_public,
        "hops": path.hops,
        "score": path.score,
        "severity": path.severity.value,
        "foothold_workload": path.foothold.workload,
        "foothold_max_cvss": path.foothold.max_cvss,
        "foothold_cves": path.foothold.cves,
        "known_exploited": path.foothold.known_exploited,
        "misconfigurations": path.foothold.misconfigurations,
        "chain": " -> ".join(step.name for step in path.steps),
    }


def build_policy_input(
    paths: list[AttackPath], config: dict[str, Any] | None = None
) -> dict[str, Any]:
    doc: dict[str, Any] = {"paths": [path_to_policy_input(p) for p in paths]}
    if config:
        doc["config"] = config
    return doc


def _violations(raw: Any, level: str) -> list[PolicyViolation]:
    out: list[PolicyViolation] = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        out.append(
            PolicyViolation(
                rule=str(item.get("rule", "unknown")),
                message=str(item.get("message", "")),
                level="deny" if level == "deny" else "warn",
                path_id=str(item["path_id"]) if item.get("path_id") else None,
            )
        )
    out.sort(key=lambda v: (v.rule, v.path_id or ""))
    return out


class OpaEngine:
    def __init__(
        self,
        policy_dir: Path,
        opa_binary: str | Path | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        query: str = DEFAULT_QUERY,
    ) -> None:
        if not policy_dir.is_dir():
            raise OpaError(f"policy directory {policy_dir} does not exist")
        if not any(policy_dir.glob("*.rego")):
            raise OpaError(f"no .rego files in {policy_dir}")
        self.policy_dir = policy_dir.resolve()
        self.binary = find_opa(opa_binary)
        self.timeout_s = timeout_s
        self.query = query
        self._version: str | None = None

    def _run(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [str(self.binary), *args],
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise OpaError(f"opa timed out after {self.timeout_s}s") from exc
        except OSError as exc:
            raise OpaError(f"could not execute opa: {exc}") from exc

    def version(self) -> str:
        if self._version is None:
            proc = self._run(["version"])
            first = proc.stdout.splitlines()[0] if proc.stdout else ""
            self._version = first.removeprefix("Version:").strip()
        return self._version

    def evaluate_input(self, policy_input: dict[str, Any]) -> PolicyDecision:
        with tempfile.TemporaryDirectory(prefix="pathguard-") as tmp:
            input_file = Path(tmp) / "input.json"
            input_file.write_text(json.dumps(policy_input), encoding="utf-8")
            proc = self._run(
                [
                    "eval",
                    "--format",
                    "json",
                    "--data",
                    str(self.policy_dir),
                    "--input",
                    str(input_file),
                    self.query,
                ]
            )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:2000]
            raise OpaError(f"opa eval failed (exit {proc.returncode}): {detail}")
        try:
            payload = json.loads(proc.stdout)
            value = payload["result"][0]["expressions"][0]["value"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise OpaError(f"query {self.query} returned no decision") from exc
        if not isinstance(value, dict) or not isinstance(value.get("allow"), bool):
            raise OpaError(f"query {self.query} must return an object with a boolean 'allow'")
        return PolicyDecision(
            allow=value["allow"],
            deny=_violations(value.get("deny"), "deny"),
            warn=_violations(value.get("warn"), "warn"),
            engine=f"opa {self.version()}".strip(),
        )

    def evaluate(
        self, paths: list[AttackPath], config: dict[str, Any] | None = None
    ) -> PolicyDecision:
        return self.evaluate_input(build_policy_input(paths, config))
