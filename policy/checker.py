"""Policy checker for GitHub Actions workflows.

Fails when a workflow breaks a supply-chain or least-privilege rule:
  unpinned-action      remote action or reusable workflow not pinned to a full commit SHA
  unpinned-docker      docker:// image not pinned to a sha256 digest
  permissions-missing  no top-level permissions block (token gets repo default scopes)
  permissions-broad    top-level permissions set to write-all
  timeout-missing      job has no timeout-minutes (a hung job burns runner minutes)
  script-injection     run: interpolates attacker-controllable event data directly
  pr-target-checkout   pull_request_target checks out the untrusted PR head
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
# Fields an outside contributor can write. Putting these into a shell script enables injection.
UNTRUSTED = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.head_ref",
)


@dataclass(frozen=True)
class Finding:
    file: str
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.file}: [{self.rule}] {self.message}"


def _triggers(doc: dict) -> list[str]:
    # PyYAML parses a bare `on:` key as the boolean True (YAML 1.1), so accept both.
    on = doc.get("on", doc.get(True))
    if isinstance(on, dict):
        return list(on.keys())
    if isinstance(on, list):
        return list(on)
    return [on] if on else []


def _check_uses(file: str, where: str, uses: str, out: list[Finding]) -> None:
    if uses.startswith("./"):
        return  # local action, versioned with this repo
    if uses.startswith("docker://"):
        if not DIGEST_RE.search(uses):
            out.append(Finding(file, "unpinned-docker", f"{where}: {uses} is not pinned to a sha256 digest"))
        return
    ref = uses.split("@", 1)[1] if "@" in uses else ""
    if not SHA_RE.match(ref):
        out.append(Finding(file, "unpinned-action", f"{where}: {uses} is not pinned to a full commit SHA"))


def check_workflow(file: str, doc: dict) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(doc, dict):
        return [Finding(file, "invalid-workflow", "workflow is not a mapping")]

    perms = doc.get("permissions")
    if perms is None:
        out.append(Finding(file, "permissions-missing", "no top-level permissions block"))
    elif perms == "write-all":
        out.append(Finding(file, "permissions-broad", "permissions: write-all grants every scope"))

    pr_target = "pull_request_target" in _triggers(doc)

    for job_name, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        where = f"job '{job_name}'"
        if "uses" in job:  # reusable workflow call
            _check_uses(file, where, str(job["uses"]), out)
        elif "timeout-minutes" not in job:
            out.append(Finding(file, "timeout-missing", f"{where} has no timeout-minutes"))

        for i, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            step_where = f"{where} step {i + 1}"
            if "uses" in step:
                _check_uses(file, step_where, str(step["uses"]), out)
                checkout_ref = str((step.get("with") or {}).get("ref", ""))
                if pr_target and "checkout" in str(step["uses"]) and (
                    "pull_request.head" in checkout_ref or "head_ref" in checkout_ref
                ):
                    out.append(Finding(file, "pr-target-checkout",
                                       f"{step_where} checks out untrusted PR head under pull_request_target"))
            run = step.get("run")
            if run:
                for expr in EXPR_RE.findall(str(run)):
                    hit = next((u for u in UNTRUSTED if u in expr), None)
                    if hit:
                        out.append(Finding(file, "script-injection",
                                           f"{step_where} interpolates ${{{{ {hit} }}}} into a shell script; "
                                           "pass it through env: instead"))
    return out


def check_paths(paths: list[str]) -> list[Finding]:
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.glob("*.y*ml")) if p.is_dir() else [p])
    findings: list[Finding] = []
    for f in files:
        findings.extend(check_workflow(str(f), yaml.safe_load(f.read_text(encoding="utf-8"))))
    return findings


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: python -m policy.checker <workflow-dir-or-file> ...", file=sys.stderr)
        return 2
    findings = check_paths(argv)
    for f in findings:
        print(f)
    print(f"{len(findings)} policy violation(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
