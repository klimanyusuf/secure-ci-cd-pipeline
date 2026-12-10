# secure-ci-cd-pipeline

A policy checker for GitHub Actions workflows, plus the workflow in this repo that runs it on every change. The checker enforces the rules that most often lead to supply-chain compromise or excess token privilege.

## The rules

| Rule | What it stops |
|---|---|
| `unpinned-action` | A tag or branch that can be moved to malicious code. Actions must pin to a full 40-character commit SHA. |
| `unpinned-docker` | A `docker://` image without a `sha256` digest. |
| `permissions-missing` | A token that falls back to repo defaults, which are often write. |
| `permissions-broad` | `permissions: write-all`. |
| `timeout-missing` | A hung job that burns runner minutes. |
| `script-injection` | `${{ github.event.pull_request.title }}` (and similar) interpolated into a shell script. An outside contributor can use it to run commands. The fix is to pass the value through `env:`. |
| `pr-target-checkout` | `pull_request_target` that checks out the untrusted PR head, which runs attacker code with secrets. |

## Run

```bash
pip install -r requirements.txt
python -m policy.checker .github/workflows   # exit 1 on any violation
pytest -q
```

The test suite includes `test_this_repo_own_workflows_pass_the_policy`, so a workflow that breaks a rule fails the build.

## Design decisions

- **Checker in Python, not a shell script.** The parsing and rules are testable, and each rule has a test that proves it fires and a test that proves safe code is not flagged.
- **Rules are about evidence, not style.** Each rule maps to a known attack or cost. Lint-style preferences are not included.
- **Its own workflow is pinned and least-privilege.** The repo checks itself. Pins were taken from the upstream tag SHAs.

## Limits

- **Static checks only.** The checker reads YAML. It does not verify that an action's SHA contents are safe, and it does not analyze the code a script runs.
- **Pins go stale.** SHA pinning needs a tool such as Dependabot or Renovate to update them. That is not included here.
- **Not a substitute for scanners.** Real pipelines also run bandit, pip-audit, Trivy and an image signature check. Those are described in the design notes, not wired in, because they need their binaries and registry access.
- **Rule coverage is deliberately narrow.** It catches the high-impact mistakes. It does not replace a security review of the pipeline.
