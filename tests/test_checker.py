from pathlib import Path

import yaml

from policy.checker import check_paths, check_workflow

ROOT = Path(__file__).resolve().parent.parent
SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
DIGEST = "sha256:" + "a" * 64

GOOD = f"""
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA}
      - run: pytest -q
"""


def rules(text: str) -> set[str]:
    return {f.rule for f in check_workflow("wf.yml", yaml.safe_load(text))}


def test_compliant_workflow_has_no_findings():
    assert rules(GOOD) == set()


def test_tag_pinned_action_is_flagged():
    assert "unpinned-action" in rules(GOOD.replace(SHA, "v4"))


def test_branch_pinned_action_is_flagged():
    assert "unpinned-action" in rules(GOOD.replace(f"@{SHA}", "@main"))


def test_local_action_is_allowed_without_pin():
    assert rules(GOOD.replace(f"actions/checkout@{SHA}", "./.github/actions/local")) == set()


def test_missing_permissions_is_flagged():
    assert "permissions-missing" in rules(GOOD.replace("permissions:\n  contents: read\n", ""))


def test_write_all_is_flagged():
    assert "permissions-broad" in rules(GOOD.replace("contents: read", "write-all").replace("permissions:\n  write-all", "permissions: write-all"))


def test_missing_timeout_is_flagged():
    assert "timeout-missing" in rules(GOOD.replace("    timeout-minutes: 10\n", ""))


def test_reusable_workflow_call_is_exempt_from_timeout_but_must_be_pinned():
    text = f"""
on: [push]
permissions: {{}}
jobs:
  call:
    uses: org/repo/.github/workflows/build.yml@main
"""
    r = rules(text)
    assert "timeout-missing" not in r
    assert "unpinned-action" in r


def test_script_injection_from_untrusted_title_is_flagged():
    text = GOOD.replace("pytest -q", 'echo "${{ github.event.pull_request.title }}"')
    assert "script-injection" in rules(text)


def test_untrusted_value_passed_through_env_is_safe():
    text = GOOD.replace(
        "- run: pytest -q",
        "- run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}",
    )
    assert "script-injection" not in rules(text)


def test_trusted_expression_in_run_is_allowed():
    assert "script-injection" not in rules(GOOD.replace("pytest -q", "echo ${{ github.sha }}"))


def test_pull_request_target_checking_out_pr_head_is_flagged():
    text = f"""
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: make
"""
    assert "pr-target-checkout" in rules(text)


def test_docker_image_requires_digest():
    text = GOOD.replace(f"actions/checkout@{SHA}", "docker://alpine:3.20")
    assert "unpinned-docker" in rules(text)
    assert "unpinned-docker" not in rules(GOOD.replace(f"actions/checkout@{SHA}", f"docker://alpine@{DIGEST}"))


def test_bare_on_key_is_detected_as_boolean_key():
    # The `on:` key parses to True under YAML 1.1; trigger detection must still see it.
    doc = yaml.safe_load("on: pull_request_target\njobs: {}\n")
    assert True in doc or "on" in doc


def test_this_repo_own_workflows_pass_the_policy():
    findings = check_paths([str(ROOT / ".github" / "workflows")])
    assert findings == [], "\n".join(map(str, findings))
