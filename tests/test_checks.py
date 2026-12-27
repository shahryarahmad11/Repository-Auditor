import json
import subprocess
from pathlib import Path

import pytest

from eval.fixtures import FAKE_AWS_KEY, all_fixtures, build
from eval.score import score, summarize
from tools import RepositoryTools


def make_repo(tmp_path: Path, files: dict[str, str], branch: str = "main") -> RepositoryTools:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init", "-q", "-b", branch, str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A", "-f"], check=True)
    return RepositoryTools(str(repo))


def signals(tools: RepositoryTools, confidence: str | None = None) -> list[dict]:
    found = tools.run_checks()["signals"]
    return [s for s in found if confidence is None or s["confidence"] == confidence]


def rule_ids(tools: RepositoryTools, confidence: str | None = None) -> set[str]:
    return {s["rule_id"] for s in signals(tools, confidence)}


def workflow(body: str) -> dict[str, str]:
    return {"README.md": "# x\n", ".gitignore": ".env\n", ".github/workflows/ci.yml": body}


def test_pull_request_target_with_head_checkout_is_flagged(tmp_path):
    tools = make_repo(tmp_path, workflow("""on: pull_request_target
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install
"""))
    found = [s for s in signals(tools, "high") if s["rule_id"] == "SEC-004"]
    assert found and found[0]["file"] == ".github/workflows/ci.yml"


def test_pull_request_target_without_checkout_is_not_flagged(tmp_path):
    tools = make_repo(tmp_path, workflow("""on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@v5
"""))
    assert "SEC-004" not in rule_ids(tools)


def test_script_injection_flagged_but_env_indirection_is_not(tmp_path):
    bad = make_repo(tmp_path, workflow("""on: issues
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""))
    finding = next(s for s in signals(bad) if s["rule_id"] == "SEC-005")
    assert finding["line"] == 6

    good = make_repo(tmp_path / "g", workflow("""on: issues
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
"""))
    assert "SEC-005" not in rule_ids(good)


@pytest.mark.parametrize(
    "step",
    [
        "      - run: pytest || true\n",
        "      - name: Tests\n        run: pytest\n        continue-on-error: true\n",
    ],
)
def test_ineffective_quality_gate_is_flagged(tmp_path, step):
    body = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n" + step
    assert "CI-001" in rule_ids(make_repo(tmp_path, workflow(body)), "high")


def test_optional_continue_on_error_is_not_a_gate_violation(tmp_path):
    body = """on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: pytest
      - name: Notify chat
        run: ./notify.sh
        continue-on-error: true
"""
    assert "CI-001" not in rule_ids(make_repo(tmp_path, workflow(body)))


def test_mutable_action_refs(tmp_path):
    body = """on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/tool@main
      - uses: other/tool@v2
      - uses: ./local-action
"""
    found = [s for s in signals(make_repo(tmp_path, workflow(body))) if s["rule_id"] == "CI-004"]
    assert len(found) == 1 and "someone/tool@main" in found[0]["message"]


def test_branch_filter_that_misses_default_branch(tmp_path):
    body = """on:
  push:
    branches: [master]
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: pytest
"""
    assert "CI-002" in rule_ids(make_repo(tmp_path, workflow(body), branch="main"))
    assert "CI-002" not in rule_ids(make_repo(tmp_path / "m", workflow(body), branch="master"))


def test_write_all_permissions(tmp_path):
    body = "on: push\npermissions: write-all\njobs:\n  t:\n    runs-on: x\n    steps:\n" \
           "      - run: make\n"
    assert "SEC-003" in rule_ids(make_repo(tmp_path, workflow(body)), "high")


def test_invalid_workflow_yaml_is_reported_not_crashing(tmp_path):
    tools = make_repo(tmp_path, workflow("on: [push\njobs: {"))
    assert "CI-002" in rule_ids(tools)


def test_hardcoded_secret_located_but_value_never_returned(tmp_path):
    tools = make_repo(tmp_path, {
        "README.md": "# x\n",
        "settings.py": f'KEY = "{FAKE_AWS_KEY}"\nDB_PASSWORD = "Xk9!pQ2#zR7m"\n',
    })
    output = json.dumps(tools.run_checks())
    found = [s for s in signals(tools, "high") if s["rule_id"] == "SEC-001"]
    assert {s["line"] for s in found} == {1, 2}
    assert FAKE_AWS_KEY not in output and "Xk9!pQ2#zR7m" not in output


@pytest.mark.parametrize(
    "line",
    [
        'password = os.environ["DB_PASSWORD"]\n',
        'API_KEY = "your_api_key_here"\n',
        'token = "changeme"\n',
        'SECRET_KEY = "${SECRET_KEY}"\n',
    ],
)
def test_secret_placeholders_and_references_are_ignored(tmp_path, line):
    tools = make_repo(tmp_path, {"README.md": "# x\n", "app.py": line})
    assert "SEC-001" not in rule_ids(tools)


def test_env_example_is_not_a_committed_secret(tmp_path):
    tools = make_repo(tmp_path, {"README.md": "# x\n", ".gitignore": ".env\n",
                                 ".env.example": "API_KEY=\n", ".env": "API_KEY=abc\n"})
    flagged = {s["file"] for s in signals(tools) if s["rule_id"] == "SEC-002"}
    assert flagged == {".env"}


def test_dockerfile_checks(tmp_path):
    tools = make_repo(tmp_path, {
        "README.md": "# x\n",
        "Dockerfile": "FROM python:latest AS base\nFROM base\nRUN pip install x\n",
    })
    msgs = [s["message"] for s in signals(tools) if s["rule_id"] == "BLD-003"]
    assert any("python:latest" in m for m in msgs)
    assert any("root" in m for m in msgs)
    assert not any("'base'" in m for m in msgs)  # stage reference is not an image


def test_unpinned_requirements_and_conflicting_pins(tmp_path):
    tools = make_repo(tmp_path, {
        "README.md": "# x\n",
        "requirements.txt": "flask\nrequests==2.31.0\n# comment\n-r base.txt\n",
        "requirements-prod.txt": "requests==2.28.0\n",
    })
    ids = rule_ids(tools)
    assert "DEP-001" in ids and "DEP-003" in ids


def test_run_checks_tolerates_binary_and_huge_files(tmp_path):
    tools = make_repo(tmp_path, {"README.md": "# x\n", "big.txt": "a" * 400_000})
    (tools.repo_dir / "blob.bin").write_bytes(b"\x00\x01" * 100)
    subprocess.run(["git", "-C", str(tools.repo_dir), "add", "blob.bin"], check=True)
    assert isinstance(tools.run_checks()["signals"], list)


def test_score_counts_duplicates_as_false_positives():
    result = score("x", [("SEC-001", "a.py")],
                   [{"rule_id": "SEC-001", "file": "a.py"}, {"rule_id": "SEC-001", "file": "a.py"}])
    assert result.matched == 1 and result.precision == 0.5 and result.recall == 1.0
    assert summarize([result])["f1"] == pytest.approx(0.667, abs=1e-3)


def test_benchmark_regression_in_checks_mode(tmp_path):
    """Deterministic checks must keep high recall and stay silent on healthy repos."""
    scores = []
    for fixture in all_fixtures():
        repo = build(fixture, tmp_path)
        found = RepositoryTools(str(repo)).run_checks()["signals"]
        scores.append(score(fixture.name, fixture.expected, found))
        if fixture.tier == "C":
            high = [s for s in found if s["confidence"] == "high"]
            assert high == [], f"high-confidence false positives on {fixture.name}: {high}"
    summary = summarize(scores)
    assert summary["recall"] >= 0.95
    assert summary["precision"] >= 0.85


# Regression cases taken from false positives seen on real, healthy public repositories.
@pytest.mark.parametrize(
    ("files", "rule"),
    [
        # pydantic: example URLs inside docstrings
        ({"m.py": "def f():\n    \"\"\"\n    postgres://u:secretpw9@db.io/x\n    \"\"\"\n"},
         "SEC-001"),
        # axios: mode strings assigned to credential-named variables
        ({"a.js": "let withCredentials = \x27same-origin\x27;\n"}, "SEC-001"),
        # pydantic: GitHub macOS runner paths
        ({"pyproject.toml": "x = \x27/Users/runner/work/p/p/\x27\n"}, "CFG-001"),
        # pydantic: pip-compile inputs are meant to be loose
        ({"requirements.in": "faker\nhypothesis\n"}, "DEP-001"),
    ],
)
def test_real_world_false_positives_stay_fixed(tmp_path, files, rule):
    tools = make_repo(tmp_path, {"README.md": "# x\n", **files})
    assert rule not in rule_ids(tools, "high")


def test_test_fixture_keys_are_medium_not_high(tmp_path):
    tools = make_repo(tmp_path, {"README.md": "# x\n", "tests/certs/server.key": "k\n"})
    found = [s for s in signals(tools) if s["rule_id"] == "SEC-002"]
    assert found and found[0]["confidence"] == "medium"


def test_branch_interface_actions_are_medium(tmp_path):
    body = "on: push\njobs:\n  t:\n    runs-on: x\n    steps:\n" \
           "      - uses: dtolnay/rust-toolchain@master\n"
    found = [s for s in signals(make_repo(tmp_path, workflow(body))) if s["rule_id"] == "CI-004"]
    assert found and found[0]["confidence"] == "medium"
