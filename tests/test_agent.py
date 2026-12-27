import json
import subprocess
from pathlib import Path

import pytest

import agent
from tools import RepositoryTools


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    return repo


def test_validate_repo_url_normalizes_git_suffix():
    assert agent.validate_repo_url("https://github.com/example/project.git/") == (
        "https://github.com/example/project"
    )


@pytest.mark.parametrize(
    "url",
    [
        "git@github.com:example/project.git",
        "https://gitlab.com/example/project",
        "https://github.com/example",
        "https://github.com/example/project/tree/main",
        "https://github.com/example/project?tab=readme",
    ],
)
def test_validate_repo_url_rejects_unsupported_urls(url):
    with pytest.raises(ValueError):
        agent.validate_repo_url(url)


def test_normalize_violations_enforces_schema_and_deduplicates(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    raw = [
        {
            "rule_id": "QUA-003",
            "category": "code_quality",
            "severity": "medium",
            "file": "app.py",
            "line": 1,
            "description": "Maintainability issue",
            "evidence": "Confirmed evidence",
            "recommendation": "Refactor the statement",
        },
        {
            "rule_id": "QUA-003",
            "category": "code_quality",
            "severity": "medium",
            "file": "app.py",
            "line": 1,
            "description": "Maintainability issue",
            "evidence": "Same issue, repeated",
            "recommendation": "Refactor the statement",
        },
        {
            "category": "not_a_category",
            "severity": "high",
            "description": "Invalid category",
            "evidence": "Evidence",
            "recommendation": "Fix it",
        },
        {
            "category": "security",
            "severity": "critical",
            "file": "missing.py",
            "line": 5,
            "description": "File not tracked",
            "evidence": "Evidence",
            "recommendation": "Fix it",
        },
    ]
    result = agent.normalize_violations(raw, tools)
    assert len(result) == 2
    # Sorted by severity: the critical catch-all finding comes first.
    assert result[1] == {
        "rule_id": "QUA-003",
        "category": "code_quality",
        "severity": "medium",
        "file": "app.py",
        "line": 1,
        "description": "Maintainability issue",
        "evidence": "Confirmed evidence",
        "recommendation": "Refactor the statement",
    }
    assert result[0]["rule_id"] == "SEC-099"
    assert result[0]["file"] is None
    assert result[0]["line"] is None


def test_normalize_violations_does_not_drop_distinct_findings_on_same_line(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    base = {
        "category": "security",
        "severity": "medium",
        "file": "app.py",
        "line": 1,
        "evidence": "Different evidence",
        "recommendation": "Address it",
    }
    result = agent.normalize_violations(
        [
            {**base, "description": "First distinct issue"},
            {**base, "description": "Second distinct issue"},
        ],
        tools,
    )
    assert len(result) == 2
    assert [item["rule_id"] for item in result] == ["SEC-099", "SEC-099"]


def test_normalize_violations_never_returns_secret_value(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    result = agent.normalize_violations(
        [
            {
                "category": "security",
                "severity": "high",
                "file": "app.py",
                "line": 1,
                "description": "Credential leak",
                "evidence": 'API_KEY = "supersecretvalue123"',
                "recommendation": "Use an environment variable",
            }
        ],
        tools,
    )
    assert result
    assert "supersecretvalue123" not in json.dumps(result)


def test_write_json_creates_parent_and_valid_json(tmp_path):
    target = tmp_path / "nested" / "report.json"
    agent.write_json(target, {"repository": "https://github.com/example/project", "violations": []})
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "repository": "https://github.com/example/project",
        "violations": [],
    }


def test_investigate_executes_llm_selected_tool_then_submits(monkeypatch):
    from types import SimpleNamespace

    calls = [
        SimpleNamespace(name="list_files", args={}),
        SimpleNamespace(name="search_code", args={"pattern": "password"}),
        SimpleNamespace(name="read_file", args={"path": "pyproject.toml"}),
        SimpleNamespace(name="submit_report", args={"violations": []}),
    ]

    responses = [
        SimpleNamespace(
            candidates=[
                SimpleNamespace(
                    content=SimpleNamespace(
                        parts=[SimpleNamespace(function_call=call)]
                    )
                )
            ]
        )
        for call in calls
    ]
    requested_tools = []

    class FakePart:
        @staticmethod
        def from_function_response(name, response):
            return SimpleNamespace(name=name, response=response)

        @staticmethod
        def from_text(text):
            return SimpleNamespace(text=text)

    class FakeTools:
        def list_files(self):
            requested_tools.append("list_files")
            return ["app.py", "README.md"]

        def search_code(self, pattern, path_filter=""):
            requested_tools.append("search_code")
            return f"Search completed for pattern: {pattern}. No matches."

        def read_file(self, path, start_line=1, max_lines=400):
            requested_tools.append("read_file")
            return "[1] [tool.pytest.ini_options]"

    monkeypatch.setattr(agent, "_make_config", lambda force_submit=False: object())
    monkeypatch.setattr(agent, "_user_text", lambda text: SimpleNamespace(text=text))
    monkeypatch.setattr(agent.types, "Part", FakePart, raising=False)
    monkeypatch.setattr(
        agent.types,
        "Content",
        lambda **kwargs: SimpleNamespace(**kwargs),
        raising=False,
    )
    monkeypatch.setattr(agent, "call_model", lambda *args, **kwargs: responses.pop(0))

    trace = []
    result = agent.investigate(
        object(), "test-model", FakeTools(), "https://github.com/a/b", trace
    )

    assert result == []
    assert requested_tools == ["list_files", "search_code", "read_file"]
    assert [item["tool"] for item in trace] == [
        "list_files",
        "search_code",
        "read_file",
    ]


# ---------------------------------------------------------------------------
# Stable rule IDs, grounding, aggregation and the signal hand-off
# ---------------------------------------------------------------------------


def _finding(**overrides):
    base = {
        "rule_id": "CI-001",
        "category": "ci",
        "severity": "high",
        "file": "app.py",
        "line": 1,
        "description": "Gate is ineffective",
        "evidence": "pytest || true",
        "recommendation": "Remove || true",
    }
    base.update(overrides)
    return base


def test_rule_id_comes_from_catalog_and_category_follows_rule(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    result = agent.normalize_violations([_finding(category="testing")], tools)
    assert result[0]["rule_id"] == "CI-001"
    assert result[0]["category"] == "ci"


def test_unknown_rule_id_falls_back_to_category_catch_all(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    result = agent.normalize_violations([_finding(rule_id="CI-777")], tools)
    assert result[0]["rule_id"] == "CI-099"


def test_missing_severity_uses_rule_default(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    result = agent.normalize_violations([_finding(severity="urgent")], tools)
    assert result[0]["severity"] == "high"


def test_findings_on_uninspected_files_are_dropped(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    session = agent.new_session()
    session["listed"].add("app.py")
    assert agent.normalize_violations([_finding()], tools, session) == []
    session["read"].add("app.py")
    assert len(agent.normalize_violations([_finding()], tools, session)) == 1


def test_presence_rules_only_need_the_file_listing(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    session = agent.new_session()
    session["listed"].add("app.py")
    item = _finding(rule_id="HYG-003", category="repository_hygiene", severity="low")
    assert len(agent.normalize_violations([item], tools, session)) == 1


def test_aggregate_rules_merge_into_one_finding(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "other.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "other.py"], check=True)
    tools = RepositoryTools(str(repo))
    raw = [
        _finding(rule_id="CI-004", severity="medium", file="app.py", description="Unpinned A"),
        _finding(rule_id="CI-004", severity="high", file="other.py", description="Unpinned B"),
    ]
    result = agent.normalize_violations(raw, tools)
    assert len(result) == 1
    assert "other.py" in result[0]["evidence"]
    assert result[0]["severity"] == "high"


def test_same_rule_same_location_is_deduplicated(tmp_path):
    tools = RepositoryTools(str(make_repo(tmp_path)))
    raw = [_finding(), _finding(description="Worded differently")]
    assert len(agent.normalize_violations(raw, tools)) == 1


def test_unaddressed_high_signals_are_detected():
    session = agent.new_session()
    session["signals"] = [
        {"rule_id": "SEC-004", "file": "w.yml", "line": 3, "message": "m", "confidence": "high"},
        {"rule_id": "CI-004", "file": "w.yml", "line": 9, "message": "m", "confidence": "high"},
        {"rule_id": "HYG-001", "file": None, "line": None, "message": "m", "confidence": "high"},
        {"rule_id": "DEP-002", "file": "p.json", "line": None, "message": "m",
         "confidence": "medium"},
    ]
    reported = [{"rule_id": "CI-004", "file": "other.yml"}]
    dismissed = [{"rule_id": "HYG-001", "file": None, "reason": "README is in docs/"}]
    left = agent._unaddressed_signals(session, reported, dismissed)
    assert [s["rule_id"] for s in left] == ["SEC-004"]


def test_observe_tracks_reads_hits_and_listing():
    session = agent.new_session()
    agent._observe(session, "list_files", {}, json.dumps(["a.py", "b/c.yml"]))
    agent._observe(session, "read_file", {"path": "./a.py"}, "1: x")
    agent._observe(session, "read_file", {"path": "nope.py"}, "Error: file missing")
    agent._observe(session, "search_code", {}, json.dumps([{"file": "b/c.yml", "line": 1}]))
    assert session["listed"] == {"a.py", "b/c.yml"}
    assert session["read"] == {"a.py"}
    assert session["hits"] == {"b/c.yml"}


def test_report_formats_render_markdown_and_sarif():
    import report_formats

    report = {
        "repository": "https://github.com/a/b",
        "violations": [
            _finding(),
            _finding(rule_id="HYG-001", category="repository_hygiene", severity="low",
                     file=None, line=None, description="No README"),
        ],
    }
    md = report_formats.to_markdown(report)
    assert "CI-001" in md and "| 0 | 1 | 0 | 1 | 2 |" in md
    sarif = report_formats.to_sarif(report)
    results = sarif["runs"][0]["results"]
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert "locations" not in results[1]
    assert {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]} == {"CI-001", "HYG-001"}
    assert "No violations" in report_formats.to_markdown({"repository": "x", "violations": []})


def test_validate_local_path(tmp_path):
    with pytest.raises(ValueError):
        agent.validate_local_path(tmp_path / "missing")
    with pytest.raises(ValueError):
        agent.validate_local_path(tmp_path)
    repo = make_repo(tmp_path)
    assert agent.validate_local_path(repo) == repo.resolve()


def test_remote_url_strips_credentials(tmp_path):
    repo = make_repo(tmp_path)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin",
                    "https://user:tok@github.com/a/b.git"], check=True)
    assert RepositoryTools(str(repo)).remote_url() == "https://github.com/a/b"


def test_investigate_requires_high_signals_to_be_reported_or_dismissed(monkeypatch):
    from types import SimpleNamespace

    signal = {"rule_id": "SEC-004", "file": "w.yml", "line": 3, "message": "prt checkout",
              "confidence": "high"}
    calls = [
        SimpleNamespace(name="list_files", args={}),
        SimpleNamespace(name="run_checks", args={}),
        SimpleNamespace(name="search_code", args={"pattern": "password"}),
        SimpleNamespace(name="submit_report", args={"violations": []}),
        SimpleNamespace(name="submit_report", args={
            "violations": [],
            "dismissed_signals": [{"rule_id": "SEC-004", "file": "w.yml",
                                   "reason": "checkout is of the base branch"}],
        }),
    ]
    responses = [
        SimpleNamespace(candidates=[SimpleNamespace(
            content=SimpleNamespace(parts=[SimpleNamespace(function_call=c)]))])
        for c in calls
    ]
    sent_back = []

    class FakePart:
        @staticmethod
        def from_function_response(name, response):
            sent_back.append((name, response["result"]))
            return SimpleNamespace(name=name, response=response)

        @staticmethod
        def from_text(text):
            return SimpleNamespace(text=text)

    class FakeTools:
        def list_files(self):
            return ["w.yml"]

        def run_checks(self):
            return {"signals": [signal]}

        def search_code(self, pattern, path_filter=""):
            return []

    monkeypatch.setattr(agent, "_make_config", lambda force_submit=False: object())
    monkeypatch.setattr(agent, "_user_text", lambda text: SimpleNamespace(text=text))
    monkeypatch.setattr(agent.types, "Part", FakePart, raising=False)
    monkeypatch.setattr(agent.types, "Content", lambda **kw: SimpleNamespace(**kw),
                        raising=False)
    monkeypatch.setattr(agent, "call_model", lambda *a, **k: responses.pop(0))

    session = agent.new_session()
    result = agent.investigate(object(), "m", FakeTools(), "https://github.com/a/b", [], session)

    assert result == []
    nudges = [text for name, text in sent_back if name == "submit_report"]
    assert len(nudges) == 1 and "SEC-004" in nudges[0]
    assert session["dismissed"][0]["reason"] == "checkout is of the base branch"
    assert responses == []
