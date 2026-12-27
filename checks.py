"""Deterministic DevOps checks exposed to the agent as the ``run_checks`` tool.

These checks never decide the report on their own. They produce *signals*:
located, rule-tagged leads that the LLM must verify by reading the file, then
report or dismiss. This keeps the LLM in charge of the investigation while
making sure high-value, easy-to-miss defects (workflow injection,
pull_request_target, ineffective gates, committed secrets) are always surfaced.

Nothing here executes repository code. Optional external scanners (gitleaks,
actionlint) are used only when already installed, with timeouts.
"""

from __future__ import annotations

import fnmatch
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

import yaml

from tools import ALWAYS_SECRET_PATTERNS, redact

if TYPE_CHECKING:
    from tools import RepositoryTools

MAX_SIGNALS = 80
MAX_SCAN_BYTES = 300_000

SOURCE_EXTENSIONS = (
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rb", ".rs", ".java",
    ".kt", ".cs", ".php", ".c", ".cc", ".cpp", ".swift", ".scala",
)
TEXT_EXTENSIONS = SOURCE_EXTENSIONS + (
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".sh", ".bash",
    ".ps1", ".properties", ".xml", ".tf", ".txt", "",
)
DOC_EXTENSIONS = (".md", ".rst", ".adoc", ".html")

TEST_COMMAND = re.compile(
    r"\b(pytest|py\.test|unittest|tox|nox|npm (run )?test|yarn test|pnpm test|jest|vitest|"
    r"mocha|go test|cargo test|mvn( -\S+)* (test|verify)|gradle\w* test|make (test|check)|"
    r"dotnet test|rspec|phpunit|bundle exec rake)\b",
    re.IGNORECASE,
)
CHECK_WORDS = re.compile(
    r"\b(test|tests|pytest|lint|ruff|flake8|pylint|mypy|eslint|tsc|build|check|verify|"
    r"jest|vitest|go vet|golangci|black|prettier|coverage|audit)\b",
    re.IGNORECASE,
)
BUILD_COMMAND = re.compile(
    r"(docker build|docker buildx|docker/build-push-action|docker compose build|"
    r"python -m build|poetry build|npm run build|yarn build|pnpm build|go build|"
    r"cargo build|mvn( -\S+)* (package|install)|gradle\w* (build|assemble)|uv build|"
    r"hatch build|pip wheel)",
    re.IGNORECASE,
)
DEPLOY_COMMAND = re.compile(
    r"(\bdeploy\b|twine upload|npm publish|pypa/gh-action-pypi-publish|kubectl apply|"
    r"helm (upgrade|install)|terraform apply|gh-pages|docker push|serverless deploy|"
    r"firebase deploy|vercel|netlify deploy|aws s3 sync|fly deploy)",
    re.IGNORECASE,
)
PIPE_TO_SHELL = re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.IGNORECASE)
UNTRUSTED_CONTEXT = re.compile(
    r"\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|"
    r"head\.label|head\.repo\.default_branch)|comment\.body|review\.body|"
    r"review_comment\.body|discussion\.(title|body)|head_commit\.(message|author\.(name|"
    r"email))|commits\b[^}]*\.(message|author)|pages\b[^}]*\.page_name|workflow_run\."
    r"head_branch)|github\.head_ref)\s*\}\}",
    re.IGNORECASE,
)
PR_HEAD_CHECKOUT = re.compile(
    r"(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|"
    r"refs/pull/\$\{\{[^}]*\}\}/(head|merge)|github\.event\.workflow_run\.head_(sha|branch))",
    re.IGNORECASE,
)
SECRET_ECHO = re.compile(r"\b(echo|printf|print|cat)\b[^\n]*\$\{\{\s*secrets\.", re.IGNORECASE)
# Actions whose documented interface uses branch names (e.g. toolchain channels).
BRANCH_INTERFACE_ACTIONS = {"dtolnay/rust-toolchain"}
MUTABLE_REF = re.compile(r"^(main|master|dev|develop|trunk|latest|head|release|stable)$", re.I)
AUTO_MERGE = re.compile(
    r"(gh pr merge[^\n]*(--auto|--admin)|gh pr review[^\n]*--approve|hmarr/auto-approve-action|"
    r"pascalgn/automerge-action|peter-evans/enable-pull-request-automerge|"
    r"ahmadnassri/action-dependabot-auto-merge)",
    re.IGNORECASE,
)

MACHINE_PATH = re.compile(
    r"(/home/(?!runner\b|user\b|username\b|ubuntu\b|<)[a-z_][\w.-]*/|/Users/(?!Shared\b|runner\b|<)"
    r"[A-Za-z][\w.-]*/|[A-Za-z]:\\\\?Users\\\\?(?!Public\b|<)[A-Za-z][\w.-]*)",
)
SECRET_NAME = re.compile(
    r"(?P<name>[\w.-]*(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|token|"
    r"passw(?:or)?d|pwd|private[_-]?key|access[_-]?key|auth[_-]?key|credential)[\w-]*)"
    r"""\s*[:=]\s*(?P<q>['"])(?P<val>[^'"\n]{6,})(?P=q)""",
    re.IGNORECASE,
)
URL_CREDENTIALS = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:([^/\s@'\"]{3,})@", re.I)
EXAMPLE_HOST = re.compile(
    r"^(localhost|127\.|0\.0\.0\.0|\[?::1|example\.|host\b|hostname\b|your|db\b|<)",
    re.IGNORECASE,
)
COMMON_FAKE_PASSWORDS = {"pass", "pwd", "pw", "passwd", "password", "secret", "user", "admin",
                         "root", "postgres", "guest", "foo", "bar", "abc", "1234", "12345"}
DOCKER_SECRET_ENV = re.compile(
    r"\b(\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY)\w*)[= ]+['\"]?([^\s'\"]{6,})",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"(change|example|sample|your|xxx|dummy|fake|placeholder|todo|redacted|replace|test|"
    r"<|>|\$\{|\{\{|\*\*\*|^(.)\2+$|^secret$|^password$|^token$|^none$|^null$|insert|"
    r"enter|here|default|mock)",
    re.IGNORECASE,
)

JUNK_PATTERNS = [
    "*.pyc", "*.pyo", "*/__pycache__/*", "__pycache__/*", "node_modules/*", "*/node_modules/*",
    ".DS_Store", "*/.DS_Store", "Thumbs.db", "*.log", "*.tmp", "*.swp", ".pytest_cache/*",
    ".mypy_cache/*", ".ruff_cache/*", ".coverage", "htmlcov/*", "*.orig", ".ipynb_checkpoints/*",
]
ARTIFACT_PATTERNS = [
    "dist/*", "build/*", "*.egg-info/*", "*.whl", "*.jar", "*.war", "*.exe", "*.dll",
    "*.so", "*.dylib", "*.class", "*.o", "*.tar.gz", "*.zip",
]
SECRET_FILE_PATTERNS = [
    ".env", "*/.env", ".env.local", ".env.production", ".env.prod", ".env.development",
    "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "*/id_rsa", "id_ed25519", "*/id_ed25519",
    "credentials.json", "*/credentials.json", "service-account*.json", ".npmrc", ".pypirc",
    "*.keystore", ".netrc",
]
SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
LOCAL_SETTINGS_PATTERNS = [
    ".vscode/settings.json", ".idea/workspace.xml", ".idea/*.iml", "local.settings.json",
    "*.local.json", "*.local.yml", "*.local.yaml", "settings.local.py", ".vs/*",
]
LINT_MARKERS = [
    "ruff.toml", ".ruff.toml", ".flake8", ".pylintrc", "pylintrc", "setup.cfg", "tox.ini",
    ".pre-commit-config.yaml", ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json",
    ".eslintrc.yml", "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs",
    ".prettierrc", ".prettierrc.json", "prettier.config.js", ".golangci.yml", ".golangci.yaml",
    ".rubocop.yml", ".editorconfig", "biome.json", ".stylelintrc", "rustfmt.toml", ".clang-format",
]
LINT_TOOL_WORDS = re.compile(
    r"\b(ruff|flake8|pylint|black|isort|mypy|eslint|prettier|golangci|gofmt|rubocop|"
    r"clippy|rustfmt|biome|stylelint|pre-commit)\b",
    re.IGNORECASE,
)


@dataclass
class Signal:
    rule_id: str
    file: str | None
    line: int | None
    message: str
    confidence: str  # "high" = must be reported or explicitly dismissed by the agent


class _Context:
    """Lazy, size-bounded access to the target repository's tracked files."""

    def __init__(self, tools: RepositoryTools):
        self.tools = tools
        # The full tracked list: list_files() truncates for the LLM, checks must not.
        self.files = tools._tracked_files()
        self.lower = {f.lower(): f for f in self.files}
        self._text: dict[str, str | None] = {}

    def text(self, rel: str) -> str | None:
        if rel not in self._text:
            content = None
            try:
                path = self.tools._resolve_path(rel)
                if path.is_file() and path.stat().st_size <= MAX_SCAN_BYTES:
                    if not self.tools._is_binary(path):
                        content = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                content = None
            self._text[rel] = content
        return self._text[rel]

    def has(self, name: str) -> bool:
        return name.lower() in self.lower

    def match(self, patterns: list[str]) -> list[str]:
        return [f for f in self.files if any(fnmatch.fnmatch(f, p) for p in patterns)]

    def by_name(self, *names: str) -> list[str]:
        wanted = {n.lower() for n in names}
        return [f for f in self.files if PurePosixPath(f).name.lower() in wanted]


def _line_of(text: str, needle: str, start: int = 0) -> int | None:
    idx = text.find(needle, start)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else None


def _is_example_path(rel: str) -> bool:
    parts = rel.lower().split("/")[:-1]
    return any(p in ("docs", "doc", "examples", "example", "samples", "sample", "demo",
                     "demos", "docs_src") for p in parts)


def _is_test_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    return (
        any(p in ("test", "tests", "__tests__", "spec", "testdata", "fixtures") for p in parts)
        or name.startswith(("test_", "fixtures.", "fixture_"))
        or name == "conftest.py"
        or re.search(r"(_test|\.test|\.spec|_spec)\.\w+$", name) is not None
    )


# ---------------------------------------------------------------------------
# Repository hygiene, secret files and local settings
# ---------------------------------------------------------------------------


def _check_hygiene(ctx: _Context, out: list[Signal]) -> None:
    root = [f for f in ctx.files if "/" not in f]
    if not any(f.lower().startswith("readme") for f in root):
        out.append(Signal("HYG-001", None, None, "No README at the repository root.", "high"))

    if not ctx.has(".gitignore"):
        out.append(Signal("HYG-002", None, None, "No .gitignore is tracked.", "medium"))

    junk = [f for f in ctx.match(JUNK_PATTERNS) if not _is_test_path(f)]
    if junk:
        out.append(Signal("HYG-003", junk[0], None,
                          f"{len(junk)} generated/temporary file(s) tracked, e.g. "
                          + ", ".join(junk[:5]), "high"))

    artifacts = ctx.match(ARTIFACT_PATTERNS)
    if artifacts:
        out.append(Signal("HYG-004", artifacts[0], None,
                          f"{len(artifacts)} build artifact(s) tracked, e.g. "
                          + ", ".join(artifacts[:5]), "medium"))

    for rel in ctx.match(SECRET_FILE_PATTERNS):
        if rel.lower().endswith(SAFE_ENV_SUFFIXES):
            continue
        text = ctx.text(rel) or ""
        if rel.endswith((".npmrc", ".pypirc", ".netrc")) and not re.search(
            r"(_authToken|password|token)\s*[=:]", text, re.I
        ):
            continue
        fixture = _is_test_path(rel) or _is_example_path(rel)
        out.append(Signal("SEC-002", rel, None,
                          "Credential/secret file is tracked in git (contents not shown)"
                          + ("; it sits under a test/example path, so check whether it is "
                             "a throwaway fixture." if fixture else "."),
                          "medium" if fixture else "high"))

    for rel in ctx.match(LOCAL_SETTINGS_PATTERNS):
        out.append(Signal("CFG-002", rel, None, "Local/IDE settings file is tracked.", "medium"))

    if ctx.has(".gitignore"):
        ignore = ctx.text(ctx.lower[".gitignore"]) or ""
        env_used = ctx.has(".env.example") or any(
            "dotenv" in (ctx.text(f) or "") for f in ctx.by_name("requirements.txt", "package.json")
        )
        if env_used and not re.search(r"^\s*/?\.env\b", ignore, re.M):
            out.append(Signal("HYG-002", ".gitignore", None,
                              "Project uses .env files but .gitignore does not exclude .env.",
                              "medium"))


# ---------------------------------------------------------------------------
# Hardcoded secrets, machine paths and insecure defaults
# ---------------------------------------------------------------------------


def _check_content(ctx: _Context, out: list[Signal]) -> None:
    path_hits: list[tuple[str, int]] = []
    # Files already reported whole (SEC-002 secret files, CFG-002 local settings) are
    # not scanned line by line: same root cause, so one finding is enough.
    covered = set(ctx.match(SECRET_FILE_PATTERNS)) | set(ctx.match(LOCAL_SETTINGS_PATTERNS))
    for rel in ctx.files:
        if rel in covered and not rel.lower().endswith(SAFE_ENV_SUFFIXES):
            continue
        name = PurePosixPath(rel).name.lower()
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix in DOC_EXTENSIONS or name.endswith(SAFE_ENV_SUFFIXES):
            continue
        if suffix not in TEXT_EXTENSIONS and not name.startswith(("dockerfile", ".env")):
            continue
        text = ctx.text(rel)
        if not text:
            continue
        in_tests = _is_test_path(rel) or _is_example_path(rel)
        in_docstring = False

        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            stripped = line.strip()
            if suffix == ".py":
                quotes = line.count('"""') + line.count("'''")
                was_inside = in_docstring
                if quotes % 2 == 1:
                    in_docstring = not in_docstring
                if was_inside or quotes or stripped.startswith(">>>"):
                    continue  # documentation and doctest examples, not configuration
            if any(p.search(line) for p in ALWAYS_SECRET_PATTERNS):
                out.append(Signal("SEC-001", rel, lineno,
                                  "Known credential format (value redacted).",
                                  "medium" if in_tests else "high"))
                continue
            match = SECRET_NAME.search(line)
            if match and not stripped.startswith(("#", "//")):
                value = match.group("val")
                if not PLACEHOLDER.search(value) and _looks_secret(value):
                    out.append(Signal("SEC-001", rel, lineno,
                                      f"Literal assigned to secret-like name "
                                      f"'{match.group('name')}' (value redacted).",
                                      "medium" if in_tests else "high"))
                    continue
            url = URL_CREDENTIALS.search(line)
            if (
                url
                and not PLACEHOLDER.search(url.group(1))
                and url.group(1).lower() not in COMMON_FAKE_PASSWORDS
                and not EXAMPLE_HOST.search(line[url.end():url.end() + 40])
            ):
                out.append(Signal("SEC-001", rel, lineno,
                                  "Connection URL with embedded password (redacted).",
                                  "medium" if in_tests else "high"))
            if MACHINE_PATH.search(line) and suffix not in (".lock",):
                path_hits.append((rel, lineno, in_tests))
            if suffix in SOURCE_EXTENSIONS or suffix in (".yml", ".yaml", ".toml", ".cfg", ".ini"):
                _insecure_defaults(rel, lineno, line, in_tests, out)

    if path_hits:
        runtime = [h for h in path_hits if not h[2]]
        chosen = runtime or path_hits
        rel, lineno = chosen[0][0], chosen[0][1]
        sample = ", ".join(f"{f}:{n}" for f, n, _ in chosen[:5])
        where = "" if runtime else " (only in tests/docs: may be sample data)"
        out.append(Signal("CFG-001", rel, lineno,
                          f"{len(chosen)} machine-specific absolute path(s){where}: {sample}",
                          "high" if runtime else "medium"))


def _looks_secret(value: str) -> bool:
    """Heuristic for a real credential rather than a word, path or mode string."""
    if " " in value.strip() or len(value) < 8 or "/" in value:
        return False
    if re.fullmatch(r"[a-z]+([-_][a-z]+)*", value) or re.fullmatch(r"[A-Z_]+", value):
        return False  # identifiers and mode strings such as same-origin, READ_ONLY
    classes = sum(
        bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    has_digit_and_letter = bool(re.search(r"\d", value) and re.search(r"[A-Za-z]", value))
    return (has_digit_and_letter and classes >= 2) or (len(value) >= 16 and classes >= 3)


def _insecure_defaults(rel: str, lineno: int, line: str, in_tests: bool, out: list[Signal]):
    if in_tests or line.strip().startswith(("#", "//")):
        return
    if re.search(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|"
                 r"InsecureSkipVerify:\s*true", line):
        out.append(Signal("SEC-008", rel, lineno, "TLS certificate verification disabled.",
                          "medium"))
    elif re.search(r"^\s*DEBUG\s*=\s*True\b", line) and "dev" not in rel.lower():
        out.append(Signal("SEC-008", rel, lineno, "DEBUG enabled in settings.", "medium"))
    elif re.search(r"\.run\([^)]*debug\s*=\s*True", line):
        out.append(Signal("SEC-008", rel, lineno, "Application started with debug=True.",
                          "medium"))
    elif re.search(r"\b(eval|exec)\s*\(\s*(request\.|input\(|sys\.argv|os\.environ)", line):
        out.append(Signal("SEC-006", rel, lineno, "eval/exec of external input.", "high"))


# ---------------------------------------------------------------------------
# GitHub Actions workflows
# ---------------------------------------------------------------------------


def _triggers(doc: dict) -> dict[str, Any]:
    raw = doc.get("on", doc.get(True))  # YAML 1.1 parses a bare `on` key as True
    if isinstance(raw, str):
        return {raw: None}
    if isinstance(raw, list):
        return {str(t): None for t in raw}
    return raw if isinstance(raw, dict) else {}


def _iter_steps(doc: dict):
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        yield job_name, job, None
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                yield job_name, job, step


def _branch_matches(patterns: Any, branch: str) -> bool:
    if not patterns:
        return True
    pats = [patterns] if isinstance(patterns, str) else list(patterns)
    positive = [str(p) for p in pats if not str(p).startswith("!")]
    return not positive or any(fnmatch.fnmatch(branch, p.replace("**", "*")) for p in positive)


def _check_workflows(ctx: _Context, out: list[Signal], facts: dict) -> None:
    workflows = [
        f for f in ctx.files
        if f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml"))
    ]
    facts["workflows"] = workflows
    facts["ci_runs_tests"] = False
    facts["ci_builds"] = False
    facts["ci_lints"] = False
    default_branch = ctx.tools.default_branch()
    validation_triggers_ok = False

    for rel in workflows:
        text = ctx.text(rel) or ""
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            out.append(Signal("CI-002", rel, mark.line + 1 if mark else None,
                              "Workflow YAML does not parse, so it never runs.", "high"))
            continue
        if not isinstance(doc, dict):
            continue
        triggers = _triggers(doc)
        all_text = text
        if TEST_COMMAND.search(all_text):
            facts["ci_runs_tests"] = True
        if BUILD_COMMAND.search(all_text):
            facts["ci_builds"] = True
        if LINT_TOOL_WORDS.search(all_text):
            facts["ci_lints"] = True

        is_validation = bool(TEST_COMMAND.search(all_text) or LINT_TOOL_WORDS.search(all_text))
        if is_validation:
            for event in ("push", "pull_request", "merge_group"):
                if event in triggers:
                    spec = triggers[event] if isinstance(triggers[event], dict) else {}
                    if _branch_matches(spec.get("branches"), default_branch):
                        validation_triggers_ok = True
            if not validation_triggers_ok and triggers:
                branches = []
                for event in ("push", "pull_request"):
                    spec = triggers.get(event)
                    if isinstance(spec, dict) and spec.get("branches"):
                        branches += list(spec["branches"]) if not isinstance(
                            spec["branches"], str) else [spec["branches"]]
                detail = (f"branch filters {branches} never match the default branch "
                          f"'{default_branch}'") if branches else (
                          f"only triggered by {sorted(map(str, triggers))}")
                out.append(Signal("CI-002", rel, _line_of(text, "on:") or 1,
                                  f"Validation workflow cannot guard the default branch: "
                                  f"{detail}.", "high" if branches else "medium"))

        prt = "pull_request_target" in triggers or "workflow_run" in triggers
        perms_top = doc.get("permissions")
        if perms_top == "write-all":
            out.append(Signal("SEC-003", rel, _line_of(text, "write-all"),
                              "Workflow-level permissions: write-all.", "high"))
        elif isinstance(perms_top, dict) and ("pull_request" in triggers or prt):
            writes = sorted(k for k, v in perms_top.items() if v == "write")
            if writes:
                out.append(Signal("SEC-003", rel, _line_of(text, "permissions"),
                                  f"Write scopes {writes} on a PR-triggered workflow.", "medium"))

        for job_name, job, step in _iter_steps(doc):
            if step is None:
                if job.get("permissions") == "write-all":
                    out.append(Signal("SEC-003", rel, _line_of(text, "write-all"),
                                      f"Job '{job_name}' has permissions: write-all.", "high"))
                if str(job.get("if", "")).strip() in ("false", "${{ false }}"):
                    out.append(Signal("CI-003", rel, _line_of(text, f"{job_name}:"),
                                      f"Job '{job_name}' is disabled with if: false.", "high"))
                if job.get("continue-on-error") is True and CHECK_WORDS.search(
                    json.dumps(job.get("steps", []))
                ):
                    out.append(Signal("CI-001", rel, _line_of(text, "continue-on-error"),
                                      f"Job '{job_name}' with validation steps has "
                                      "continue-on-error: true (check for a comment saying "
                                      "it is intentionally non-blocking).", "medium"))
                continue

            label = f"{step.get('name', '')} {step.get('run', '')} {step.get('uses', '')}"
            run = str(step.get("run") or "")
            uses = str(step.get("uses") or "")
            anchor = (run.splitlines() or [uses or str(step.get("name", ""))])[0].strip()
            line = _line_of(text, anchor) if anchor else None

            if step.get("continue-on-error") is True and CHECK_WORDS.search(label):
                out.append(Signal("CI-001", rel, line,
                                  f"Validation step '{step.get('name') or anchor}' has "
                                  "continue-on-error: true.", "high"))
            if run:
                for cmd_line in run.splitlines():
                    if re.search(r"\|\|\s*(true|exit 0|:)\s*$", cmd_line) and CHECK_WORDS.search(
                        cmd_line
                    ):
                        out.append(Signal("CI-001", rel, _line_of(text, cmd_line.strip()),
                                          f"Failure of check is suppressed: "
                                          f"'{cmd_line.strip()[:120]}'.", "high"))
                if re.search(r"^\s*set \+e\b", run, re.M) and CHECK_WORDS.search(run):
                    out.append(Signal("CI-001", rel, _line_of(text, "set +e"),
                                      "'set +e' disables failure on a validation step.", "medium"))
                injected = UNTRUSTED_CONTEXT.search(run)
                if injected:
                    out.append(Signal("SEC-005", rel, _line_of(text, injected.group(0)),
                                      f"Untrusted '{injected.group(1)}' interpolated into a "
                                      "run script.", "high"))
                if PIPE_TO_SHELL.search(run):
                    out.append(Signal("SEC-006", rel, _line_of(text, PIPE_TO_SHELL.search(run)
                                                               .group(0)),
                                      "Remote script piped into a shell.", "high"))
                if SECRET_ECHO.search(run):
                    out.append(Signal("SEC-007", rel, _line_of(text, SECRET_ECHO.search(run)
                                                               .group(0)),
                                      "Secret value printed in a run step.", "high"))
                if re.search(r"git push[^\n]*(--force\b|-f\b)", run):
                    out.append(Signal("BLD-002", rel, _line_of(text, "git push"),
                                      "Workflow force-pushes.", "medium"))
            if str(step.get("if", "")).strip() in ("false", "${{ false }}"):
                out.append(Signal("CI-003", rel, line,
                                  f"Step '{step.get('name') or anchor}' disabled with if: false.",
                                  "high"))
            if uses and not uses.startswith(("./", "docker://", "$")):
                ref = uses.split("@", 1)[1] if "@" in uses else ""
                owner = uses.split("/", 1)[0].lower()
                if (not ref or MUTABLE_REF.match(ref)) and owner not in ("actions", "github"):
                    documented = uses.split("@", 1)[0].lower() in BRANCH_INTERFACE_ACTIONS
                    out.append(Signal("CI-004", rel, _line_of(text, uses),
                                      f"Action '{uses}' is pinned to a mutable ref"
                                      + (" (branch refs are this action's documented "
                                         "interface)." if documented else "."),
                                      "medium" if documented else "high"))
            if prt and uses.startswith("actions/checkout"):
                ref = json.dumps(step.get("with") or {})
                if PR_HEAD_CHECKOUT.search(ref):
                    out.append(Signal("SEC-004", rel, line,
                                      "pull_request_target/workflow_run checks out the PR head "
                                      "commit; verify whether it is then built or run.", "high"))
            if AUTO_MERGE.search(label):
                out.append(Signal("COL-001", rel, line,
                                  "Workflow auto-approves or auto-merges pull requests; verify "
                                  "it is restricted and gated on checks.", "medium"))

        if DEPLOY_COMMAND.search(all_text):
            push = triggers.get("push")
            unrestricted = "push" in triggers and not (
                isinstance(push, dict) and (push.get("branches") or push.get("tags"))
            )
            if unrestricted or "pull_request" in triggers:
                out.append(Signal("BLD-002", rel, _line_of(text, "on:") or 1,
                                  "Deploy/publish workflow runs on every push or on pull "
                                  "requests; check branch/tag and approval gating.", "medium"))

    facts["validation_triggers_ok"] = validation_triggers_ok


# ---------------------------------------------------------------------------
# Tests, linting, dependencies and containers
# ---------------------------------------------------------------------------


def _check_tests_and_lint(ctx: _Context, out: list[Signal], facts: dict) -> None:
    sources = [f for f in ctx.files if f.endswith(SOURCE_EXTENSIONS)]
    tests = [f for f in sources if _is_test_path(f)]
    facts["source_files"] = len(sources)
    facts["test_files"] = len(tests)
    if len(sources) >= 3 and not tests:
        out.append(Signal("TST-001", None, None,
                          f"{len(sources)} source files but no test files.", "high"))
    if tests and facts.get("workflows") and not facts.get("ci_runs_tests"):
        out.append(Signal("TST-002", facts["workflows"][0], None,
                          "Tests exist but no workflow appears to run them.", "medium"))
    if tests and not facts.get("workflows"):
        out.append(Signal("TST-002", None, None,
                          "Tests exist but there is no CI workflow (checked "
                          ".github/workflows only; other CI systems may exist).", "medium"))
    for rel in tests[:200]:
        text = ctx.text(rel) or ""
        m = re.search(r"^(pytest\.skip\(|pytestmark\s*=\s*pytest\.mark\.skip\b|"
                      r"describe\.skip\(|xdescribe\()", text, re.M)
        if m:
            out.append(Signal("TST-003", rel, _line_of(text, m.group(0)),
                              "Entire test module/suite is skipped.", "medium"))

    configs = {PurePosixPath(f).name.lower() for f in ctx.files}
    has_lint = any(m.lower() in configs for m in LINT_MARKERS) or facts.get("ci_lints")
    for manifest in ctx.by_name("pyproject.toml", "package.json", "Makefile", "setup.cfg"):
        if LINT_TOOL_WORDS.search(ctx.text(manifest) or ""):
            has_lint = True
    if sources and not has_lint:
        out.append(Signal("QUA-001", None, None, "No linter/formatter configuration found.",
                          "medium"))


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$")


def _check_dependencies(ctx: _Context, out: list[Signal]) -> None:
    unpinned: list[tuple[str, int, str]] = []
    pins: dict[str, dict[str, str]] = {}
    for rel in ctx.files:
        name = PurePosixPath(rel).name.lower()
        # *.in files are pip-compile inputs and are meant to be loose.
        if not (name.startswith("requirements") and name.endswith(".txt")):
            continue
        dev_file = re.search(r"(dev|test|doc|lint|ci)", name) is not None
        for lineno, raw in enumerate((ctx.text(rel) or "").splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http", ".", "/")):
                continue
            m = _REQ_LINE.match(line)
            if not m:
                continue
            pkg, spec = m.group(1).lower(), m.group(3).split(";", 1)[0].strip()
            if not spec:
                unpinned.append((rel, lineno, pkg, dev_file))
            elif spec.startswith("=="):
                pins.setdefault(pkg, {})[rel] = spec[2:].strip()

    for rel in ctx.by_name("package.json"):
        if "node_modules/" in rel:
            continue
        text = ctx.text(rel) or ""
        try:
            data = json.loads(text)
        except ValueError:
            continue
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        for pkg, ver in deps.items():
            if str(ver).strip() in ("*", "latest", "", "x"):
                dev = pkg in (data.get("devDependencies") or {})
                unpinned.append((rel, _line_of(text, f'"{pkg}"') or 0, pkg, dev))
        folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        locks = [lf for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                               "npm-shrinkwrap.json", "bun.lockb", "bun.lock")
                 if ctx.has(folder + lf)]
        if data.get("dependencies") and not locks and not data.get("workspaces"):
            out.append(Signal("DEP-002", rel, None,
                              "package.json declares dependencies but no lockfile is "
                              "committed (check whether this is an application or a library).",
                              "medium"))
        if len(locks) > 1:
            out.append(Signal("DEP-003", folder + locks[1], None,
                              f"Competing lockfiles: {', '.join(locks)}.", "high"))

    if unpinned:
        runtime = [u for u in unpinned if not u[3]]
        chosen = runtime or unpinned
        rel, lineno = chosen[0][0], chosen[0][1]
        pkgs = ", ".join(sorted({u[2] for u in chosen})[:8])
        scope = "runtime" if runtime else "development-only"
        out.append(Signal("DEP-001", rel, lineno or None,
                          f"{len(chosen)} {scope} dependency entr(ies) with no version "
                          f"constraint: {pkgs}.", "high" if len(runtime) >= 2 else "medium"))

    for pkg, where in pins.items():
        if len(set(where.values())) > 1:
            first = sorted(where)[0]
            out.append(Signal("DEP-003", first, None,
                              f"'{pkg}' pinned to different versions: "
                              + ", ".join(f"{f}={v}" for f, v in sorted(where.items())), "high"))

    if ctx.has("Pipfile") and not ctx.has("Pipfile.lock"):
        out.append(Signal("DEP-002", "Pipfile", None, "Pipfile without Pipfile.lock.", "medium"))
    if ctx.has("pyproject.toml"):
        text = ctx.text(ctx.lower["pyproject.toml"]) or ""
        if "[tool.poetry" in text and not ctx.has("poetry.lock"):
            out.append(Signal("DEP-002", ctx.lower["pyproject.toml"], None,
                              "Poetry project without poetry.lock.", "medium"))


def _check_dockerfiles(ctx: _Context, out: list[Signal], facts: dict) -> None:
    dockerfiles = [f for f in ctx.files if PurePosixPath(f).name.lower().startswith("dockerfile")
                   or f.lower().endswith(".dockerfile")]
    facts["dockerfiles"] = dockerfiles
    for rel in dockerfiles:
        text = ctx.text(rel) or ""
        stages: set[str] = set()
        froms = []
        has_user = False
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            upper = line.upper()
            if upper.startswith("FROM "):
                parts = line.split()
                image = next((p for p in parts[1:] if not p.startswith("--")), "")
                if len(parts) >= 4 and parts[-2].upper() == "AS":
                    stages.add(parts[-1].lower())
                froms.append((lineno, image))
            elif upper.startswith("USER ") and line.split()[1] not in ("root", "0"):
                has_user = True
            elif upper.startswith("ADD ") and re.search(r"\bhttps?://", line):
                out.append(Signal("BLD-003", rel, lineno, "ADD fetches a remote URL.", "medium"))
            elif upper.startswith(("ENV ", "ARG ")):
                m = DOCKER_SECRET_ENV.search(line)
                if m and not PLACEHOLDER.search(m.group(2)) and not m.group(2).startswith("$"):
                    out.append(Signal("SEC-001", rel, lineno,
                                      f"Secret-like value baked into image via {upper[:3]} "
                                      f"{m.group(1)} (redacted).", "high"))
            if PIPE_TO_SHELL.search(line):
                out.append(Signal("SEC-006", rel, lineno, "Remote script piped into a shell.",
                                  "medium"))
        for lineno, image in froms:
            name = image.lower()
            if name in stages or name == "scratch" or "@sha256:" in name or "$" in name:
                continue
            tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else ""
            if not tag or tag == "latest":
                out.append(Signal("BLD-003", rel, lineno,
                                  f"Base image '{image}' is unpinned ({tag or 'no tag'}).",
                                  "high"))
        if froms and not has_user:
            out.append(Signal("BLD-003", rel, None,
                              "No non-root USER; container runs as root (relevant for "
                              "long-running services).", "medium"))
    if dockerfiles and facts.get("workflows") and not facts.get("ci_builds"):
        out.append(Signal("BLD-001", dockerfiles[0], None,
                          "Dockerfile present but no workflow builds it.", "medium"))


# ---------------------------------------------------------------------------
# Optional external scanners
# ---------------------------------------------------------------------------


def _external(ctx: _Context) -> list[str]:
    notes = []
    repo = str(ctx.tools.repo_dir)
    if shutil.which("actionlint") and any(f.startswith(".github/workflows/") for f in ctx.files):
        try:
            res = subprocess.run(["actionlint", "-no-color", "-oneline"], cwd=repo,
                                 capture_output=True, text=True, timeout=60, check=False)
            lines = [redact(x) for x in res.stdout.splitlines()[:15]]
            notes.append("actionlint: " + ("no issues" if not lines else "; ".join(lines)))
        except (OSError, subprocess.TimeoutExpired):
            notes.append("actionlint: unavailable (failed or timed out)")
    if shutil.which("gitleaks"):
        try:
            res = subprocess.run(
                ["gitleaks", "detect", "--no-git", "--redact", "--no-banner", "--source", repo,
                 "--report-format", "json", "--report-path", "/dev/stdout"],
                capture_output=True, text=True, timeout=90, check=False,
            )
            findings = json.loads(res.stdout or "[]")
            locs = [f"{f.get('File', '').replace(repo + '/', '')}:{f.get('StartLine')} "
                    f"({f.get('RuleID')})" for f in findings[:15]]
            notes.append("gitleaks: " + ("no leaks" if not locs else "; ".join(locs)))
        except (OSError, subprocess.TimeoutExpired, ValueError):
            notes.append("gitleaks: unavailable (failed or timed out)")
    return notes


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_CONFIDENCE_ORDER = {"high": 0, "medium": 1}


def run_all(tools: RepositoryTools) -> dict[str, Any]:
    ctx = _Context(tools)
    signals: list[Signal] = []
    facts: dict[str, Any] = {}
    for check in (_check_hygiene, _check_content):
        check(ctx, signals)
    _check_workflows(ctx, signals, facts)
    _check_tests_and_lint(ctx, signals, facts)
    _check_dependencies(ctx, signals)
    _check_dockerfiles(ctx, signals, facts)

    unique, seen = [], set()
    for s in sorted(signals, key=lambda s: (_CONFIDENCE_ORDER.get(s.confidence, 2), s.rule_id)):
        key = (s.rule_id, s.file, s.line)
        if key not in seen:
            seen.add(key)
            unique.append(s)

    stack = sorted({
        label for label, present in {
            "python": any(f.endswith(".py") for f in ctx.files),
            "node": bool(ctx.by_name("package.json")),
            "go": ctx.has("go.mod"),
            "rust": ctx.has("Cargo.toml"),
            "java": bool(ctx.by_name("pom.xml", "build.gradle", "build.gradle.kts")),
            "docker": bool(facts.get("dockerfiles")),
            "github_actions": bool(facts.get("workflows")),
            "terraform": any(f.endswith(".tf") for f in ctx.files),
        }.items() if present
    })
    return {
        "stack": stack,
        "facts": {k: v for k, v in facts.items() if k not in ("dockerfiles",)},
        "signals": [asdict(s) for s in unique[:MAX_SIGNALS]],
        "truncated_signals": max(0, len(unique) - MAX_SIGNALS),
        "external_tools": _external(ctx),
        "note": (
            "Signals are leads, not findings. Verify each by reading the file. Report "
            "confirmed ones; list high-confidence signals you reject in dismissed_signals "
            "with a reason."
        ),
    }
