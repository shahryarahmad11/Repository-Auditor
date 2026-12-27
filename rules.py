"""Catalog of DevOps audit rules.

Every finding in a report maps to one rule here, so a given problem always gets
the same ``rule_id`` across runs and repositories. Each rule states what
evidence is required and which alternatives are acceptable, which is what keeps
the agent from reporting false positives on healthy repositories.
"""

from __future__ import annotations

from dataclasses import dataclass

CATEGORIES = {
    "repository_hygiene": "HYG",
    "dependency_management": "DEP",
    "code_quality": "QUA",
    "testing": "TST",
    "ci": "CI",
    "security": "SEC",
    "configuration": "CFG",
    "collaboration": "COL",
    "build_release": "BLD",
}
SEVERITIES = ["critical", "high", "medium", "low"]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    title: str
    evidence: str
    not_a_violation: str = ""
    # Repo-wide rules collapse repeated hits (e.g. many tracked .pyc files) into one finding.
    aggregate: bool = False
    # Rules about a missing thing have no file; any observed listing is enough grounding.
    repo_level: bool = False


_RULES = [
    # ---------------- repository hygiene ----------------
    Rule("HYG-001", "repository_hygiene", "low", "Missing README",
         "No README file (any extension, any case) at the repository root.",
         "README in docs/ only is acceptable if the root links to it.", repo_level=True),
    Rule("HYG-002", "repository_hygiene", "medium", "Missing or inadequate .gitignore",
         "No .gitignore, or one that does not exclude files the project clearly "
         "generates (e.g. .env, __pycache__, node_modules, build output).",
         "A global/global-style ignore is not visible; only flag what is tracked or "
         "obviously produced by the project's own tooling.", repo_level=True),
    Rule("HYG-003", "repository_hygiene", "low", "Generated or temporary files are tracked",
         "Tracked compiled/cache/OS/editor/log files: *.pyc, __pycache__/, node_modules/, "
         ".DS_Store, Thumbs.db, *.log, *.tmp, .pytest_cache/, coverage output.",
         "Intentional fixtures under tests/ or vendored dependencies with a stated reason.",
         aggregate=True),
    Rule("HYG-004", "repository_hygiene", "low", "Build artifacts or large binaries tracked",
         "Tracked dist/, build/, *.egg-info, *.whl, *.jar, *.exe, *.zip or similar outputs.",
         "Release assets intentionally committed and documented; small test fixtures.",
         aggregate=True),
    # ---------------- dependency management ----------------
    Rule("DEP-001", "dependency_management", "medium", "Unpinned or unbounded dependencies",
         "Application dependencies with no version constraint at all (bare names, '*', "
         "'latest') in requirements files or package.json.",
         "Libraries using compatible ranges (>=, ~=, ^) in pyproject/package.json; "
         "a lockfile that pins the resolved versions.", aggregate=True),
    Rule("DEP-002", "dependency_management", "medium", "Missing lockfile",
         "An application whose package manager expects a committed lockfile has none "
         "(package.json with dependencies but no package-lock/yarn.lock/pnpm-lock; "
         "Pipfile without Pipfile.lock; poetry project without poetry.lock).",
         "Libraries (not applications) commonly omit lockfiles; fully pinned "
         "requirements.txt is an acceptable Python alternative.", repo_level=True),
    Rule("DEP-003", "dependency_management", "medium", "Inconsistent dependency specifications",
         "Conflicting manifests: the same package pinned to different versions in two "
         "files, several competing lockfiles (npm + yarn), or imports of packages that "
         "no manifest declares.",
         "requirements-dev.txt adding tools on top of runtime requirements."),
    # ---------------- code quality ----------------
    Rule("QUA-001", "code_quality", "low", "No linting or formatting configured",
         "No linter/formatter configuration anywhere (ruff, flake8, pylint, black, "
         "eslint, prettier, golangci, pre-commit, editorconfig, CI lint step).",
         "Any one of these tools in any config file or CI step is enough.", repo_level=True),
    Rule("QUA-002", "code_quality", "high", "Code does not parse or lint gate fails",
         "Syntax errors or errors reported by the project's own linter/run_ruff "
         "(undefined names, invalid syntax).",
         "Style-only warnings are not a violation on their own."),
    Rule("QUA-003", "code_quality", "low", "Obvious maintainability problem",
         "Concrete, located problems: bare except that swallows errors, wildcard "
         "imports, very large duplicated blocks, debugging leftovers (pdb/breakpoint).",
         "Subjective style preferences; do not report without a file and line."),
    # ---------------- testing ----------------
    Rule("TST-001", "testing", "high", "No automated tests",
         "No test files or test directories for any language in the repository.",
         "Docs-only, config-only or tiny script repositories where tests are not relevant.",
         repo_level=True),
    Rule("TST-002", "testing", "high", "Tests are not executed in CI",
         "Tests exist and CI workflows exist, but no workflow step runs them.",
         "A Makefile/tox/nox/npm script target that CI calls counts as running tests."),
    Rule("TST-003", "testing", "high", "Tests are broken, disabled or skipped",
         "Tests that cannot pass as written, test suites skipped wholesale "
         "(pytest.skip at module level, it.skip on everything), or assertions removed.",
         "Individual skips with a documented reason (platform-specific, flaky ticket)."),
    # ---------------- CI ----------------
    Rule("CI-001", "ci", "high", "Ineffective CI quality gate",
         "A test/lint/build step whose failure cannot fail the job: continue-on-error: "
         "true, '|| true', '|| exit 0', 'set +e' around the check.",
         "continue-on-error on genuinely optional steps (cache warmup, notifications, "
         "experimental matrix entries)."),
    Rule("CI-002", "ci", "high", "Incorrect workflow triggers",
         "Main validation workflow cannot run for the changes it should guard: wrong or "
         "misspelled branch names, only workflow_dispatch, or paths filters that exclude "
         "the source.",
         "Separate scheduled/manual workflows in addition to a working PR/push workflow."),
    Rule("CI-003", "ci", "high", "Validation step skipped or disabled",
         "A validation job or step disabled with if: false, an always-false condition, "
         "or commented out.",
         ""),
    Rule("CI-004", "ci", "medium", "Third-party action pinned to a mutable branch",
         "uses: owner/action@main|master|<branch> or no ref at all for a non-GitHub-owned action.",
         "Version tags (@v4) are acceptable; full commit SHAs are best. Local actions (./) "
         "and docker:// digests are fine.", aggregate=True),
    # ---------------- security ----------------
    Rule("SEC-001", "security", "critical", "Hardcoded credential",
         "A real-looking secret (API key, token, password, connection string with "
         "password) assigned in tracked source or config.",
         "Placeholders (changeme, your_key_here, xxx, <token>), test fixtures that are "
         "clearly fake, values read from the environment or a secret store."),
    Rule("SEC-002", "security", "critical", "Secret or credential file committed",
         "A tracked .env, private key (*.pem, id_rsa, *.key), credentials.json, "
         ".npmrc/.pypirc with tokens, or similar.",
         ".env.example / .env.sample / .env.template containing only placeholders."),
    Rule("SEC-003", "security", "high", "Overly broad workflow permissions",
         "permissions: write-all, or write scopes granted to jobs that only read "
         "(especially on pull_request triggers).",
         "A missing permissions block is not proof of a defect (org defaults may be "
         "read-only); write scopes for release/deploy jobs that need them."),
    Rule("SEC-004", "security", "critical", "pull_request_target runs untrusted code",
         "pull_request_target (or workflow_run) workflow that checks out the PR head "
         "(github.event.pull_request.head.sha/ref) and builds, installs or runs it.",
         "pull_request_target that only labels/comments without checking out PR code."),
    Rule("SEC-005", "security", "high", "Workflow script injection",
         "Untrusted event fields (issue/PR title or body, comment body, head_ref, "
         "commit message) interpolated with ${{ }} directly inside a run: script.",
         "Passing the value through an env: variable and quoting it in the script."),
    Rule("SEC-006", "security", "high", "Remote code piped into a shell or unsafe eval",
         "curl/wget output piped to sh/bash in CI or Dockerfiles without verification, "
         "or eval/exec of external input in source.",
         "Official installers verified by checksum/signature."),
    Rule("SEC-007", "security", "high", "Secrets exposed in logs",
         "Workflow or code printing secrets (echo ${{ secrets.X }}, printing tokens, "
         "set -x around secret use).",
         ""),
    Rule("SEC-008", "security", "medium", "Insecure configuration default",
         "Debug mode enabled for production, TLS verification disabled (verify=False), "
         "binding admin services to 0.0.0.0 with default credentials, permissive CORS '*' "
         "on authenticated APIs.",
         "Debug flags limited to local/dev configuration files."),
    # ---------------- configuration ----------------
    Rule("CFG-001", "configuration", "medium", "Machine-specific absolute path",
         "Hardcoded user/machine paths (/home/<user>/, /Users/<user>/, C:\\Users\\<user>\\) "
         "in code or config used at runtime or in CI.",
         "Paths inside documentation examples or standard system paths (/usr/bin, /tmp).",
         aggregate=True),
    Rule("CFG-002", "configuration", "low", "Committed local or IDE settings",
         "Tracked personal settings: .vscode/settings.json with local paths/interpreters, "
         ".idea/ workspace files, local.settings.json, *.local config.",
         "Shared, intentional workspace config (recommended extensions, launch configs)."),
    Rule("CFG-003", "configuration", "medium", "Poor environment separation",
         "Environment-specific values (hosts, DB URLs, prod flags) hardcoded with no "
         "environment-variable or per-environment override; env vars used by the code "
         "but no .env.example or documentation of them.",
         "Twelve-factor style config via environment variables or settings files per env."),
    # ---------------- collaboration ----------------
    Rule("COL-001", "collaboration", "high", "Unsafe pull-request automation",
         "Workflows that auto-approve or auto-merge PRs without checks, or grant bots "
         "write access on untrusted PR events.",
         "Dependabot auto-merge restricted to patch updates and gated on CI."),
    Rule("COL-002", "collaboration", "low", "Missing review or contribution guidance",
         "Multi-contributor projects that accept outside PRs but have no CONTRIBUTING, "
         "PR template or CODEOWNERS. Only when clearly relevant.",
         "Personal or single-maintainer projects; never infer branch protection.",
         repo_level=True),
    # ---------------- build and release ----------------
    Rule("BLD-001", "build_release", "medium", "No build validation",
         "A buildable artifact (Dockerfile, package, compiled app) that no CI workflow "
         "ever builds.",
         "Projects with no build step (pure scripts) or builds done by a release workflow."),
    Rule("BLD-002", "build_release", "high", "Risky release or deployment automation",
         "Deploy/publish on every push to any branch, deploys that skip tests, force "
         "pushes, or production deploys without an environment/approval gate.",
         "Deploys gated on main + passing tests, or on tags."),
    Rule("BLD-003", "build_release", "medium", "Non-reproducible or unsafe container build",
         "Base image with :latest or no tag, ADD from remote URLs, or the container "
         "running as root with no USER for a long-running service.",
         "Digest-pinned bases; build-stage images in multi-stage builds."),
]

RULES: dict[str, Rule] = {rule.rule_id: rule for rule in _RULES}


def other_rule_id(category: str) -> str:
    """Fallback ID for a valid category whose issue fits no catalog rule."""
    return f"{CATEGORIES[category]}-099"


def catalog_for_prompt() -> str:
    """Compact rendering of the catalog for the system prompt."""
    lines = []
    for rule in _RULES:
        line = f"{rule.rule_id} [{rule.category}, default {rule.severity}] {rule.title}. "
        line += f"Evidence: {rule.evidence}"
        if rule.not_a_violation:
            line += f" NOT a violation: {rule.not_a_violation}"
        lines.append(line)
    return "\n".join(lines)
