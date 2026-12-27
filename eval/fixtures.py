"""Benchmark fixture repositories with known, injected DevOps defects.

Modelled on the assignment's hidden evaluation: (A) obvious issues, (B) subtler
CI/security/configuration defects and (C) healthy repositories that test false
positives. Each fixture lists its expected findings as (rule_id, file).

Fixtures are generated into a temporary directory at run time instead of being
committed, so fake credentials never live in this repository (they would trip
secret scanners and the auditor's own self-audit). Fake tokens are assembled
from pieces for the same reason.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

FAKE_AWS_KEY = "AKIA" + "ZQ4R7TXW2MPL9HVB"
FAKE_DB_PASSWORD = "Pr0d" + "Passw0rd!77"
FAKE_STRIPE = "sk_live_" + "51HxQ2kLmN8pR4tV6wY9zA3b"


@dataclass
class Fixture:
    name: str
    tier: str  # A obvious, B subtle, C healthy
    files: dict[str, str]
    expected: list[tuple[str, str | None]] = field(default_factory=list)
    branch: str = "main"
    description: str = ""


# ---------------------------------------------------------------------------
# Shared building blocks
# ---------------------------------------------------------------------------

GOOD_GITIGNORE = """__pycache__/
*.pyc
.env
.venv/
dist/
build/
node_modules/
.pytest_cache/
coverage/
"""

GOOD_PY_CI = """name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt -r requirements-dev.txt
      - run: ruff check .
      - run: pytest -q
"""


def _py_app_files() -> dict[str, str]:
    return {
        "src/inventory/__init__.py": "",
        "src/inventory/store.py": (
            "import os\n\n\nclass Store:\n"
            "    def __init__(self, url=None):\n"
            "        self.url = url or os.environ.get(\"INVENTORY_DB_URL\", \"sqlite:///local.db\")\n"
            "        self.items = {}\n\n"
            "    def add(self, name, qty):\n"
            "        if qty < 0:\n"
            "            raise ValueError(\"qty must be positive\")\n"
            "        self.items[name] = self.items.get(name, 0) + qty\n"
            "        return self.items[name]\n"
        ),
        "src/inventory/api.py": (
            "from inventory.store import Store\n\nstore = Store()\n\n\n"
            "def add_item(name: str, qty: int) -> int:\n    return store.add(name, qty)\n"
        ),
    }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _flask_obvious() -> Fixture:
    files = {
        "app.py": (
            "from flask import Flask\nfrom config import settings\n\napp = Flask(__name__)\n\n\n"
            "@app.route('/')\ndef index():\n    return 'ok'\n\n\n"
            "if __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n"
        ),
        "config.py": (
            "settings = {}\n"
            f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"\n'
            'UPLOAD_DIR = "/home/alice/projects/shop/uploads"\n'
        ),
        "worker.py": "import config\n\n\ndef run():\n    return config.UPLOAD_DIR\n",
        "utils.py": "def slug(s):\n    return s.lower().replace(' ', '-')\n",
        "requirements.txt": "flask\nrequests\nboto3\n",
        ".env": f"STRIPE_KEY={FAKE_STRIPE}\n",
        "__pycache__/config.cpython-312.pyc": "compiled\n",
        "__pycache__/utils.cpython-312.pyc": "compiled\n",
    }
    expected = [
        ("SEC-001", "config.py"),
        ("SEC-002", ".env"),
        ("HYG-001", None),
        ("HYG-002", None),
        ("HYG-003", "__pycache__/config.cpython-312.pyc"),
        ("DEP-001", "requirements.txt"),
        ("TST-001", None),
        ("CFG-001", "config.py"),
        ("SEC-008", "app.py"),
        ("QUA-001", None),
    ]
    return Fixture("flask_obvious", "A", files, expected,
                   description="Small Flask app with many obvious problems.")


def _ci_subtle() -> Fixture:
    files = {
        "README.md": "# inventory\n\nInventory service. Run `pytest` to test.\n",
        ".gitignore": GOOD_GITIGNORE,
        "pyproject.toml": (
            "[project]\nname = \"inventory\"\nversion = \"1.2.0\"\n"
            "dependencies = [\"fastapi>=0.110,<1\", \"pydantic>=2,<3\"]\n\n"
            "[tool.ruff]\nline-length = 100\n"
        ),
        "requirements.txt": "fastapi==0.115.0\npydantic==2.9.2\n",
        "requirements-dev.txt": "pytest==8.3.3\nruff==0.6.9\n",
        **_py_app_files(),
        "tests/test_store.py": (
            "from inventory.store import Store\n\n\ndef test_add():\n"
            "    assert Store('sqlite://').add('a', 2) == 2\n"
        ),
        ".github/workflows/ci.yml": """name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - uses: someorg/setup-cache-action@master
      - run: pip install -r requirements.txt -r requirements-dev.txt
      - name: Lint
        run: ruff check .
        continue-on-error: true
      - name: Test
        run: pytest -q || true
""",
        ".github/workflows/pr-preview.yml": """name: PR preview
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: pip install -e . && python -m inventory.api
      - name: Announce
        run: echo "Building preview for ${{ github.event.pull_request.title }}"
""",
        ".github/workflows/release.yml": """name: Release
on:
  push:
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install build twine && python -m build
      - run: twine upload dist/*
        env:
          TWINE_PASSWORD: ${{ secrets.PYPI_TOKEN }}
""",
    }
    expected = [
        ("CI-001", ".github/workflows/ci.yml"),
        ("CI-001", ".github/workflows/ci.yml"),
        ("SEC-003", ".github/workflows/ci.yml"),
        ("CI-004", ".github/workflows/ci.yml"),
        ("SEC-004", ".github/workflows/pr-preview.yml"),
        ("SEC-005", ".github/workflows/pr-preview.yml"),
        ("BLD-002", ".github/workflows/release.yml"),
    ]
    return Fixture("ci_subtle", "B", files, expected,
                   description="Healthy-looking Python service with subtle CI/security defects.")


def _healthy_python() -> Fixture:
    files = {
        "README.md": "# inventory\n\n## Setup\n\n```\npip install -r requirements.txt\n```\n",
        ".gitignore": GOOD_GITIGNORE,
        ".env.example": "INVENTORY_DB_URL=postgres://user:changeme@localhost:5432/inventory\n",
        "pyproject.toml": (
            "[project]\nname = \"inventory\"\nversion = \"2.0.0\"\n"
            "dependencies = [\"fastapi>=0.110,<1\"]\n\n[tool.ruff]\nline-length = 100\n"
        ),
        "requirements.txt": "fastapi==0.115.0\n",
        "requirements-dev.txt": "pytest==8.3.3\nruff==0.6.9\n",
        **_py_app_files(),
        "tests/test_store.py": (
            "import pytest\n\nfrom inventory.store import Store\n\n"
            'TEST_PASSWORD = "test-password"\n\n\n'
            "def test_add():\n    assert Store('sqlite://').add('a', 2) == 2\n\n\n"
            "def test_negative():\n    with pytest.raises(ValueError):\n"
            "        Store('sqlite://').add('a', -1)\n"
        ),
        "CONTRIBUTING.md": "Open a PR; CI must pass.\n",
        ".github/workflows/ci.yml": GOOD_PY_CI,
        ".github/workflows/release.yml": """name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: pypi
    steps:
      - uses: actions/checkout@v4
      - run: pip install build && python -m build
      - uses: pypa/gh-action-pypi-publish@release/v1
""",
    }
    return Fixture("healthy_python", "C", files, [],
                   description="Well-maintained Python service; should produce no findings.")


def _node_docker() -> Fixture:
    pkg = {
        "name": "orders-api",
        "version": "1.0.0",
        "scripts": {"start": "node src/server.js", "test": "jest", "lint": "eslint ."},
        "dependencies": {"express": "*", "lodash": "latest", "pg": "^8.11.0"},
        "devDependencies": {"jest": "^29.7.0", "eslint": "^9.0.0"},
    }
    files = {
        "README.md": "# orders-api\n\nOrders service.\n",
        ".gitignore": "node_modules/\n",
        "package.json": json.dumps(pkg, indent=2) + "\n",
        "eslint.config.js": "export default [];\n",
        "src/server.js": (
            "const express = require('express');\nconst app = express();\n"
            "app.get('/health', (req, res) => res.send('ok'));\n"
            "app.listen(process.env.PORT || 3000);\n"
        ),
        "src/orders.js": (
            "module.exports = { total: (items) => items.reduce((a, b) => a + b, 0) };\n"
        ),
        "src/db.js": "const { Pool } = require('pg');\nmodule.exports = new Pool();\n",
        "test/orders.test.js": (
            "const { total } = require('../src/orders');\n"
            "test('total', () => expect(total([1, 2])).toBe(3));\n"
        ),
        "Dockerfile": (
            "FROM node:latest\nWORKDIR /app\nCOPY . .\n"
            "RUN curl -fsSL https://example.com/install-tools.sh | bash\n"
            "RUN npm install\nCMD [\"node\", \"src/server.js\"]\n"
        ),
        ".vscode/settings.json": json.dumps(
            {"eslint.nodePath": "/Users/bob/.nvm/versions/node/v20/lib/node_modules"}, indent=2
        ) + "\n",
        ".github/workflows/ci.yml": """name: CI
on:
  push:
    branches: [master]
  pull_request:
    branches: [master]
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npm install
      - run: npx eslint .
      - run: docker build -t orders-api .
""",
    }
    expected = [
        ("DEP-001", "package.json"),
        ("DEP-002", "package.json"),
        ("BLD-003", "Dockerfile"),
        ("BLD-003", "Dockerfile"),
        ("SEC-006", "Dockerfile"),
        ("TST-002", ".github/workflows/ci.yml"),
        ("CI-002", ".github/workflows/ci.yml"),
        ("CFG-002", ".vscode/settings.json"),
    ]
    return Fixture("node_docker", "B", files, expected,
                   description="Node API with dependency, container and CI-trigger defects.")


def _healthy_node() -> Fixture:
    pkg = {
        "name": "billing",
        "version": "3.1.0",
        "scripts": {"test": "vitest run", "lint": "eslint ."},
        "dependencies": {"express": "^4.19.2"},
        "devDependencies": {"vitest": "^2.1.0", "eslint": "^9.0.0"},
    }
    lock = {"name": "billing", "lockfileVersion": 3, "packages": {}}
    files = {
        "README.md": "# billing\n\n`npm ci && npm test`\n",
        ".gitignore": "node_modules/\ncoverage/\n.env\n",
        "package.json": json.dumps(pkg, indent=2) + "\n",
        "package-lock.json": json.dumps(lock, indent=2) + "\n",
        "eslint.config.js": "export default [];\n",
        "src/app.js": "import express from 'express';\nexport const app = express();\n",
        "src/invoice.js": "export const vat = (n) => Math.round(n * 0.2 * 100) / 100;\n",
        "src/index.js": "import { app } from './app.js';\napp.listen(process.env.PORT ?? 8080);\n",
        "src/invoice.test.js": (
            "import { expect, test } from 'vitest';\nimport { vat } from './invoice.js';\n"
            "test('vat', () => expect(vat(10)).toBe(2));\n"
        ),
        "Dockerfile": (
            "FROM node:20.17-alpine AS build\nWORKDIR /app\nCOPY package*.json ./\n"
            "RUN npm ci\nCOPY . .\n\nFROM node:20.17-alpine\nWORKDIR /app\n"
            "COPY --from=build /app .\nUSER node\nCMD [\"node\", \"src/index.js\"]\n"
        ),
        ".github/workflows/ci.yml": """name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
          cache: npm
      - run: npm ci
      - run: npx eslint .
      - run: npm test
      - run: docker build -t billing .
""",
    }
    return Fixture("healthy_node", "C", files, [],
                   description="Clean Node service with lockfile, tests, CI and pinned image.")


def _config_mixed() -> Fixture:
    files = {
        "README.md": "# reports\n\nNightly reporting job.\n",
        ".gitignore": "__pycache__/\n*.pyc\n",
        ".env.example": "REPORTS_BUCKET=\n",
        "requirements.txt": "requests==2.32.3\npandas==2.2.3\npython-dotenv==1.0.1\n",
        "requirements-prod.txt": "requests==2.28.0\npandas==2.2.3\n",
        "ruff.toml": "line-length = 100\n",
        "reports/__init__.py": "",
        "reports/settings.py": (
            "import os\n\n"
            f'DATABASE_URL = "postgresql://reporter:{FAKE_DB_PASSWORD}@prod-db.internal:5432/reports"\n'
            'EXPORT_DIR = "C:\\\\Users\\\\dev01\\\\Documents\\\\exports"\n'
            'BUCKET = os.environ.get("REPORTS_BUCKET", "")\n'
        ),
        "reports/client.py": (
            "import requests\n\n\ndef fetch(url):\n"
            "    return requests.get(url, verify=False, timeout=10).json()\n"
        ),
        "reports/job.py": (
            "from reports import client, settings\n\n\ndef run():\n"
            "    return client.fetch(settings.BUCKET)\n"
        ),
        "tests/test_job.py": (
            "import pytest\n\npytestmark = pytest.mark.skip(reason='broken')\n\n\n"
            "def test_run():\n    assert False\n"
        ),
        "dist/reports-0.3.0-py3-none-any.whl": "binary\n",
        ".github/workflows/ci.yml": GOOD_PY_CI.replace(
            "pip install -r requirements.txt -r requirements-dev.txt",
            "pip install -r requirements.txt pytest ruff",
        ),
    }
    expected = [
        ("SEC-001", "reports/settings.py"),
        ("CFG-001", "reports/settings.py"),
        ("SEC-008", "reports/client.py"),
        ("DEP-003", "requirements-prod.txt"),
        ("TST-003", "tests/test_job.py"),
        ("HYG-004", "dist/reports-0.3.0-py3-none-any.whl"),
        ("HYG-002", ".gitignore"),
    ]
    return Fixture("config_mixed", "B", files, expected,
                   description="Reporting job with config, secret and test-suite defects.")


FIXTURES = [_flask_obvious, _ci_subtle, _healthy_python, _node_docker, _healthy_node,
            _config_mixed]


def all_fixtures() -> list[Fixture]:
    return [make() for make in FIXTURES]


def build(fixture: Fixture, root: Path) -> Path:
    """Materialize a fixture as a committed git repository under root."""
    repo = root / fixture.name
    repo.mkdir(parents=True)
    for rel, content in fixture.files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git = ["git", "-C", str(repo), "-c", "user.name=bench", "-c", "user.email=bench@example.com",
           "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", "-b", fixture.branch, str(repo)], check=True)
    subprocess.run([*git, "add", "-A", "-f"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "Initial commit"], check=True)
    return repo
