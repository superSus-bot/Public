"""Создаёт каркас проекта. Запустить один раз: python make_skeleton.py"""
from pathlib import Path

ROOT = Path(__file__).parent

DIRS = [
    "scan_core/core/capabilities",
    "scan_core/core/flow",
    "scan_core/frontends/python",
    "scan_core/adapters/notebook",
    "apps/cli",
    "services",
    "infra",
    "data/mappings",
    "data/rules",
    "data/corpus",
    "bench",
    "tests",
]

PYPROJECT = """[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "scan-core"
version = "0.1.0"
description = "Local pre-install check of small programs"
requires-python = ">=3.11"
dependencies = ["pydantic>=2"]

[project.optional-dependencies]
dev = ["pytest", "ruff"]

[tool.setuptools.packages.find]
where = ["."]
include = ["scan_core*", "apps*", "services*", "infra*"]

[tool.ruff]
line-length = 100
"""

GITIGNORE = """.venv/
__pycache__/
*.pyc
.pytest_cache/
.ruff_cache/
*.egg-info/
build/
dist/
reports/
"""

FILES = {
    "pyproject.toml": PYPROJECT,
    ".gitignore": GITIGNORE,
    "README.md": "# scan-core\n\nLocal pre-install check.\n",
    "scan_core/core/contracts.py": "# Data models (day 1)\n",
    "scan_core/core/capabilities/codes.yaml": "# Capability codes (day 1)\n",
    "tests/test_smoke.py": (
        "def test_smoke():\n"
        "    import scan_core\n"
        "    assert scan_core is not None\n"
    ),
}

for d in DIRS:
    path = ROOT / d
    path.mkdir(parents=True, exist_ok=True)
    parts = path.relative_to(ROOT).parts
    if parts[0] in ("scan_core", "apps", "services", "infra", "tests"):
        cur = ROOT
        for part in parts:
            cur = cur / part
            init = cur / "__init__.py"
            if not init.exists():
                init.write_text("", encoding="utf-8")

for rel, content in FILES.items():
    f = ROOT / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    if not f.exists():
        f.write_text(content, encoding="utf-8")

print("Done: skeleton created.")