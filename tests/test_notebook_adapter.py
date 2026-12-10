import json
from pathlib import Path

from scan_core.adapters.notebook import KIND, analyze, detect, load

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus" / "notebook"


def _write_notebook(path: Path, cells: list[dict]) -> Path:
    notebook = {
        "cells": cells,
        "metadata": {"kernelspec": {"name": "python3"}},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    path.write_text(json.dumps(notebook), encoding="utf-8")
    return path


def test_detect_notebook_file():
    assert detect(CORPUS / "safe_simple.ipynb") is True


def test_detect_python_file_is_false():
    assert detect(ROOT / "data" / "corpus" / "py" / "leak_simple.py") is False


def test_detect_directory_with_notebook():
    assert detect(CORPUS) is True


def test_load_safe_simple():
    artifact = load(CORPUS / "safe_simple.ipynb")

    assert artifact.kind == KIND == "notebook"
    assert artifact.metadata["cells_count"] == 1
    assert artifact.id == "nb:safe_simple.ipynb"


def test_analyze_safe_simple_has_no_findings():
    artifact = load(CORPUS / "safe_simple.ipynb")

    assert analyze(artifact) == []


def test_analyze_leak_env_finds_network_sink():
    artifact = load(CORPUS / "leak_env.ipynb")

    findings = analyze(artifact)
    leak = [item for item in findings if item.rule_id == "flow:NET_EXFIL"]

    assert len(leak) == 1
    assert leak[0].locations[-1].line == 3


def test_analyze_magic_exec_and_output_secret():
    artifact = load(CORPUS / "magic_exec.ipynb")

    rules = {item.rule_id for item in analyze(artifact)}

    assert "magic:exec" in rules
    assert "output:read_env" in rules


def test_output_html_gives_xss_finding(tmp_path):
    path = _write_notebook(
        tmp_path / "xss.ipynb",
        [
            {
                "cell_type": "code",
                "execution_count": None,
                "metadata": {},
                "outputs": [
                    {
                        "output_type": "display_data",
                        "data": {"text/html": ["<script>alert(1)</script>"]},
                    }
                ],
                "source": ["print('x')\n"],
            }
        ],
    )

    rules = {item.rule_id for item in analyze(load(path))}

    assert "output:xss" in rules


def test_markdown_script_finding(tmp_path):
    path = _write_notebook(
        tmp_path / "markdown.ipynb",
        [
            {
                "cell_type": "markdown",
                "metadata": {},
                "source": ["<script>alert(1)</script>\n"],
            }
        ],
    )

    rules = {item.rule_id for item in analyze(load(path))}

    assert "markdown_script" in rules
