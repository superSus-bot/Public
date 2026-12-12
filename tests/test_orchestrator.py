import hashlib
from pathlib import Path

import pytest

from scan_core.adapters.notebook import adapter as notebook_adapter
from scan_core.services.orchestrator import analyze_file, detect_adapter

ROOT = Path(__file__).resolve().parents[1]
NOTEBOOKS = ROOT / "data" / "corpus" / "notebook"
LEAK = NOTEBOOKS / "leak_env.ipynb"
SAFE = NOTEBOOKS / "safe_simple.ipynb"


def test_detect_adapter_notebook():
    assert detect_adapter(LEAK) is notebook_adapter


def test_detect_adapter_unknown_file():
    with pytest.raises(RuntimeError, match="Неизвестный тип файла"):
        detect_adapter(ROOT / "data" / "corpus" / "py" / "leak_simple.py")


def test_analyze_file_leak_env():
    report = analyze_file(LEAK)

    assert report.score.value > 0
    assert report.findings
    assert any(item.rule_id == "flow:NET_EXFIL" for item in report.findings)
    assert report.artifact_ids == ["nb:leak_env.ipynb"]


def test_analyze_file_safe_simple():
    report = analyze_file(SAFE)

    assert report.score.value == 0
    assert report.findings == []


def test_findings_sorted_by_lines():
    leak = analyze_file(LEAK)
    first_line = leak.findings[0].locations[0].line
    last_line = leak.findings[-1].locations[-1].line
    assert first_line < last_line

    report = analyze_file(NOTEBOOKS / "magic_exec.ipynb")
    lines = [item.locations[0].line for item in report.findings]
    assert len(lines) > 1
    assert lines == sorted(lines)


def test_artifact_hash_matches_file(monkeypatch):
    captured: dict[str, str] = {}
    original = notebook_adapter.analyze

    def spy(artifact):
        captured["hash"] = artifact.hash
        return original(artifact)

    monkeypatch.setattr(notebook_adapter, "analyze", spy)
    analyze_file(LEAK)

    expected = hashlib.sha256(LEAK.read_bytes()).hexdigest()
    assert captured["hash"] == expected
