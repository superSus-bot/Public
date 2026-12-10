from pathlib import Path

import pytest
from pydantic import ValidationError

from scan_core.core.capabilities.loader import load_codes
from scan_core.core.contracts import (
    EvidencePath,
    Finding,
    FlowEdge,
    Location,
    RiskScore,
)


def _finding() -> Finding:
    loc = Location(file="demo.py", line=3, col=5)
    return Finding(
        id="f1",
        rule_id="RULE_1",
        severity="high",
        confidence=0.8,
        paths=[
            EvidencePath(
                nodes=[],
                locations=[loc],
                minimal_fragment="x = 1",
                reproducer_hash="abc",
            )
        ],
        evidence="текст доказательства",
        locations=[loc],
    )


def _write_codes(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "codes.yaml"
    path.write_text(body, encoding="utf-8")
    return path


HEADER = """
schema_version: "1.0"
categories:
  - чтение
  - отправка
capabilities:
"""


def test_location_rejects_line_zero():
    with pytest.raises(ValidationError):
        Location(line=0, col=0)


def test_location_rejects_negative_col():
    with pytest.raises(ValidationError):
        Location(line=1, col=-1)


def test_flow_edge_rejects_confidence_above_one():
    with pytest.raises(ValidationError):
        FlowEdge(src="a", dst="b", kind="data", confidence=1.5)


def test_finding_rejects_critical_severity():
    with pytest.raises(ValidationError):
        Finding(
            id="f1",
            rule_id="RULE_1",
            severity="critical",
            confidence=0.5,
            paths=[],
            evidence="текст",
            locations=[],
        )


def test_risk_score_rejects_value_above_100():
    with pytest.raises(ValidationError):
        RiskScore(value=150)


def test_finding_json_roundtrip():
    finding = _finding()
    restored = Finding.model_validate_json(finding.model_dump_json())
    assert restored == finding


def test_load_codes_has_eleven_codes():
    codes = load_codes()
    assert len(codes) == 11
    assert "READ_ENV" in codes
    assert codes["READ_ENV"].severity == "high"


def test_load_codes_rejects_duplicate_code(tmp_path):
    path = _write_codes(
        tmp_path,
        HEADER
        + """
  - code: READ_ENV
    category: чтение
    severity: high
    description: Первое описание.
  - code: READ_ENV
    category: чтение
    severity: medium
    description: Второе описание.
""",
    )
    with pytest.raises(ValueError, match="повторяющийся"):
        load_codes(path)


def test_load_codes_rejects_unknown_category(tmp_path):
    path = _write_codes(
        tmp_path,
        HEADER
        + """
  - code: READ_ENV
    category: неизвестно
    severity: high
    description: Чтение переменных окружения.
""",
    )
    with pytest.raises(ValueError, match="категория"):
        load_codes(path)
