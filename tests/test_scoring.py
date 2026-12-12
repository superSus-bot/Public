from scan_core.core.contracts import EvidencePath, Finding, Location
from scan_core.core.scoring.score import score_findings

WEIGHTS = {"high": 30, "medium": 12, "low": 3}


def _finding(severity: str, rule_id: str = "flow:NET_EXFIL", number: int = 0) -> Finding:
    location = Location(file="demo.ipynb", line=number + 1, col=0)
    return Finding(
        id=f"f-{number}",
        rule_id=rule_id,
        severity=severity,
        confidence=0.9,
        paths=[
            EvidencePath(
                nodes=[],
                locations=[location],
                minimal_fragment="x",
            )
        ],
        evidence="x",
        locations=[location],
    )


def test_one_high_gives_30():
    score = score_findings([_finding("high")], WEIGHTS)

    assert score.value == 30.0
    assert "из 1 находки" in score.explanation


def test_plural_one():
    score = score_findings([_finding("high")], WEIGHTS)

    assert "из 1 находки" in score.explanation


def test_plural_two():
    findings = [_finding("high", number=1), _finding("high", number=2)]
    score = score_findings(findings, WEIGHTS)

    assert "из 2 находок" in score.explanation


def test_plural_five():
    findings = [_finding("low", number=index) for index in range(5)]
    score = score_findings(findings, WEIGHTS)

    assert "из 5 находок" in score.explanation


def test_no_findings_gives_zero_and_text():
    score = score_findings([], WEIGHTS)

    assert score.value == 0.0
    assert "Находок нет" in score.explanation


def test_score_is_capped_at_100():
    findings = [_finding("high", number=index) for index in range(5)]
    score = score_findings(findings, WEIGHTS)

    assert score.value == 100.0
