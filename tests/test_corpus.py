from pathlib import Path

import yaml

from scan_core.services.orchestrator import analyze_file

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "data" / "corpus" / "manifest.yaml"
KNOWN_RULES = {
    "flow:NET_EXFIL",
    "flow:EXEC",
    "flow:DYNAMIC_EVAL",
    "magic:exec",
    "output:read_env",
    "output:read_fs",
    "output:xss",
    "markdown_script",
}


def _examples() -> list[dict]:
    raw = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    assert raw["schema_version"] == "1.0"
    assert isinstance(raw["examples"], list)
    return raw["examples"]


def test_manifest_is_valid():
    examples = _examples()

    assert 20 <= len(examples) <= 30
    for item in examples:
        assert item["kind"] in {"notebook", "python", "userscript"}
        assert item["label"] in {"safe", "dangerous"}
        assert (ROOT / item["path"]).exists(), item["path"]
        assert set(item["expected"]) <= KNOWN_RULES, item["path"]
        assert isinstance(item.get("note", ""), str)


def test_safe_examples_have_no_findings():
    for item in _examples():
        if item["label"] != "safe" or item["kind"] == "userscript":
            continue
        report = analyze_file(ROOT / item["path"])
        assert report.findings == [], item["path"]


def test_dangerous_examples_match_expected():
    for item in _examples():
        if item["label"] != "dangerous" or item["kind"] == "userscript":
            continue
        report = analyze_file(ROOT / item["path"])
        predicted = {finding.rule_id for finding in report.findings}
        assert predicted == set(item["expected"]), item["path"]
