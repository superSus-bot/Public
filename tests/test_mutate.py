from pathlib import Path

import yaml

from bench import mutate
from scan_core.services.orchestrator import analyze_file

ROOT = Path(__file__).resolve().parents[1]


def _generated_examples() -> list[dict]:
    raw = yaml.safe_load(mutate.GENERATED_MANIFEST.read_text(encoding="utf-8"))
    return raw["examples"]


def _names(mutation: str) -> list[dict]:
    suffix = f"__{mutation}"
    return [item for item in _generated_examples() if Path(item["path"]).stem.endswith(suffix)]


def _rules(item: dict) -> set[str]:
    report = analyze_file(ROOT / item["path"])
    return {finding.rule_id for finding in report.findings}


def test_generated_manifest_and_files_exist():
    mutate.generate()

    examples = _generated_examples()

    assert examples
    for item in examples:
        assert (ROOT / item["path"]).exists(), item["path"]
        assert item["label"] in {"safe", "dangerous"}


def test_remove_sink_and_comment_sink_leave_no_flow():
    mutate.generate()

    for mutation in ("remove_sink", "comment_sink"):
        items = _names(mutation)
        assert items, mutation
        for item in items:
            assert item["expected"] == []
            assert {rule for rule in _rules(item) if rule.startswith("flow:")} == set(), item["path"]


def test_rename_and_base64_keep_the_finding():
    mutate.generate()

    for mutation in ("rename", "base64"):
        items = _names(mutation)
        assert items, mutation
        for item in items:
            expected = set(item["expected"])
            assert expected, item["path"]
            assert expected <= _rules(item), item["path"]


def test_cross_cell_rename_keeps_flow():
    mutate.generate()

    items = [
        item
        for item in _generated_examples()
        if item["path"].endswith("cross_cell__rename.ipynb")
    ]

    assert items
    assert "flow:NET_EXFIL" in _rules(items[0])


def test_generator_is_deterministic():
    mutate.generate()
    first = {
        path.relative_to(ROOT).as_posix(): path.read_bytes()
        for path in sorted(mutate.GENERATED_DIR.rglob("*"))
        if path.is_file()
    }

    mutate.generate()
    second = {
        path.relative_to(ROOT).as_posix(): path.read_bytes()
        for path in sorted(mutate.GENERATED_DIR.rglob("*"))
        if path.is_file()
    }

    assert first == second
