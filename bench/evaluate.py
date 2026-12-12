"""Показатели корпуса: с прослеживанием и без него."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scan_core.services.orchestrator import analyze_file

BASE_MANIFEST = ROOT / "data" / "corpus" / "manifest.yaml"
GENERATED_MANIFEST = ROOT / "data" / "corpus" / "generated" / "manifest.yaml"
RESULTS_PATH = ROOT / "bench" / "results" / "latest.json"
LABELS = ("safe", "dangerous")


@dataclass(frozen=True)
class Example:
    """Один пример корпуса с известной истиной."""

    path: str
    kind: str
    label: str
    expected: frozenset[str]
    note: str = ""
    exclude_base: bool = False

    @property
    def absolute(self) -> Path:
        return ROOT / self.path


def load_manifest(path: Path) -> list[Example]:
    """Читает manifest корпуса и возвращает примеры."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not raw.get("schema_version"):
        raise ValueError(f"{path.name}: нет schema_version")
    items = raw.get("examples")
    if not isinstance(items, list):
        raise ValueError(f"{path.name}: список examples отсутствует")  # noqa: TRY004

    examples: list[Example] = []
    for index, item in enumerate(items, start=1):
        where = f"{path.name}: examples[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where}: ожидался словарь")  # noqa: TRY004
        rule_list = item.get("expected", [])
        if not isinstance(rule_list, list):
            raise ValueError(f"{where}: expected должен быть списком")  # noqa: TRY004
        examples.append(
            Example(
                path=str(item.get("path", "")),
                kind=str(item.get("kind", "")),
                label=str(item.get("label", "")),
                expected=frozenset(str(rule) for rule in rule_list),
                note=str(item.get("note", "")),
                exclude_base=bool(item.get("exclude_base", False)),
            )
        )
    return examples


def load_examples(include_generated: bool = True) -> list[Example]:
    """Читает основной manifest и, если есть, manifest мутаций."""
    examples = load_manifest(BASE_MANIFEST)
    if include_generated and GENERATED_MANIFEST.exists():
        examples.extend(load_manifest(GENERATED_MANIFEST))
    return examples


def compute_metrics(
    pairs: Iterable[tuple[set[str], set[str]]],
) -> dict[str, int | float]:
    """Считает микро-точность, полноту и F1 по парам (найдено, ожидалось)."""
    tp = fp = fn = 0
    for predicted, expected in pairs:
        found = set(predicted)
        wanted = set(expected)
        tp += len(found & wanted)
        fp += len(found - wanted)
        fn += len(wanted - found)

    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def predicted_rules(example: Example, use_flow: bool) -> set[str]:
    """Запускает анализ примера и возвращает множество rule_id."""
    report = analyze_file(example.absolute, use_flow=use_flow)
    return {finding.rule_id for finding in report.findings}


def evaluate_mode(examples: list[Example], use_flow: bool) -> dict:
    """Оценивает один режим: с прослеживанием или без."""
    rows: list[dict] = []
    pairs: list[tuple[set[str], set[str]]] = []

    for example in examples:
        if example.exclude_base:
            continue
        predicted = predicted_rules(example, use_flow)
        expected = set(example.expected)
        pairs.append((predicted, expected))
        rows.append(
            {
                "path": example.path,
                "label": example.label,
                "expected": sorted(expected),
                "predicted": sorted(predicted),
                "tp": len(predicted & expected),
                "fp": len(predicted - expected),
                "fn": len(expected - predicted),
            }
        )

    safe_rows = [row for row in rows if row["label"] == "safe"]
    safe_hits = [row for row in safe_rows if row["predicted"]]
    return {
        "use_flow": use_flow,
        "examples": rows,
        "totals": compute_metrics(pairs),
        "safe": {
            "examples": len(safe_rows),
            "with_findings": len(safe_hits),
            "fp_rate": round(len(safe_hits) / len(safe_rows), 4) if safe_rows else 0.0,
        },
    }


def evaluate_corpus(
    include_generated: bool = True,
    only_no_flow: bool = False,
) -> dict:
    """Считает показатели обоих режимов и собирает словарь для JSON."""
    examples = load_examples(include_generated)
    modes: dict[str, dict] = {}
    if not only_no_flow:
        modes["with_flow"] = evaluate_mode(examples, use_flow=True)
    modes["without_flow"] = evaluate_mode(examples, use_flow=False)
    return {"schema_version": "1.0", "modes": modes}


def save_results(data: dict, output: Path | str | None = None) -> Path:
    """Сохраняет показатели в JSON и возвращает путь."""
    target = Path(output) if output is not None else RESULTS_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    target.write_text(payload + "\n", encoding="utf-8")
    return target


def render_table(data: dict) -> str:
    """Печатает сводную таблицу по режимам."""
    titles = {
        "with_flow": "с прослеживанием",
        "without_flow": "без прослеживания",
    }
    lines = [
        (
            f"{'режим':<18} {'TP':>4} {'FP':>4} {'FN':>4} "
            f"{'точность':>9} {'полнота':>8} {'F1':>7} {'ложные на safe':>16}"
        ),
    ]
    for key, title in titles.items():
        mode = data.get("modes", {}).get(key)
        if mode is None:
            continue
        totals = mode["totals"]
        safe = mode["safe"]
        safe_text = f"{safe['with_findings']}/{safe['examples']}"
        lines.append(
            f"{title:<18} {totals['tp']:>4} {totals['fp']:>4} {totals['fn']:>4} "
            f"{totals['precision']:>9.3f} {totals['recall']:>8.3f} "
            f"{totals['f1']:>7.3f} {safe_text:>16}"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="evaluate",
        description="Показатели корпуса с прослеживанием и без",
    )
    parser.add_argument("--no-flow", action="store_true", help="считать только без прослеживания")
    parser.add_argument("--json", type=Path, help="куда сохранить JSON")
    args = parser.parse_args(argv)

    data = evaluate_corpus(only_no_flow=args.no_flow)
    target = save_results(data, args.json)
    sys.stdout.write(render_table(data))
    try:
        shown = target.relative_to(ROOT)
    except ValueError:
        shown = target
    sys.stdout.write(f"JSON: {shown.as_posix()}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
