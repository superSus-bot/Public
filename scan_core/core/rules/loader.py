"""Загрузка правил и весов из YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scan_core.core.capabilities.loader import load_codes

DEFAULT_RULES_PATH = Path(__file__).resolve().parents[3] / "data" / "rules" / "base.yaml"
SEVERITIES = ("high", "medium", "low")


@dataclass
class Rule:
    """Одно правило: условие, важность и шаблон доказательства."""

    id: str
    when: dict[str, str]
    severity: str
    text: str
    incomplete: bool = False


@dataclass
class Rules:
    """Набор правил и веса важности."""

    weights: dict[str, float]
    rules: list[Rule] = field(default_factory=list)
    categories: dict[str, str] = field(default_factory=dict)


def _parse_weights(raw: object, name: str) -> dict[str, float]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{name}: отсутствует блок weights")

    weights: dict[str, float] = {}
    for key, value in raw.items():
        if key not in SEVERITIES:
            raise ValueError(
                f"{name}: неизвестный вес {key!r}; допустимы high, medium, low"
            )
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name}: вес {key!r} должен быть числом")  # noqa: TRY004
        if value <= 0:
            raise ValueError(f"{name}: вес {key!r} должен быть положительным")
        weights[str(key)] = float(value)
    return weights


def _parse_when(
    raw: object,
    where: str,
    codes: dict,
    categories: set[str],
) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: when должен быть словарём")  # noqa: TRY004

    kind = raw.get("kind")
    if kind == "rule_id":
        rule_id = raw.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{where}: пустой rule_id в условии")
        return {"kind": "rule_id", "rule_id": rule_id}

    if kind == "flow":
        sink_capability = raw.get("sink_capability")
        if not isinstance(sink_capability, str) or not sink_capability.strip():
            raise ValueError(f"{where}: пустой sink_capability в условии")
        if sink_capability not in codes:
            raise ValueError(
                f"{where}: capability {sink_capability!r} отсутствует в словаре действий"
            )

        source_category = raw.get("source_category")
        if source_category is None:
            return {"kind": "flow", "sink_capability": sink_capability}
        if not isinstance(source_category, str) or not source_category.strip():
            raise ValueError(f"{where}: пустая source_category в условии")
        if source_category not in categories:
            raise ValueError(
                f"{where}: категория {source_category!r} отсутствует в словаре действий"
            )
        return {
            "kind": "flow",
            "source_category": source_category,
            "sink_capability": sink_capability,
        }

    raise ValueError(f"{where}: неизвестный вид условия {kind!r}")


def load_rules(path: Path | str | None = None) -> Rules:
    """Читает base.yaml и проверяет правила по словарю действий."""
    target = Path(path) if path is not None else DEFAULT_RULES_PATH
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{target.name}: не удалось прочитать файл: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"{target.name}: ошибка разбора YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"{target.name}: ожидался словарь верхнего уровня")  # noqa: TRY004
    if not raw.get("schema_version"):
        raise ValueError(f"{target.name}: отсутствует schema_version")

    name = target.name
    weights = _parse_weights(raw.get("weights"), name)

    codes = load_codes()
    categories = {item.category for item in codes.values()}

    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list):
        raise ValueError(  # noqa: TRY004
            f"{name}: список rules отсутствует или не является списком"
        )

    rules: list[Rule] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_rules, start=1):
        where = f"{name}: rules[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where}: ожидался словарь")  # noqa: TRY004

        rule_id = item.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{where}: пустой id правила")
        if rule_id in seen:
            raise ValueError(f"{where}: повторяющийся id правила {rule_id!r}")
        seen.add(rule_id)

        severity = item.get("severity")
        if severity not in SEVERITIES:
            raise ValueError(f"{where}: severity {severity!r} не из low/medium/high")

        text = item.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"{where}: пустой text правила")

        incomplete = item.get("incomplete", False)
        if not isinstance(incomplete, bool):
            raise ValueError(  # noqa: TRY004
                f"{where}: incomplete должен быть true или false"
            )

        when = _parse_when(item.get("when"), where, codes, categories)
        rules.append(
            Rule(
                id=rule_id,
                when=when,
                severity=severity,
                text=text,
                incomplete=incomplete,
            )
        )

    return Rules(
        weights=weights,
        rules=rules,
        categories={code: item.category for code, item in codes.items()},
    )
