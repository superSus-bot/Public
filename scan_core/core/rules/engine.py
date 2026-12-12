"""Применение правил к находкам."""

from __future__ import annotations

from scan_core.core.capabilities.loader import load_codes
from scan_core.core.contracts import Finding
from scan_core.core.rules.loader import Rule, Rules

RULE_ID_PRIORITY = 0
SOURCE_FLOW_PRIORITY = 1
SINK_FLOW_PRIORITY = 2


def _flow_capability(finding: Finding) -> str:
    """Сток из rule_id вида flow:NET_EXFIL."""
    if finding.rule_id.startswith("flow:"):
        return finding.rule_id.split(":", 1)[1]
    return ""


def _source_info(finding: Finding) -> tuple[str, int]:
    """Ищет первое звено-источник и его capability и строку."""
    for path in finding.paths:
        for node in path.nodes:
            if node.kind != "source":
                continue
            parts = node.id.split(":")
            capability = parts[1] if len(parts) >= 4 and parts[0].startswith("n") else ""
            return capability, node.location.line
    return "", 0


def _sink_line(finding: Finding) -> int:
    """Строка стока из последнего звена или последнего места."""
    for path in finding.paths:
        for node in path.nodes:
            if node.kind == "sink":
                return node.location.line
    if finding.locations:
        return finding.locations[-1].line
    return 0


def _match_priority(
    rule: Rule,
    finding: Finding,
    categories: dict[str, str],
    source_capability: str,
    source_line: int,
    sink_capability: str,
) -> int | None:
    """Возвращает приоритет условия или None, если правило не подходит."""
    when = rule.when
    kind = when.get("kind")

    if kind == "rule_id":
        return RULE_ID_PRIORITY if when.get("rule_id") == finding.rule_id else None

    if kind == "flow":
        if not sink_capability or when.get("sink_capability") != sink_capability:
            return None
        source_category = when.get("source_category")
        if source_category is None:
            return SINK_FLOW_PRIORITY
        if not source_capability and source_line == 0:
            return None
        category = categories.get(source_capability)
        # Старые находки без действия источника не отсекаем по категории.
        if category is None or category == source_category:
            return SOURCE_FLOW_PRIORITY
        return None

    return None


def _select_rule(
    finding: Finding,
    rules: Rules,
    categories: dict[str, str],
    source_capability: str,
    source_line: int,
    sink_capability: str,
) -> Rule | None:
    """Первое подходящее правило: rule_id, затем flow с источником, затем сток."""
    best: Rule | None = None
    best_priority = SINK_FLOW_PRIORITY + 1
    for rule in rules.rules:
        priority = _match_priority(
            rule,
            finding,
            categories,
            source_capability,
            source_line,
            sink_capability,
        )
        if priority is not None and priority < best_priority:
            best = rule
            best_priority = priority
    return best


def _render(
    rule: Rule,
    finding: Finding,
    source_capability: str,
    source_line: int,
    sink_capability: str,
    sink_line: int,
) -> str:
    """Подставляет значения в шаблон текста доказательства."""
    values = {
        "source_cap": source_capability or "неизвестный",
        "source_line": source_line,
        "sink_cap": sink_capability,
        "sink_line": sink_line,
        "raw": finding.evidence,
    }
    return rule.text.format(**values)


def apply_rules(findings: list[Finding], rules: Rules) -> tuple[list[Finding], list[str]]:
    """Назначает важность и текст доказательства, собирает флаги неполноты."""
    categories = rules.categories
    if not categories:
        categories = {code: item.category for code, item in load_codes().items()}

    result: list[Finding] = []
    extra_flags: list[str] = []

    for finding in findings:
        sink_capability = _flow_capability(finding)
        source_capability, source_line = _source_info(finding)
        sink_line = _sink_line(finding)

        rule = _select_rule(
            finding,
            rules,
            categories,
            source_capability,
            source_line,
            sink_capability,
        )
        if rule is None:
            result.append(finding)
            continue

        evidence = _render(
            rule,
            finding,
            source_capability,
            source_line,
            sink_capability,
            sink_line,
        )
        result.append(
            finding.model_copy(update={"severity": rule.severity, "evidence": evidence})
        )
        if rule.incomplete:
            flag = f"incomplete:{rule.id}"
            if flag not in extra_flags:
                extra_flags.append(flag)

    return result, extra_flags
