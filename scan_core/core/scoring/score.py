"""Оценка риска по находкам и весам важности."""

from __future__ import annotations

from scan_core.core.contracts import Finding, RiskScore

MAX_SCORE = 100.0
SEVERITY_ORDER = ("high", "medium", "low")

SEVERITY_FORMS = {
    "high": ("высокая", "высокие", "высоких"),
    "medium": ("средняя", "средние", "средних"),
    "low": ("низкая", "низкие", "низких"),
}

RISK_NAMES = {
    "NET_EXFIL": "отправка данных в сеть",
    "EXEC": "исполнение системных команд",
    "DYNAMIC_EVAL": "динамическое исполнение кода",
    "READ_ENV": "чтение переменных окружения",
    "READ_FS": "чтение файлов",
    "READ_COOKIE": "чтение cookie браузера",
    "READ_CLIPBOARD": "чтение буфера обмена",
    "KEYLOG": "перехват нажатий клавиш",
    "PAGE_MUTATE": "изменение страницы",
    "SPAWN_TAB": "открытие вкладок",
    "PERSIST": "закрепление в системе",
    "magic:exec": "выполнение команд оболочки",
    "output:read_env": "секрет в выводе",
    "output:xss": "опасный HTML в выводе",
    "markdown_script": "скрипт в markdown",
}


def plural(n: int, one: str, few: str, many: str) -> str:
    """Выбирает форму слова по числу."""
    if n % 10 == 1 and n % 100 != 11:
        return one
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return few
    return many


def _risk_code(finding: Finding) -> str:
    """Короткий код риска для перечисления."""
    if finding.rule_id.startswith("flow:"):
        return finding.rule_id.split(":", 1)[1]
    return finding.rule_id


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {
        severity: sum(1 for item in findings if item.severity == severity)
        for severity in SEVERITY_ORDER
    }


def _counts_text(counts: dict[str, int]) -> str:
    parts: list[str] = []
    for severity in SEVERITY_ORDER:
        count = counts.get(severity, 0)
        if count:
            forms = SEVERITY_FORMS[severity]
            parts.append(f"{count} {plural(count, *forms)}")
    return ", ".join(parts)


def _risks_text(findings: list[Finding], weights: dict[str, float]) -> str:
    weights_by_code: dict[str, float] = {}
    for finding in findings:
        code = _risk_code(finding)
        weight = float(weights.get(finding.severity, 0))
        if weight > weights_by_code.get(code, -1.0):
            weights_by_code[code] = weight

    codes = sorted(weights_by_code, key=lambda code: (-weights_by_code[code], code))
    names = [RISK_NAMES.get(code, code) for code in codes]
    if not names:
        return ""
    if len(names) == 1:
        return f"Основной риск: {names[0]}."
    return "Основные риски: " + ", ".join(names) + "."


def score_findings(findings: list[Finding], weights: dict[str, float]) -> RiskScore:
    """Считает оценку риска с детерминированным объяснением."""
    counts = _severity_counts(findings)
    value = min(MAX_SCORE, sum(float(weights.get(item.severity, 0)) for item in findings))

    if not findings:
        explanation = "Находок нет — оценка 0."
    else:
        total = len(findings)
        word = plural(total, "находки", "находок", "находок")
        risks = _risks_text(findings, weights)
        explanation = f"Оценка построена из {total} {word}: {_counts_text(counts)}. {risks}"

    components = {
        "findings_count": float(len(findings)),
        "high": float(counts.get("high", 0)),
        "medium": float(counts.get("medium", 0)),
        "low": float(counts.get("low", 0)),
    }
    return RiskScore(
        value=value,
        calibrated_prob=value / MAX_SCORE,
        components=components,
        explanation=explanation,
    )
