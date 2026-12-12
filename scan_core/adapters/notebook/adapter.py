"""Адаптер Jupyter-ноутбуков: ячейки, магии и выводы."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from scan_core.adapters.notebook.magic_patterns import (
    HTML_DANGER_PATTERNS,
    MAGIC_PATTERNS,
    OUTPUT_PATTERNS,
)
from scan_core.core.capabilities.loader import load_codes
from scan_core.core.capabilities.mappings import load_mappings
from scan_core.core.contracts import (
    Artifact,
    CodeUnit,
    EvidencePath,
    Finding,
    FlowNode,
    Location,
    Severity,
)
from scan_core.core.flow.intra import analyze_unit

KIND = "notebook"
MAX_REPAIR_STEPS = 100


def detect(path: Path | str) -> bool:
    """Проверяет, что путь ведёт к ноутбуку или каталогу с ноутбуками."""
    target = Path(path)
    if target.is_dir():
        return any(target.rglob("*.ipynb"))
    return target.suffix.lower() == ".ipynb"


def _read_notebook(path: Path) -> dict:
    """Читает JSON ноутбука и проверяет наличие списка ячеек."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{path.name}: не удалось прочитать файл: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path.name}: ошибка разбора JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"{path.name}: ожидался объект JSON")  # noqa: TRY004
    if not isinstance(raw.get("cells"), list):
        raise ValueError(f"{path.name}: список cells отсутствует")  # noqa: TRY004
    return raw


def load(path: Path | str) -> Artifact:
    """Собирает артефакт ноутбука без исполнения кода."""
    target = Path(path)
    raw = _read_notebook(target)
    meta = raw.get("metadata", {})
    if not isinstance(meta, dict):
        meta = {}
    kernelspec = meta.get("kernelspec", {})
    if not isinstance(kernelspec, dict):
        kernelspec = {}
    language_info = meta.get("language_info", {})
    if not isinstance(language_info, dict):
        language_info = {}

    return Artifact(
        id=f"nb:{target.name}",
        kind=KIND,
        files=[{"path": str(target), "size": target.stat().st_size}],
        metadata={
            "nbformat": raw.get("nbformat"),
            "kernel": kernelspec.get("name") or language_info.get("name") or "",
            "cells_count": len(raw["cells"]),
            "notebook_path": str(target),
        },
    )


def _as_text(value: object) -> str:
    """Приводит строку или список строк из JSON к одной строке."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(item if isinstance(item, str) else str(item) for item in value)
    return ""


def _cell_source(cell: dict) -> str:
    return _as_text(cell.get("source", ""))


def _as_lines(value: object) -> list[str]:
    return _as_text(value).splitlines()


def _dedupe(items: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Убирает находки с одинаковым id, сохраняя порядок."""
    result: list[Finding] = []
    seen: set[str] = set()
    for finding in findings:
        if finding.id in seen:
            continue
        seen.add(finding.id)
        result.append(finding)
    return result


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _replacement_statement(line: str) -> str:
    """Строка-заглушка с тем же отступом, чтобы блоки остались целыми."""
    return f"{_indent_of(line)}pass"


def _is_magic_line(line: str) -> bool:
    return any(pattern.search(line) for pattern, _capability, _description in MAGIC_PATTERNS)


def _fallback_module(lines: list[str]) -> str:
    """Последний рубеж: оставляет номера строк, но убирает весь код."""
    return "\n".join("pass" if line.strip() else "" for line in lines)


def _parse_merged_module(
    lines_by_number: dict[int, str],
    replaced: set[int],
) -> tuple[str, set[int]]:
    """Собирает единый модуль, заменяя неразбираемые строки на pass.

    Номера строк сохраняются: позиция N в модуле соответствует N в ноутбуке.
    """
    if not lines_by_number:
        return "", set()
    last_line = max(lines_by_number)
    lines = [lines_by_number.get(number, "") for number in range(1, last_line + 1)]
    markers = set(replaced)

    for _attempt in range(min(len(lines) + 1, MAX_REPAIR_STEPS + 1)):
        try:
            ast.parse("\n".join(lines))
        except (SyntaxError, ValueError) as exc:
            index = (getattr(exc, "lineno", 1) or 1) - 1
            if not 0 <= index < len(lines):
                return _fallback_module(lines), set(range(1, len(lines) + 1))
            number = index + 1
            if number in markers:
                if lines[index].strip():
                    lines[index] = ""
                    continue
                return _fallback_module(lines), set(range(1, len(lines) + 1))
            markers.add(number)
            lines[index] = _replacement_statement(lines[index])
        else:
            return "\n".join(lines), markers
    return _fallback_module(lines), set(range(1, len(lines) + 1))


def _simple_finding(
    rule_id: str,
    severity: Severity,
    file: str,
    line: int,
    col: int,
    evidence: str,
    ordinal: int,
) -> Finding:
    """Строит находку из одного места через модели контрактов."""
    file = Path(file).as_posix()
    location = Location(file=file, line=max(1, line), col=max(0, col))
    node = FlowNode(
        id=f"{rule_id}:{location.line}:{location.col}:{ordinal}",
        kind="node",
        location=location,
    )
    return Finding(
        id=f"{rule_id}:{location.line}:{location.col}:{ordinal}",
        rule_id=rule_id,
        severity=severity,
        confidence=0.9,
        paths=[
            EvidencePath(
                nodes=[node],
                locations=[location],
                minimal_fragment=evidence,
            )
        ],
        evidence=evidence,
        locations=[location],
    )


def _magic_findings(path: Path, source: str, cursor: int) -> list[Finding]:
    """Ищет магии оболочки по строкам ячейки."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for line_index, line in enumerate(source.splitlines()):
        for pattern_index, (pattern, capability, _description) in enumerate(MAGIC_PATTERNS):
            match = pattern.search(line)
            if match is None:
                continue
            key = (capability, line_index)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _simple_finding(
                    f"magic:{capability.lower()}",
                    "high",
                    str(path),
                    cursor + line_index,
                    match.start(),
                    line.strip(),
                    pattern_index,
                )
            )
    return findings


def _output_findings(
    path: Path,
    cell: dict,
    cursor: int,
    source_line_count: int,
    codes: dict,
) -> list[Finding]:
    """Ищет секреты и опасный HTML в сохранённых выводах ячейки."""
    outputs = cell.get("outputs", [])
    if not isinstance(outputs, list):
        return []

    findings: list[Finding] = []
    output_cursor = cursor + source_line_count
    ordinal = 0

    for output in outputs:
        if not isinstance(output, dict):
            continue
        data = output.get("data", {})
        if not isinstance(data, dict):
            data = {}

        text_lines: list[str] = []
        for chunk in (output.get("text"), data.get("text/plain")):
            text_lines.extend(_as_lines(chunk))

        for line_index, line in enumerate(text_lines):
            for pattern, capability, _description in OUTPUT_PATTERNS:
                match = pattern.search(line)
                if match is None:
                    continue
                capability_entry = codes.get(capability)
                severity: Severity = (
                    capability_entry.severity if capability_entry is not None else "medium"
                )
                findings.append(
                    _simple_finding(
                        f"output:{capability.lower()}",
                        severity,
                        str(path),
                        output_cursor + line_index,
                        match.start(),
                        line.strip(),
                        ordinal,
                    )
                )
                ordinal += 1

        html_lines = _as_lines(data.get("text/html"))
        for line_index, line in enumerate(html_lines):
            for pattern, _description in HTML_DANGER_PATTERNS:
                match = pattern.search(line)
                if match is None:
                    continue
                findings.append(
                    _simple_finding(
                        "output:xss",
                        "medium",
                        str(path),
                        output_cursor + line_index,
                        match.start(),
                        line.strip(),
                        ordinal,
                    )
                )
                ordinal += 1

        output_cursor += max(1, len(text_lines), len(html_lines))

    return findings


def _markdown_finding(path: Path, source: str, cursor: int) -> Finding | None:
    """Ищет живой тег script в markdown-ячейке."""
    for line_index, line in enumerate(source.splitlines()):
        position = line.lower().find("<script")
        if position >= 0:
            return _simple_finding(
                "markdown_script",
                "low",
                str(path),
                cursor + line_index,
                position,
                line.strip(),
                0,
            )
    return None


def _finding_sort_key(finding: Finding) -> tuple[int, int, str, str]:
    if not finding.locations:
        return (0, 0, finding.rule_id, finding.id)
    location = finding.locations[0]
    return (location.line, location.col, finding.rule_id, finding.id)


def analyze(artifact: Artifact, use_flow: bool = True) -> list[Finding]:
    """Разбирает ячейки ноутбука; код не исполняется.

    При use_flow=False прослеживание путей данных не запускается,
    остаются только шаблоны: магии, выводы и markdown.
    """
    notebook_path = artifact.metadata.get("notebook_path")
    if not isinstance(notebook_path, str) or not notebook_path:
        raise ValueError("notebook: в artifact.metadata нет notebook_path")

    path = Path(notebook_path)
    raw = _read_notebook(path)
    cells = raw["cells"]
    mappings = load_mappings() if use_flow else None
    codes = load_codes()

    findings: list[Finding] = []
    flags: list[str] = []
    cursor = 1
    module_lines: dict[int, str] = {}
    replaced_lines: set[int] = set()
    cell_spans: list[tuple[int, int]] = []

    for cell in cells:
        if not isinstance(cell, dict):
            cursor += 1
            continue

        cell_type = cell.get("cell_type")
        source = _cell_source(cell)
        line_count = len(source.splitlines())

        if cell_type == "code":
            for offset, line in enumerate(source.splitlines()):
                number = cursor + offset
                if _is_magic_line(line):
                    module_lines[number] = _replacement_statement(line)
                    replaced_lines.add(number)
                else:
                    module_lines[number] = line
            cell_spans.append((cursor, line_count))
            findings.extend(_magic_findings(path, source, cursor))
            findings.extend(_output_findings(path, cell, cursor, line_count, codes))
            cursor += line_count + 2
        elif cell_type == "markdown":
            finding = _markdown_finding(path, source, cursor)
            if finding is not None:
                findings.append(finding)
            cursor += line_count + 2
        else:
            cursor += 1

    if use_flow and module_lines:
        merged, replaced = _parse_merged_module(module_lines, replaced_lines)
        if merged:
            unit = CodeUnit(
                id="notebook-module",
                artifact_id=artifact.id,
                path=str(path),
                lang="python",
                location=Location(file=str(path), line=1, col=0),
            )
            try:
                result = analyze_unit(unit, merged, mappings)
            except SyntaxError:
                flags.append("notebook_parse:1")
            else:
                findings.extend(result.findings)
                flags.extend(result.incomplete_flags)
        for start, count in cell_spans:
            if any(number in replaced for number in range(start, start + count)):
                flags.append(f"notebook_parse:{start}")

    artifact.metadata["_incomplete_flags"] = _dedupe(flags)
    findings = _dedupe_findings(findings)
    findings.sort(key=_finding_sort_key)
    return findings
