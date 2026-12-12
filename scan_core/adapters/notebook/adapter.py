"""Адаптер Jupyter-ноутбуков: ячейки, магии и выводы."""

from __future__ import annotations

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

    for cell_index, cell in enumerate(cells, start=1):
        if not isinstance(cell, dict):
            cursor += 1
            continue

        cell_type = cell.get("cell_type")
        source = _cell_source(cell)
        line_count = len(source.splitlines())

        if cell_type == "code":
            if use_flow:
                unit = CodeUnit(
                    id=f"cell-{cell_index}",
                    artifact_id=artifact.id,
                    path=str(path),
                    lang="python",
                    location=Location(file=str(path), line=cursor, col=0),
                )
                try:
                    result = analyze_unit(unit, source, mappings)
                except SyntaxError:
                    flags.append(f"notebook_parse:{cursor}")
                else:
                    findings.extend(result.findings)
                    flags.extend(result.incomplete_flags)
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

    artifact.metadata["_incomplete_flags"] = _dedupe(flags)
    findings.sort(key=_finding_sort_key)
    return findings
