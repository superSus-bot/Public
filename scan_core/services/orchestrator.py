"""Оркестратор: выбор адаптера, анализ файла и сборка отчёта."""

from __future__ import annotations

import hashlib
import time
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

from scan_core.adapters.notebook import adapter as notebook_adapter
from scan_core.core.capabilities.mappings import load_mappings
from scan_core.core.contracts import AnalysisRun, Artifact, CodeUnit, Finding, Location, Report
from scan_core.core.flow.intra import analyze_unit
from scan_core.core.limits import Limits, check_cells, check_file_size, check_time
from scan_core.core.rules.engine import apply_rules
from scan_core.core.rules.loader import load_rules
from scan_core.core.scoring.score import score_findings

ADAPTERS = [notebook_adapter]


def detect_adapter(path: Path) -> ModuleType:
    """Возвращает первый адаптер, который умеет читать путь."""
    for adapter in ADAPTERS:
        if adapter.detect(path):
            return adapter
    raise RuntimeError("Неизвестный тип файла")


def _file_hash(path: Path) -> str:
    """Считает SHA-256 содержимого файла."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _finding_sort_key(finding: Finding) -> tuple[int, int, str]:
    if not finding.locations:
        return (0, 0, finding.id)
    location = finding.locations[0]
    return (location.line, location.col, finding.id)


def _dedupe(items: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _run_id() -> str:
    return f"run-{int(time.time())}"


def _analysis_run(
    run_id: str,
    started_at: datetime,
    started: float,
    limit_flags: list[str],
    coverage: dict[str, float],
) -> AnalysisRun:
    return AnalysisRun(
        id=run_id,
        started=started_at.isoformat(timespec="seconds"),
        duration_s=round(time.monotonic() - started, 6),
        limits_hit=_dedupe(limit_flags),
        coverage=coverage,
    )


def _python_artifact(path: Path) -> Artifact:
    """Собирает артефакт одного Python-файла."""
    return Artifact(
        id=f"py:{path.name}",
        kind="python",
        files=[{"path": str(path), "size": path.stat().st_size}],
        metadata={"python_path": str(path)},
    )


def _python_findings(artifact: Artifact, use_flow: bool) -> list[Finding]:
    """Прослеживает один Python-файл; без прослеживания находок нет."""
    if not use_flow:
        return []
    python_path = artifact.metadata.get("python_path")
    if not isinstance(python_path, str) or not python_path:
        raise ValueError("python: в artifact.metadata нет python_path")
    path = Path(python_path)
    source = path.read_text(encoding="utf-8")
    unit = CodeUnit(
        id=f"py:{path.name}",
        artifact_id=artifact.id,
        path=path.as_posix(),
        lang="python",
        location=Location(file=path.as_posix(), line=1, col=0),
    )
    result = analyze_unit(unit, source, load_mappings())
    artifact.metadata["_incomplete_flags"] = result.incomplete_flags
    return result.findings


def analyze(
    path: Path,
    limits: Limits | None = None,
    use_flow: bool = True,
) -> tuple[Report, AnalysisRun]:
    """Загружает файл, применяет правила и оценку, возвращает отчёт и сведения о запуске."""
    source = Path(path)
    limits = limits or Limits()
    started_at = datetime.now(UTC)
    started = time.monotonic()
    rules = load_rules()
    limit_flags: list[str] = []

    size_flag = check_file_size(source, limits)
    if size_flag is not None:
        limit_flags.append(size_flag)
        run_id = _run_id()
        report = Report(
            run_id=run_id,
            artifact_ids=[],
            findings=[],
            score=score_findings([], rules.weights),
            incomplete_flags=list(limit_flags),
        )
        run = _analysis_run(run_id, started_at, started, limit_flags, {})
        return report, run

    adapter: ModuleType | None
    if source.suffix.lower() == ".py":
        adapter = None
        artifact = _python_artifact(source)
    else:
        adapter = detect_adapter(source)
        artifact = adapter.load(source)
    artifact.hash = _file_hash(source)

    cells_count = artifact.metadata.get("cells_count")
    if not isinstance(cells_count, int):
        cells_count = 0
    cells_flag = check_cells(cells_count, limits)
    if cells_flag is not None:
        limit_flags.append(cells_flag)

    time_flag = check_time(started, limits)
    if time_flag is not None:
        limit_flags.append(time_flag)

    findings: list[Finding] = []
    engine_flags: list[str] = []
    if time_flag is None:
        if adapter is None:
            raw_findings = _python_findings(artifact, use_flow)
        elif use_flow:
            raw_findings = adapter.analyze(artifact)
        else:
            raw_findings = adapter.analyze(artifact, use_flow=False)
        findings, engine_flags = apply_rules(raw_findings, rules)
        findings = sorted(findings, key=_finding_sort_key)
        after_flag = check_time(started, limits)
        if after_flag is not None:
            limit_flags.append(after_flag)

    flags = list(limit_flags)
    adapter_flags = artifact.metadata.get("_incomplete_flags", [])
    if isinstance(adapter_flags, list):
        flags.extend(str(flag) for flag in adapter_flags)
    flags.extend(engine_flags)

    run_id = _run_id()
    report = Report(
        run_id=run_id,
        artifact_ids=[artifact.id],
        findings=findings,
        score=score_findings(findings, rules.weights),
        incomplete_flags=_dedupe(flags),
    )
    coverage = {
        "findings_count": float(len(findings)),
        "cells": float(cells_count),
    }
    run = _analysis_run(run_id, started_at, started, limit_flags, coverage)
    return report, run


def analyze_file(
    path: Path,
    limits: Limits | None = None,
    use_flow: bool = True,
) -> Report:
    """Возвращает только отчёт (совместимость с командной строкой)."""
    report, _run = analyze(path, limits, use_flow)
    return report
