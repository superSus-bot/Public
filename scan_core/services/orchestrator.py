"""Оркестратор: выбор адаптера, анализ файла и сборка отчёта."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from types import ModuleType

from scan_core.adapters.notebook import adapter as notebook_adapter
from scan_core.core.contracts import Finding, Report, RiskScore

ADAPTERS = [notebook_adapter]

SEVERITY_POINTS = {"high": 30, "medium": 12, "low": 3}
MAX_SCORE = 100.0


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


def _score(findings: list[Finding]) -> RiskScore:
    """Считает оценку риска по важности находок."""
    value = min(MAX_SCORE, sum(SEVERITY_POINTS.get(item.severity, 0) for item in findings))
    return RiskScore(
        value=value,
        calibrated_prob=value / MAX_SCORE,
        components={"findings_count": len(findings)},
        explanation=f"Оценка построена из {len(findings)} находок",
    )


def analyze_file(path: Path) -> Report:
    """Загружает файл, запускает адаптер и собирает отчёт."""
    adapter = detect_adapter(path)
    artifact = adapter.load(path)
    artifact.hash = _file_hash(Path(path))
    findings = sorted(adapter.analyze(artifact), key=_finding_sort_key)
    flags = artifact.metadata.get("_incomplete_flags", [])
    incomplete_flags = [str(flag) for flag in flags] if isinstance(flags, list) else []
    return Report(
        run_id=f"run-{int(time.time())}",
        artifact_ids=[artifact.id],
        findings=findings,
        score=_score(findings),
        incomplete_flags=incomplete_flags,
    )
