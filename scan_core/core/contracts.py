"""Контракты данных ядра."""

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high"]
FlowNodeKind = Literal["source", "sink", "carrier", "template", "node"]


class VersionedModel(BaseModel):
    """Базовая модель с версией схемы."""

    schema_version: str = "1.0"


class Location(BaseModel):
    """Место в файле."""

    file: str = ""
    line: int = Field(ge=1)
    col: int = Field(ge=0)


class FlowNode(BaseModel):
    """Узел пути данных."""

    id: str
    kind: FlowNodeKind
    location: Location


class FlowEdge(BaseModel):
    """Ребро пути данных."""

    src: str
    dst: str
    kind: str
    confidence: float = Field(ge=0.0, le=1.0)


class Capability(BaseModel):
    """Действие из словаря."""

    code: str
    category: str
    severity: Severity
    description: str


class DeclaredCapability(BaseModel):
    """Заявленное действием разрешение."""

    code: str
    origin: str
    location: Location | None = None


class SourceSink(BaseModel):
    """Шаблон источника или стока."""

    pattern: str
    capability: str
    confidence: float = Field(ge=0.0, le=1.0)


class EvidencePath(BaseModel):
    """Путь данных как доказательство."""

    nodes: list[FlowNode]
    locations: list[Location]
    minimal_fragment: str = ""
    reproducer_hash: str = ""


class Finding(BaseModel):
    """Находка правила."""

    id: str
    rule_id: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    paths: list[EvidencePath]
    evidence: str
    locations: list[Location]


class RiskScore(BaseModel):
    """Оценка риска."""

    value: float = Field(ge=0.0, le=100.0)
    calibrated_prob: float | None = Field(default=None, ge=0.0, le=1.0)
    components: dict[str, float] = Field(default_factory=dict)
    explanation: str = ""


class Artifact(VersionedModel):
    """Проверяемый файл или набор файлов."""

    id: str
    hash: str = ""
    kind: str
    files: list[dict] = Field(default_factory=list)
    metadata: dict = Field(default_factory=dict)
    declared_caps: list[DeclaredCapability] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    version: str = ""


class CodeUnit(BaseModel):
    """Единица кода внутри файла."""

    id: str
    artifact_id: str
    path: str
    lang: str
    ast_ref: str = ""
    scope: str = ""
    location: Location


class Report(VersionedModel):
    """Итоговый отчёт проверки."""

    run_id: str
    artifact_ids: list[str]
    findings: list[Finding]
    score: RiskScore
    graph_ref: str = ""
    incomplete_flags: list[str] = Field(default_factory=list)


class AnalysisRun(VersionedModel):
    """Сведения о запуске анализа."""

    id: str
    started: str
    duration_s: float = 0.0
    versions: dict[str, str] = Field(default_factory=dict)
    limits_hit: list[str] = Field(default_factory=list)
    coverage: dict[str, float] = Field(default_factory=dict)
