"""Загрузка таблиц источников, стоков и переносчиков."""

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scan_core.core.capabilities.loader import load_codes

MAPPINGS_DIR = Path(__file__).resolve().parents[3] / "data" / "mappings"
DEFAULT_LANG = "python"


@dataclass
class MappingEntry:
    """Запись таблицы: имя, действие, уверенность, признаки."""

    name: str
    capability: str
    confidence: float
    flags: list[str] = field(default_factory=list)


@dataclass
class Mappings:
    """Три таблицы сопоставлений."""

    sources: dict[str, MappingEntry]
    sinks: dict[str, MappingEntry]
    carriers: dict[str, MappingEntry]


def _parse_entries(
    raw: object,
    key: str,
    name: str,
    codes: dict,
    with_capability: bool,
) -> dict[str, MappingEntry]:
    if not isinstance(raw, list):
        raise ValueError(  # noqa: TRY004
            f"{name}: список {key} отсутствует или не является списком"
        )

    result: dict[str, MappingEntry] = {}
    for index, item in enumerate(raw, start=1):
        where = f"{name}: {key}[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where}: ожидался словарь")  # noqa: TRY004

        entry_name = item.get("name")
        if not isinstance(entry_name, str) or not entry_name.strip():
            raise ValueError(f"{where}: пустое имя")
        if entry_name in result:
            raise ValueError(f"{where}: повторяющееся имя {entry_name!r}")

        confidence = item.get("confidence")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0.0 <= float(confidence) <= 1.0
        ):
            raise ValueError(f"{where}: confidence должно быть числом от 0 до 1")

        flags_raw = item.get("flags", [])
        if not isinstance(flags_raw, list) or not all(isinstance(flag, str) for flag in flags_raw):
            raise ValueError(f"{where}: flags должен быть списком строк")

        capability = item.get("capability", "")
        if not isinstance(capability, str):
            raise ValueError(  # noqa: TRY004
                f"{where}: capability должен быть строкой"
            )
        if with_capability and not capability:
            raise ValueError(f"{where}: пустой capability")
        if capability and capability not in codes:
            raise ValueError(f"{where}: capability {capability!r} отсутствует в словаре действий")

        result[entry_name] = MappingEntry(
            name=entry_name,
            capability=capability,
            confidence=float(confidence),
            flags=list(flags_raw),
        )
    return result


def load_mappings(path: Path | None = None, *, lang: str = DEFAULT_LANG) -> Mappings:
    """Читает data/mappings/{lang}.yaml и проверяет действия по словарю."""
    path = Path(path) if path is not None else MAPPINGS_DIR / f"{lang}.yaml"
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{path.name}: не удалось прочитать файл: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"{path.name}: ошибка разбора YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(  # noqa: TRY004
            f"{path.name}: ожидался словарь верхнего уровня"
        )
    if not raw.get("schema_version"):
        raise ValueError(f"{path.name}: отсутствует schema_version")

    codes = load_codes()
    name = path.name
    return Mappings(
        sources=_parse_entries(raw.get("sources"), "sources", name, codes, True),
        sinks=_parse_entries(raw.get("sinks"), "sinks", name, codes, True),
        carriers=_parse_entries(raw.get("carriers"), "carriers", name, codes, False),
    )
