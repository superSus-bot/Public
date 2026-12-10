"""Сопоставление вызовов Python с таблицами источников и стоков."""

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

from scan_core.core.capabilities.loader import load_codes
from scan_core.core.contracts import Location

DEFAULT_MAPPINGS_PATH = (
    Path(__file__).resolve().parents[3] / "data" / "mappings" / "python.yaml"
)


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


@dataclass
class Match:
    """Найденный источник, сток или переносчик."""

    name: str
    kind: Literal["source", "sink", "carrier"]
    capability: str
    location: Location
    confidence: float
    flags: list[str] = field(default_factory=list)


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
        if not isinstance(flags_raw, list) or not all(
            isinstance(flag, str) for flag in flags_raw
        ):
            raise ValueError(f"{where}: flags должен быть списком строк")

        capability = ""
        if with_capability:
            capability = item.get("capability", "")
            if not isinstance(capability, str) or not capability:
                raise ValueError(f"{where}: пустой capability")
            if capability not in codes:
                raise ValueError(
                    f"{where}: capability {capability!r} отсутствует в словаре действий"
                )

        result[entry_name] = MappingEntry(
            name=entry_name,
            capability=capability,
            confidence=float(confidence),
            flags=list(flags_raw),
        )
    return result


def load_mappings(path: Path | str | None = None) -> Mappings:
    """Читает python.yaml и проверяет действия по словарю."""
    path = Path(path) if path is not None else DEFAULT_MAPPINGS_PATH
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


def _collect_aliases(tree: ast.AST) -> dict[str, str]:
    """Собирает псевдонимы импортов: локальное имя -> полное имя."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                continue
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                full_name = f"{module}.{alias.name}" if module else alias.name
                aliases[alias.asname or alias.name] = full_name
    return aliases


def _resolve_name(node: ast.AST, aliases: dict[str, str]) -> str:
    """Строит точечное имя выражения с учётом псевдонимов."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _resolve_name(node.func, aliases)
    if isinstance(node, ast.Subscript):
        return _resolve_name(node.value, aliases)
    if isinstance(node, ast.Await):
        return _resolve_name(node.value, aliases)
    return ""


def _make_match(
    entry: MappingEntry,
    kind: Literal["source", "sink", "carrier"],
    node: ast.AST,
    filename: str,
    base_line: int,
    name: str | None = None,
) -> Match:
    return Match(
        name=name or entry.name,
        kind=kind,
        capability=entry.capability,
        location=Location(
            file=filename,
            line=node.lineno + base_line - 1,
            col=node.col_offset,
        ),
        confidence=entry.confidence,
        flags=list(entry.flags),
    )


def match_calls(
    source: str,
    filename: str = "<python>",
    base_line: int = 1,
    mappings: Mappings | None = None,
) -> list[Match]:
    """Находит вызовы источников, стоков и переносчиков в исходнике."""
    mappings = mappings or load_mappings()
    tree = ast.parse(source)
    aliases = _collect_aliases(tree)

    matches: list[Match] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve_name(node.func, aliases)
            for kind, table in (
                ("source", mappings.sources),
                ("sink", mappings.sinks),
                ("carrier", mappings.carriers),
            ):
                entry = table.get(name)
                if entry is not None:
                    matches.append(_make_match(entry, kind, node, filename, base_line))
                    break
        elif isinstance(node, ast.Subscript):
            base = _resolve_name(node.value, aliases)
            if base != "os.environ":
                continue
            entry = mappings.sources.get(base) or mappings.sources.get("os.environ.get")
            if entry is not None:
                matches.append(
                    _make_match(
                        entry,
                        "source",
                        node,
                        filename,
                        base_line,
                        name=base,
                    )
                )

    matches.sort(key=lambda item: (item.location.line, item.location.col, item.kind))
    return matches


def main(argv: list[str] | None = None) -> int:
    """Печатает находки по файлу: вид, имя, действие, строка."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(
            "использование: python -m scan_core.frontends.python.match ФАЙЛ",
            file=sys.stderr,
        )
        return 2

    path = Path(args[0])
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"не удалось прочитать {path}: {exc}", file=sys.stderr)
        return 1

    for match in match_calls(source, filename=str(path)):
        print(f"{match.kind} {match.name} {match.capability} {match.location.line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
