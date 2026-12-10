"""Сопоставление вызовов Python с таблицами источников и стоков."""

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from scan_core.core.capabilities.mappings import (
    MappingEntry,
    Mappings,
    load_mappings,
)
from scan_core.core.contracts import Location

__all__ = ["load_mappings", "match_calls"]


@dataclass
class Match:
    """Найденный источник, сток или переносчик."""

    name: str
    kind: Literal["source", "sink", "carrier"]
    capability: str
    location: Location
    confidence: float
    flags: list[str] = field(default_factory=list)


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
