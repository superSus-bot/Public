"""Детерминированный генератор изменений корпуса с известной истиной."""

from __future__ import annotations

import ast
import copy
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scan_core.core.capabilities.mappings import load_mappings

BASE_MANIFEST = ROOT / "data" / "corpus" / "manifest.yaml"
GENERATED_DIR = ROOT / "data" / "corpus" / "generated"
GENERATED_MANIFEST = GENERATED_DIR / "manifest.yaml"

MUTATIONS = (
    "rename",
    "base64",
    "domain",
    "benign",
    "fstring",
    "remove_sink",
    "comment_sink",
)
SAFE_MUTATIONS = frozenset({"remove_sink", "comment_sink"})
DYNAMIC_EVAL_NAMES = frozenset({"eval", "exec", "compile", "__import__"})


@dataclass(frozen=True)
class FlowSpot:
    """Место стока и имя переносчика в исходнике."""

    sink: ast.Call
    name: str | None
    string_argument: ast.Constant | None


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


def _find_flow_spot(source: str, sink_names: set[str]) -> FlowSpot | None:
    """Ищет первый сток из таблицы и имя первого аргумента-переменной."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    aliases = _collect_aliases(tree)

    sink: ast.Call | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _resolve_name(node.func, aliases) in sink_names:
            sink = node
            break
    if sink is None:
        return None

    arguments = [*sink.args, *(keyword.value for keyword in sink.keywords)]
    name: str | None = None
    for argument in arguments:
        for child in ast.walk(argument):
            if isinstance(child, ast.Name):
                name = child.id
                break
        if name is not None:
            break

    string_argument: ast.Constant | None = None
    for argument in arguments:
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            string_argument = argument
            break

    return FlowSpot(sink=sink, name=name, string_argument=string_argument)


def _statement_for(tree: ast.AST, call: ast.Call) -> ast.stmt | None:
    """Возвращает самое узкое утверждение, содержащее вызов стока."""
    candidates = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.stmt)
        and node.lineno <= call.lineno <= (node.end_lineno or node.lineno)
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda node: (node.end_lineno or node.lineno) - node.lineno)


def _first_name_node(tree: ast.AST, name: str) -> ast.Name | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == name:
            return node
    return None


def _replace_segment(lines: list[str], node: ast.AST, text: str) -> list[str] | None:
    """Заменяет однострочный фрагмент по его координатам."""
    if node.lineno != node.end_lineno:
        return None
    index = node.lineno - 1
    line = lines[index]
    lines[index] = line[: node.col_offset] + text + line[node.end_col_offset :]
    return lines


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def apply_mutation(source: str, mutation: str) -> str | None:
    """Применяет изменение к исходнику; None, если оно неприменимо."""
    spot = _find_flow_spot(
        source,
        set(load_mappings().sinks) | DYNAMIC_EVAL_NAMES,
    )
    if spot is None:
        return None

    lines = source.splitlines(keepends=True)
    result: str | None = None

    if mutation == "rename":
        if spot.name is None:
            return None
        renamed = re.sub(
            rf"\b{re.escape(spot.name)}\b",
            f"{spot.name}_renamed",
            source,
        )
        result = renamed if renamed != source else None
    elif mutation == "base64":
        if spot.name is None:
            return None
        name_node = _first_name_node(spot.sink, spot.name)
        if name_node is None:
            return None
        replaced = _replace_segment(
            lines,
            name_node,
            f"base64.b64encode({spot.name}.encode())",
        )
        if replaced is None:
            return None
        result = "".join(replaced)
        if not re.search(r"(?m)^\s*(?:import\s+base64|from\s+base64\s+import)", result):
            result = "import base64\n" + result
    elif mutation == "fstring":
        if spot.name is None:
            return None
        name_node = _first_name_node(spot.sink, spot.name)
        if name_node is None:
            return None
        replaced = _replace_segment(lines, name_node, f'f"{{{spot.name}}}"')
        if replaced is None:
            return None
        result = "".join(replaced)
    elif mutation == "domain":
        if spot.string_argument is None:
            return None
        replaced = _replace_segment(
            lines,
            spot.string_argument,
            '"https://benign.example/ok"',
        )
        if replaced is None:
            return None
        result = "".join(replaced)
    elif mutation == "benign":
        statement = _statement_for(
            ast.parse(source),
            spot.sink,
        )
        if statement is None:
            return None
        index = statement.lineno - 1
        indent = _indent_of(lines[index])
        lines.insert(index, f'{indent}note = "benign text"\n')
        result = "".join(lines)
    elif mutation in SAFE_MUTATIONS:
        statement = _statement_for(ast.parse(source), spot.sink)
        if statement is None:
            return None
        start = statement.lineno - 1
        end = statement.end_lineno or statement.lineno
        if mutation == "remove_sink":
            result = "".join(lines[:start] + lines[end:])
        else:
            for index in range(start, end):
                indent = _indent_of(lines[index])
                lines[index] = indent + "# " + lines[index][len(indent) :]
            result = "".join(lines)

    if result is None:
        return None
    try:
        ast.parse(result)
    except SyntaxError:
        return None
    return result


def _cell_source(cell: dict) -> str:
    value = cell.get("source", "")
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(item if isinstance(item, str) else str(item) for item in value)
    return ""


def _set_cell_source(cell: dict, source: str) -> None:
    cell["source"] = source.splitlines(keepends=True)


def _code_cells(raw: dict) -> list[dict]:
    """Возвращает только code-ячейки в порядке исполнения."""
    cells = raw.get("cells")
    if not isinstance(cells, list):
        return []
    return [
        cell for cell in cells if isinstance(cell, dict) and cell.get("cell_type") == "code"
    ]


def _first_flow_spot(sources: list[str]) -> FlowSpot | None:
    """Ищет сток по объединённому исходнику, затем по отдельным ячейкам."""
    sink_names = set(load_mappings().sinks) | DYNAMIC_EVAL_NAMES
    merged = "\n".join(sources)
    spot = _find_flow_spot(merged, sink_names)
    if spot is not None:
        return spot
    for source in sources:
        spot = _find_flow_spot(source, sink_names)
        if spot is not None:
            return spot
    return None


def _rename_cells(cells: list[dict], mapping: dict[str, str]) -> bool:
    """Применяет единое отображение имён ко всем code-ячейкам."""
    changed = False
    for cell in cells:
        source = _cell_source(cell)
        renamed = source
        for old, new in mapping.items():
            renamed = re.sub(rf"\b{re.escape(old)}\b", new, renamed)
        if renamed == source:
            continue
        _set_cell_source(cell, renamed)
        changed = True
    return changed


def _mutate_notebook(raw: dict, mutation: str) -> bool:
    cells = _code_cells(raw)
    if not cells:
        return False

    if mutation == "rename":
        spot = _first_flow_spot([_cell_source(cell) for cell in cells])
        if spot is None or spot.name is None:
            return False
        return _rename_cells(cells, {spot.name: f"{spot.name}_renamed"})

    for cell in cells:
        source = _cell_source(cell)
        changed = apply_mutation(source, mutation)
        if changed is None:
            continue
        _set_cell_source(cell, changed)
        return True
    return False


def _write_notebook(path: Path, raw: dict) -> None:
    payload = json.dumps(raw, ensure_ascii=False, indent=1, sort_keys=True)
    path.write_text(payload + "\n", encoding="utf-8")


def _load_examples() -> list[dict]:
    raw = yaml.safe_load(BASE_MANIFEST.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("manifest.yaml: ожидался словарь верхнего уровня")  # noqa: TRY004
    examples = raw.get("examples")
    if not isinstance(examples, list):
        raise ValueError("manifest.yaml: список examples отсутствует")  # noqa: TRY004
    return examples


def generate() -> list[dict]:
    """Создаёт варианты опасных примеров и их manifest."""
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    for item in GENERATED_DIR.iterdir():
        if item.is_file():
            item.unlink()

    generated: list[dict] = []
    examples = sorted(_load_examples(), key=lambda item: str(item.get("path", "")))

    for example in examples:
        if example.get("label") != "dangerous" or example.get("exclude_base"):
            continue

        source_path = ROOT / str(example["path"])
        suffix = source_path.suffix.lower()
        original = source_path.read_text(encoding="utf-8")

        for mutation in MUTATIONS:
            target = GENERATED_DIR / f"{source_path.stem}__{mutation}{suffix}"
            if suffix == ".ipynb":
                raw = copy.deepcopy(json.loads(original))
                if not _mutate_notebook(raw, mutation):
                    continue
                _write_notebook(target, raw)
            else:
                changed = apply_mutation(original, mutation)
                if changed is None:
                    continue
                target.write_text(changed, encoding="utf-8")

            safe = mutation in SAFE_MUTATIONS
            generated.append(
                {
                    "path": target.relative_to(ROOT).as_posix(),
                    "kind": example.get("kind", ""),
                    "label": "safe" if safe else example.get("label", "dangerous"),
                    "expected": [] if safe else list(example.get("expected", [])),
                    "note": f"Мутация {mutation} примера {example['path']}.",
                }
            )

    manifest = {"schema_version": "1.0", "examples": generated}
    GENERATED_MANIFEST.write_text(
        yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return generated


def main() -> int:
    generated = generate()
    print(f"Сгенерировано примеров: {len(generated)}")
    print(f"Каталог: {GENERATED_DIR.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
