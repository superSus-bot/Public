"""Разбор JavaScript в простые списки для будущего прослеживания."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from tree_sitter import Node, Parser, Tree
from tree_sitter_language_pack import get_language

from scan_core.core.capabilities.mappings import load_mappings


@dataclass(frozen=True)
class JsCall:
    """Вызов функции с разрешённым именем."""

    name: str
    line: int
    col: int
    text: str


@dataclass(frozen=True)
class JsAssign:
    """Присваивание: цель, значение и место."""

    target: str
    value: str
    line: int
    col: int


@dataclass(frozen=True)
class JsRead:
    """Чтение свойства, совпавшего с источником."""

    name: str
    line: int
    col: int


@dataclass(frozen=True)
class JsImport:
    """Импорт или require: локальное имя и исходное имя."""

    alias: str
    name: str
    line: int
    col: int
    source: str = ""


@dataclass(frozen=True)
class JsFunction:
    """Объявление функции."""

    name: str
    line: int
    col: int


@dataclass(frozen=True)
class JsString:
    """Строковый литерал."""

    value: str
    line: int
    col: int


@dataclass
class ParsedJS:
    """Результат разбора файла JavaScript."""

    tree: Tree
    calls: list[JsCall] = field(default_factory=list)
    assigns: list[JsAssign] = field(default_factory=list)
    reads: list[JsRead] = field(default_factory=list)
    imports: list[JsImport] = field(default_factory=list)
    functions: list[JsFunction] = field(default_factory=list)
    strings: list[JsString] = field(default_factory=list)


def _text(node: Node | None) -> str:
    if node is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _field(node: Node, name: str) -> Node | None:
    return node.child_by_field_name(name)


def _walk(node: Node) -> Iterator[Node]:
    """Обход дерева в прямом порядке."""
    yield node
    for child in node.children:
        yield from _walk(child)


def _walk_with_parent(
    node: Node,
    parent: Node | None = None,
) -> Iterator[tuple[Node, Node | None]]:
    yield node, parent
    for child in node.children:
        yield from _walk_with_parent(child, node)


def _same_node(left: Node | None, right: Node | None) -> bool:
    if left is None or right is None:
        return False
    return left.start_byte == right.start_byte and left.end_byte == right.end_byte


def _string_value(node: Node | None) -> str:
    if node is None:
        return ""
    if node.type in {"string", "template_string"}:
        return "".join(
            _text(child) for child in node.children if child.type == "string_fragment"
        )
    return _text(node)


def _require_module(node: Node | None) -> str | None:
    """Возвращает модуль из вызова require("...")."""
    if node is None or node.type != "call_expression":
        return None
    function = _field(node, "function")
    arguments = _field(node, "arguments")
    if _text(function) != "require" or arguments is None:
        return None
    first = arguments.named_children[0] if arguments.named_children else None
    if first is None or first.type != "string":
        return None
    return _string_value(first)


def _add_import(
    parsed_imports: list[JsImport],
    alias: str,
    name: str,
    node: Node,
    base_line: int,
    source: str,
) -> None:
    if not alias:
        return
    line, col = _position(node, base_line)
    parsed_imports.append(JsImport(alias=alias, name=name, line=line, col=col, source=source))


def _collect_imports(
    root: Node,
    aliases: dict[str, str],
    imports: list[JsImport],
    base_line: int,
) -> None:
    """Собирает псевдонимы import и require."""
    for node in _walk(root):
        if node.type == "import_statement":
            module = _string_value(_field(node, "source"))
            clause = next((child for child in node.children if child.type == "import_clause"), None)
            if clause is None:
                continue
            for child in clause.children:
                if child.type == "identifier":
                    name = _text(child)
                    aliases[name] = name
                    _add_import(imports, name, name, child, base_line, module)
                elif child.type == "namespace_import":
                    for item in child.children:
                        if item.type == "identifier":
                            name = _text(item)
                            aliases[name] = ""
                            _add_import(imports, name, "*", item, base_line, module)
                elif child.type == "named_imports":
                    for specifier in child.children:
                        if specifier.type != "import_specifier":
                            continue
                        source_name = _text(_field(specifier, "name"))
                        local = _field(specifier, "alias") or _field(specifier, "name")
                        alias = _text(local)
                        if alias and source_name:
                            aliases[alias] = source_name
                            _add_import(imports, alias, source_name, specifier, base_line, module)
        elif node.type == "variable_declarator":
            _collect_require_aliases(node, aliases, imports, base_line)


def _collect_require_aliases(
    node: Node,
    aliases: dict[str, str],
    imports: list[JsImport],
    base_line: int,
) -> None:
    name_node = _field(node, "name")
    value = _field(node, "value")
    if name_node is None or value is None:
        return

    module = _require_module(value)

    if name_node.type == "identifier" and value.type == "member_expression":
        member_module = _require_module(_field(value, "object"))
        property_node = _field(value, "property")
        if member_module is not None and property_node is not None:
            alias = _text(name_node)
            name = _text(property_node)
            aliases[alias] = name
            _add_import(imports, alias, name, name_node, base_line, member_module)
            return

    if module is not None and name_node.type == "identifier":
        alias = _text(name_node)
        aliases[alias] = ""
        _add_import(imports, alias, module, name_node, base_line, module)
        return

    if module is not None and name_node.type == "object_pattern":
        for pattern in name_node.children:
            if pattern.type == "pair_pattern":
                key = _text(pattern.children[0])
                item = _field(pattern, "value")
                alias = _text(item)
                if alias and key:
                    aliases[alias] = key
                    _add_import(imports, alias, key, pattern, base_line, module)
            elif pattern.type == "shorthand_property_identifier_pattern":
                alias = _text(pattern)
                aliases[alias] = alias
                _add_import(imports, alias, alias, pattern, base_line, module)
        return

    if name_node.type == "identifier" and value.type == "identifier":
        aliases[_text(name_node)] = _text(value)
    elif name_node.type == "identifier" and value.type == "member_expression":
        alias = _text(name_node)
        property_node = _field(value, "property")
        if alias and property_node is not None:
            aliases[alias] = _text(property_node)


def _resolve(node: Node | None, aliases: dict[str, str]) -> str:
    """Строит имя выражения с учётом псевдонимов."""
    if node is None:
        return ""
    if node.type == "identifier":
        name = _text(node)
        seen: set[str] = set()
        while name in aliases and name not in seen:
            seen.add(name)
            name = aliases[name]
        return name
    if node.type == "member_expression":
        base = _resolve(_field(node, "object"), aliases)
        prop = _text(_field(node, "property"))
        if not prop:
            return base
        return f"{base}.{prop}" if base else prop
    if node.type == "subscript_expression":
        base = _resolve(_field(node, "object"), aliases)
        index = _field(node, "index")
        return f"{base}[{_text(index)}]" if base else _text(index)
    if node.type == "call_expression":
        return _resolve(_field(node, "function"), aliases)
    if node.type in {"parenthesized_expression", "await_expression", "unary_expression"}:
        for child in node.children:
            if child.is_named:
                return _resolve(child, aliases)
    if node.type == "new_expression":
        constructor = _field(node, "constructor")
        return f"new {_resolve(constructor, aliases)}" if constructor is not None else ""
    return ""


def _position(node: Node, base_line: int) -> tuple[int, int]:
    line = node.start_point[0] + base_line
    return line, node.start_point[1]


def parse_js(source: str, base_line: int = 1) -> ParsedJS:
    """Разбирает JavaScript и собирает вызовы, присваивания, чтения и строки."""
    parser = Parser(get_language("javascript"))
    tree = parser.parse(source.encode("utf-8"))
    root = tree.root_node

    aliases: dict[str, str] = {}
    imports: list[JsImport] = []
    _collect_imports(root, aliases, imports, base_line)

    source_names = set(load_mappings(lang="javascript").sources)
    parsed = ParsedJS(tree=tree, imports=imports)

    for node, parent in _walk_with_parent(root):
        if node.type == "call_expression":
            name = _resolve(_field(node, "function"), aliases)
            line, col = _position(node, base_line)
            parsed.calls.append(JsCall(name=name, line=line, col=col, text=_text(node)))
        elif node.type == "assignment_expression":
            target = _field(node, "left")
            value = _field(node, "right")
            if target is not None:
                line, col = _position(node, base_line)
                parsed.assigns.append(
                    JsAssign(
                        target=_text(target),
                        value=_text(value),
                        line=line,
                        col=col,
                    )
                )
        elif node.type == "variable_declarator":
            target = _field(node, "name")
            value = _field(node, "value")
            if target is not None:
                line, col = _position(node, base_line)
                parsed.assigns.append(
                    JsAssign(
                        target=_text(target),
                        value=_text(value),
                        line=line,
                        col=col,
                    )
                )
        elif node.type == "member_expression":
            name = _resolve(node, aliases)
            is_callee = parent is not None and parent.type == "call_expression" and _same_node(
                _field(parent, "function"), node
            )
            is_write = parent is not None and parent.type == "assignment_expression" and _same_node(
                _field(parent, "left"), node
            )
            if name in source_names and not is_callee and not is_write:
                line, col = _position(node, base_line)
                parsed.reads.append(JsRead(name=name, line=line, col=col))
        elif node.type == "function_declaration":
            name_node = _field(node, "name")
            if name_node is not None:
                line, col = _position(node, base_line)
                parsed.functions.append(
                    JsFunction(name=_text(name_node), line=line, col=col)
                )
        elif node.type in {"string", "template_string"}:
            line, col = _position(node, base_line)
            parsed.strings.append(JsString(value=_string_value(node), line=line, col=col))

    return parsed
