"""Прослеживание путей данных внутри одной функции."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path

from scan_core.core.capabilities.mappings import (
    MappingEntry,
    Mappings,
    load_mappings,
)
from scan_core.core.contracts import (
    CodeUnit,
    EvidencePath,
    Finding,
    FlowNode,
    Location,
    Severity,
)
from scan_core.core.flow.labels import TaintLabel

HIGH_SEVERITY = {"NET_EXFIL", "EXEC", "DYNAMIC_EVAL"}
DYNAMIC_EVAL_NAMES = {"eval", "exec", "compile", "__import__"}
CONTAINER_METHODS = {"append", "extend", "add", "update", "insert"}


@dataclass
class IntraFlowResult:
    """Итог прослеживания внутри функции."""

    findings: list[Finding] = field(default_factory=list)
    incomplete_flags: list[str] = field(default_factory=list)
    final_labels: dict[str, TaintLabel] = field(default_factory=dict)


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


def _iter_calls(node: ast.AST):
    """Обходит вызовы, не заходя внутрь вложенных функций и классов."""
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(
            current,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
        ):
            continue
        if isinstance(current, ast.Call):
            yield current
        stack.extend(ast.iter_child_nodes(current))


def _merge_labels(
    labels: list[TaintLabel | None],
    origin: ast.AST | None = None,
) -> TaintLabel | None:
    """Сливает метки операндов; при нескольких разных берёт сильнейшую."""
    unique: list[TaintLabel] = []
    seen: set[int] = set()
    for label in labels:
        if label is None or id(label) in seen:
            continue
        seen.add(id(label))
        unique.append(label)
    if not unique:
        return None
    if len(unique) == 1:
        return unique[0]
    best = max(unique, key=lambda item: item.confidence)
    flags: set[str] = set()
    for item in unique:
        flags.update(item.flags)
    return TaintLabel(
        kind="carrier",
        capability=best.capability,
        predecessor=best,
        origin=origin,
        flags=flags,
        confidence=best.confidence,
    )


def _pattern_names(pattern: ast.AST) -> list[str]:
    """Имена, связываемые шаблоном match."""
    names: list[str] = []
    stack = [pattern]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.MatchAs):
            if current.name:
                names.append(current.name)
            if current.pattern is not None:
                stack.append(current.pattern)
        elif isinstance(current, ast.MatchStar):
            if current.name:
                names.append(current.name)
        elif isinstance(current, ast.MatchMapping):
            if current.rest:
                names.append(current.rest)
            stack.extend(current.patterns)
            stack.extend(current.keys)
        else:
            stack.extend(ast.iter_child_nodes(current))
    return names


def _dedupe(items: list[str]) -> list[str]:
    """Убирает повторы, сохраняя порядок."""
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _dotted_target(node: ast.AST | None) -> str:
    """Строит ключ окружения для имени, атрибута или подписки."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_target(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Subscript):
        return _dotted_target(node.value)
    return ""


class _FunctionFlow:
    """Обход тела функции с приближением сверху."""

    def __init__(
        self,
        source_lines: list[str],
        base_line: int,
        mappings: Mappings,
        filename: str,
        aliases: dict[str, str],
    ) -> None:
        self.source_lines = source_lines
        self.base_line = base_line
        self.mappings = mappings
        self.filename = filename
        self.aliases = aliases
        self.findings: list[Finding] = []
        self.flags: list[str] = []

    def run(self, func_node: ast.AST) -> IntraFlowResult:
        env: dict[str, TaintLabel] = {}
        self._process_body(getattr(func_node, "body", []), env)
        self.findings.sort(
            key=lambda item: (
                item.locations[0].line if item.locations else 0,
                item.locations[0].col if item.locations else 0,
                item.rule_id,
                item.id,
            )
        )
        return IntraFlowResult(
            findings=self.findings,
            incomplete_flags=_dedupe(self.flags),
            final_labels=dict(env),
        )

    def _location(self, node: ast.AST) -> Location:
        line = getattr(node, "lineno", 1) + self.base_line - 1
        col = getattr(node, "col_offset", 0)
        return Location(file=Path(self.filename).as_posix(), line=max(1, line), col=max(0, col))

    def _line_text(self, node: ast.AST) -> str:
        index = getattr(node, "lineno", 1) - 1
        if 0 <= index < len(self.source_lines):
            return self.source_lines[index].strip()
        return ""

    def _process_body(self, body: list[ast.stmt], env: dict[str, TaintLabel]) -> None:
        for stmt in body:
            self._process_statement(stmt, env)

    def _process_statement(self, stmt: ast.stmt, env: dict[str, TaintLabel]) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Assign):
            self._handle_calls(stmt.value, env)
            for target in stmt.targets:
                self._bind_value(target, stmt.value, env)
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._handle_calls(stmt.value, env)
                self._bind_value(stmt.target, stmt.value, env)
        elif isinstance(stmt, ast.AugAssign):
            self._handle_calls(stmt.value, env)
            right = self._expr_label(stmt.value, env)
            current = self._expr_label(stmt.target, env)
            label = _merge_labels([current, right], origin=stmt)
            self._bind_target(stmt.target, label, env)
        elif isinstance(stmt, (ast.Expr, ast.Return)):
            if stmt.value is not None:
                self._handle_calls(stmt.value, env)
        elif isinstance(stmt, ast.If):
            self._handle_calls(stmt.test, env)
            body_env = dict(env)
            self._process_body(stmt.body, body_env)
            else_env = dict(env)
            self._process_body(stmt.orelse, else_env)
            self._merge_env(env, [body_env, else_env])
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._handle_calls(stmt.iter, env)
            item = self._expr_label(stmt.iter, env)
            body_env = dict(env)
            self._bind_target(stmt.target, item, body_env)
            self._process_body(stmt.body, body_env)
            self._process_body(stmt.orelse, body_env)
            self._merge_env(env, [env, body_env])
        elif isinstance(stmt, ast.While):
            self._handle_calls(stmt.test, env)
            body_env = dict(env)
            self._process_body(stmt.body, body_env)
            self._process_body(stmt.orelse, body_env)
            self._merge_env(env, [env, body_env])
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._handle_calls(item.context_expr, env)
                label = self._expr_label(item.context_expr, env)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, label, env)
            self._process_body(stmt.body, env)
        elif isinstance(stmt, ast.Try):
            base_env = dict(env)
            self._process_body(stmt.body, env)
            variants = [dict(env)]
            for handler in stmt.handlers:
                handler_env = dict(base_env)
                if handler.name:
                    handler_env.pop(handler.name, None)
                self._process_body(handler.body, handler_env)
                variants.append(handler_env)
            if stmt.orelse:
                else_env = dict(env)
                self._process_body(stmt.orelse, else_env)
                variants.append(else_env)
            self._merge_env(env, variants)
            self._process_body(stmt.finalbody, env)
        elif isinstance(stmt, ast.Match):
            self._handle_calls(stmt.subject, env)
            subject = self._expr_label(stmt.subject, env)
            variants = [dict(env)]
            for case in stmt.cases:
                case_env = dict(env)
                for name in _pattern_names(case.pattern):
                    if subject is None:
                        case_env.pop(name, None)
                    else:
                        case_env[name] = subject
                self._process_body(case.body, case_env)
                variants.append(case_env)
            self._merge_env(env, variants)
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                self._kill_target(target, env)
        elif isinstance(stmt, (ast.Assert, ast.Raise)):
            self._handle_calls(stmt, env)
        else:
            self._handle_calls(stmt, env)

    def _merge_env(
        self,
        env: dict[str, TaintLabel],
        variants: list[dict[str, TaintLabel]],
    ) -> None:
        names: set[str] = set()
        for variant in variants:
            names.update(variant)
        merged: dict[str, TaintLabel] = {}
        for name in names:
            label = _merge_labels([variant.get(name) for variant in variants])
            if label is not None:
                merged[name] = label
        env.clear()
        env.update(merged)

    def _bind_value(
        self,
        target: ast.AST,
        value: ast.AST | None,
        env: dict[str, TaintLabel],
    ) -> None:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and isinstance(value, (ast.Tuple, ast.List))
            and len(target.elts) == len(value.elts)
        ):
            for target_item, value_item in zip(target.elts, value.elts, strict=True):
                self._bind_value(target_item, value_item, env)
            return
        label = self._expr_label(value, env)
        self._bind_target(target, label, env)

    def _clear_prefix(self, env: dict[str, TaintLabel], name: str) -> None:
        """Убирает метки вложенных атрибутов при перезаписи основы."""
        if not name:
            return
        prefix = f"{name}."
        for key in [item for item in env if item.startswith(prefix)]:
            env.pop(key, None)

    def _refresh_base(self, env: dict[str, TaintLabel], base: str) -> None:
        """Пересчитывает метку основы по оставшимся атрибутам."""
        if not base:
            return
        prefix = f"{base}."
        labels = [value for key, value in env.items() if key.startswith(prefix)]
        merged = _merge_labels(labels)
        if merged is None:
            env.pop(base, None)
        else:
            env[base] = merged

    def _bind_target(
        self,
        target: ast.AST,
        label: TaintLabel | None,
        env: dict[str, TaintLabel],
    ) -> None:
        if isinstance(target, ast.Name):
            self._clear_prefix(env, target.id)
            if label is None:
                env.pop(target.id, None)
            else:
                env[target.id] = label
        elif isinstance(target, ast.Attribute):
            key = _dotted_target(target)
            base = _dotted_target(target.value)
            if label is None:
                env.pop(key, None)
                self._refresh_base(env, base)
            else:
                env[key] = label
                if base:
                    env[base] = _merge_labels([env.get(base), label], origin=target) or label
        elif isinstance(target, ast.Subscript):
            base = _dotted_target(target.value)
            if base and label is not None:
                env[base] = _merge_labels([env.get(base), label], origin=target) or label
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._bind_target(item, label, env)
        elif isinstance(target, ast.Starred):
            self._bind_target(target.value, label, env)

    def _kill_target(self, target: ast.AST, env: dict[str, TaintLabel]) -> None:
        if isinstance(target, ast.Name):
            env.pop(target.id, None)
            self._clear_prefix(env, target.id)
        elif isinstance(target, ast.Attribute):
            key = _dotted_target(target)
            env.pop(key, None)
            self._refresh_base(env, _dotted_target(target.value))
        elif isinstance(target, ast.Subscript):
            env.pop(_dotted_target(target.value), None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._kill_target(item, env)

    def _call_argument_labels(
        self,
        call: ast.Call,
        env: dict[str, TaintLabel],
    ) -> list[TaintLabel | None]:
        labels: list[TaintLabel | None] = [self._expr_label(arg, env) for arg in call.args]
        labels.extend(self._expr_label(kw.value, env) for kw in call.keywords)
        return labels

    def _expr_label(
        self,
        node: ast.AST | None,
        env: dict[str, TaintLabel],
    ) -> TaintLabel | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            key = _dotted_target(node)
            if key and key in env:
                return env[key]
            return self._expr_label(node.value, env)
        if isinstance(node, ast.Subscript):
            base = _resolve_name(node.value, self.aliases)
            if base == "os.environ":
                entry = self.mappings.sources.get(base)
                if entry is None:
                    entry = self.mappings.sources.get("os.environ.get")
                if entry is not None:
                    return self._source_label(entry, node)
            key = _dotted_target(node)
            if key and key in env:
                return env[key]
            return self._expr_label(node.value, env)
        if isinstance(node, ast.Call):
            return self._call_label(node, env)
        if isinstance(node, ast.BinOp):
            return _merge_labels(
                [
                    self._expr_label(node.left, env),
                    self._expr_label(node.right, env),
                ],
                origin=node,
            )
        if isinstance(node, ast.BoolOp):
            return _merge_labels(
                [self._expr_label(value, env) for value in node.values],
                origin=node,
            )
        if isinstance(node, ast.Compare):
            parts = [node.left, *node.comparators]
            return _merge_labels(
                [self._expr_label(part, env) for part in parts],
                origin=node,
            )
        if isinstance(node, ast.JoinedStr):
            return _merge_labels(self._joined_labels(node.values, env), origin=node)
        if isinstance(node, ast.FormattedValue):
            return _merge_labels(
                [
                    self._expr_label(node.value, env),
                    self._expr_label(node.format_spec, env),
                ],
                origin=node,
            )
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge_labels(
                [self._expr_label(item, env) for item in node.elts],
                origin=node,
            )
        if isinstance(node, ast.Dict):
            parts = [*node.keys, *node.values]
            return _merge_labels(
                [self._expr_label(part, env) for part in parts],
                origin=node,
            )
        if isinstance(node, ast.Await):
            return self._expr_label(node.value, env)
        if isinstance(node, ast.NamedExpr):
            return self._expr_label(node.value, env)
        if isinstance(node, ast.IfExp):
            return _merge_labels(
                [
                    self._expr_label(node.body, env),
                    self._expr_label(node.orelse, env),
                ],
                origin=node,
            )
        if isinstance(node, ast.Starred):
            return self._expr_label(node.value, env)
        return None

    def _joined_labels(
        self,
        values: list[ast.expr],
        env: dict[str, TaintLabel],
    ) -> list[TaintLabel | None]:
        labels: list[TaintLabel | None] = []
        for value in values:
            if isinstance(value, ast.FormattedValue):
                labels.append(self._expr_label(value.value, env))
                labels.append(self._expr_label(value.format_spec, env))
            else:
                labels.append(self._expr_label(value, env))
        return labels

    def _call_label(
        self,
        node: ast.Call,
        env: dict[str, TaintLabel],
    ) -> TaintLabel | None:
        name = _resolve_name(node.func, self.aliases)
        source = self.mappings.sources.get(name)
        if source is not None:
            return self._source_label(source, node)

        carrier = self.mappings.carriers.get(name)
        if carrier is not None:
            predecessor = _merge_labels(self._call_argument_labels(node, env))
            if predecessor is None:
                return None
            return TaintLabel(
                kind="carrier",
                capability=carrier.capability,
                predecessor=predecessor,
                origin=node,
                flags=set(carrier.flags),
                confidence=carrier.confidence,
            )

        labels = self._call_argument_labels(node, env)
        if isinstance(node.func, ast.Attribute):
            labels.append(self._expr_label(node.func.value, env))
        return _merge_labels(labels, origin=node)

    def _source_label(self, entry: MappingEntry, node: ast.AST) -> TaintLabel:
        return TaintLabel(
            kind="source",
            capability=entry.capability,
            origin=node,
            flags=set(entry.flags),
            confidence=entry.confidence,
        )

    def _marked_arguments(
        self,
        call: ast.Call,
        env: dict[str, TaintLabel],
    ) -> list[tuple[int, TaintLabel]]:
        arguments: list[ast.AST] = [*call.args, *(kw.value for kw in call.keywords)]
        result: list[tuple[int, TaintLabel]] = []
        for index, argument in enumerate(arguments):
            label = self._expr_label(argument, env)
            if label is not None:
                result.append((index, label))
        return result

    def _mark_container_call(self, call: ast.Call, env: dict[str, TaintLabel]) -> None:
        """Помечает контейнер, если в метод добавлен помеченный элемент."""
        if not isinstance(call.func, ast.Attribute):
            return
        if call.func.attr not in CONTAINER_METHODS:
            return
        base = _dotted_target(call.func.value)
        if not base:
            return
        labels: list[TaintLabel | None] = [self._expr_label(arg, env) for arg in call.args]
        labels.extend(self._expr_label(kw.value, env) for kw in call.keywords)
        if not any(label is not None for label in labels):
            return
        merged = _merge_labels([env.get(base), *labels], origin=call)
        if merged is not None:
            env[base] = merged

    def _handle_calls(self, node: ast.AST, env: dict[str, TaintLabel]) -> None:
        for call in _iter_calls(node):
            name = _resolve_name(call.func, self.aliases)
            if name in DYNAMIC_EVAL_NAMES:
                line = self._location(call).line
                self.flags.append(f"dynamic_eval:{name}@{line}")
                for index, label in self._marked_arguments(call, env):
                    self._add_finding("DYNAMIC_EVAL", label, call, index)
            entry = self.mappings.sinks.get(name)
            if entry is not None:
                for index, label in self._marked_arguments(call, env):
                    self._add_finding(entry.capability, label, call, index)
            self._mark_container_call(call, env)

    def _add_finding(
        self,
        capability: str,
        label: TaintLabel,
        sink: ast.AST,
        argument_index: int,
    ) -> None:
        rule_id = f"flow:{capability}"
        severity: Severity = "high" if capability in HIGH_SEVERITY else "medium"
        sink_location = self._location(sink)

        chain: list[TaintLabel] = []
        current: TaintLabel | None = label
        while current is not None:
            chain.append(current)
            current = current.predecessor
        chain.reverse()
        kinds = {id(item.origin): item.kind for item in chain if item.origin is not None}
        capabilities = {
            id(item.origin): item.capability for item in chain if item.origin is not None
        }

        nodes: list[FlowNode] = []
        locations: list[Location] = []
        for index, node in enumerate(label.path()):
            location = self._location(node)
            kind = kinds.get(id(node), "node")
            node_id = f"n{index}:{location.line}:{location.col}"
            if kind == "source" and capabilities.get(id(node)):
                # Движок правил берёт отсюда действие источника.
                node_id = f"n{index}:{capabilities[id(node)]}:{location.line}:{location.col}"
            nodes.append(
                FlowNode(
                    id=node_id,
                    kind=kind,
                    location=location,
                )
            )
            locations.append(location)

        nodes.append(
            FlowNode(
                id=f"sink:{sink_location.line}:{sink_location.col}",
                kind="sink",
                location=sink_location,
            )
        )
        locations.append(sink_location)

        fragment = self._line_text(sink)
        finding = Finding(
            id=f"{rule_id}:{sink_location.line}:{sink_location.col}:{argument_index}",
            rule_id=rule_id,
            severity=severity,
            confidence=min(1.0, label.confidence * 0.9),
            paths=[
                EvidencePath(
                    nodes=nodes,
                    locations=list(locations),
                    minimal_fragment=fragment,
                )
            ],
            evidence="",
            locations=list(locations),
        )
        self.findings.append(finding)


def analyze_function(
    func_node: ast.AST,
    source_lines: list[str],
    base_line: int,
    mappings: Mappings,
    *,
    filename: str = "<python>",
    aliases: dict[str, str] | None = None,
) -> IntraFlowResult:
    """Прослеживает данные в теле одной функции или модуля."""
    if aliases is None:
        aliases: dict[str, str] = {}
        if source_lines:
            try:
                module_tree = ast.parse("\n".join(source_lines))
            except SyntaxError:
                module_tree = None
            if module_tree is not None:
                aliases.update(_collect_aliases(module_tree))
        aliases.update(_collect_aliases(func_node))
    walker = _FunctionFlow(source_lines, base_line, mappings, filename, aliases)
    return walker.run(func_node)


def analyze_unit(unit: CodeUnit, source: str, mappings: Mappings) -> IntraFlowResult:
    """Разбирает исходник единицы кода и прослеживает функции и модуль."""
    tree = ast.parse(source)
    lines = source.splitlines()
    base_line = unit.location.line
    aliases = _collect_aliases(tree)

    findings: list[Finding] = []
    flags: list[str] = []
    final_labels: dict[str, TaintLabel] = {}

    targets: list[tuple[str, ast.AST]] = [("<module>", tree)]
    functions = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    functions.sort(key=lambda node: (node.lineno, node.col_offset))
    targets.extend((node.name, node) for node in functions)

    for _name, node in targets:
        result = analyze_function(
            node,
            lines,
            base_line,
            mappings,
            filename=unit.path,
            aliases=aliases,
        )
        findings.extend(result.findings)
        flags.extend(result.incomplete_flags)
        final_labels.update(result.final_labels)

    findings.sort(
        key=lambda item: (
            item.locations[0].line if item.locations else 0,
            item.locations[0].col if item.locations else 0,
            item.rule_id,
            item.id,
        )
    )
    return IntraFlowResult(
        findings=findings,
        incomplete_flags=_dedupe(flags),
        final_labels=final_labels,
    )


def main(argv: list[str] | None = None) -> int:
    """Печатает находки по файлу: правило, важность, строки пути."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(
            "использование: python -m scan_core.core.flow.intra ФАЙЛ",
            file=sys.stderr,
        )
        return 2

    path = Path(args[0])
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"не удалось прочитать {path}: {exc}", file=sys.stderr)
        return 1

    mappings = load_mappings()
    unit = CodeUnit(
        id=path.name,
        artifact_id="",
        path=path.as_posix(),
        lang="python",
        location=Location(file=path.as_posix(), line=1, col=0),
    )
    result = analyze_unit(unit, source, mappings)
    for finding in result.findings:
        for evidence_path in finding.paths:
            lines = [location.line for location in evidence_path.locations]
            print(f"{finding.rule_id} {finding.severity} {lines}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
