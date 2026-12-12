"""Проверки устойчивости и архитектуры проекта."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

CORE_DIR = ROOT / "scan_core" / "core"
FRONTENDS_DIR = ROOT / "scan_core" / "frontends"
ADAPTERS_DIR = ROOT / "scan_core" / "adapters"
APPS_SERVICES_DIRS = (ROOT / "apps", ROOT / "services")
PRODUCT_DIRS = (
    ROOT / "scan_core",
    ROOT / "services",
    ROOT / "apps",
    ROOT / "infra",
)
NOTEBOOK_CORPUS = ROOT / "data" / "corpus" / "notebook"

FORBIDDEN_IMPORT_PREFIXES = (
    "requests",
    "httpx",
    "socket",
    "subprocess",
    "urllib.request",
)
FORBIDDEN_CALL_NAMES = {
    "eval",
    "exec",
    "builtins.eval",
    "builtins.exec",
    "os.system",
}
FRONTEND_EXTERNAL_ALLOWED = ("tree_sitter", "tree_sitter_language_pack")


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _py_files(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    return sorted(directory.rglob("*.py"))


def _parse(path: Path) -> ast.AST:
    try:
        return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError) as exc:
        raise ValueError(f"{_relative(path)}: {exc}") from exc


def _package_parts(path: Path) -> list[str]:
    return list(path.relative_to(ROOT).with_suffix("").parts[:-1])


def _resolved_from(path: Path, node: ast.ImportFrom) -> str:
    if node.level == 0:
        return node.module or ""
    parts = _package_parts(path)
    keep = len(parts) - (node.level - 1)
    base_parts = parts[:keep] if keep > 0 else []
    if node.module:
        base_parts.extend(node.module.split("."))
    return ".".join(base_parts)


def _imported_modules(path: Path) -> list[str]:
    tree = _parse(path)
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _resolved_from(path, node)
            if base:
                modules.append(base)
            for alias in node.names:
                if alias.name == "*":
                    continue
                modules.append(f"{base}.{alias.name}" if base else alias.name)
    return modules


def _module_matches(module: str, prefix: str) -> bool:
    return module == prefix or module.startswith(f"{prefix}.")


def _is_stdlib(module: str) -> bool:
    root = module.split(".")[0]
    return root in sys.stdlib_module_names


def _check_core_imports() -> list[str]:
    forbidden = (
        "scan_core.frontends",
        "scan_core.adapters",
        "apps",
        "services",
    )
    problems: list[str] = []
    for path in _py_files(CORE_DIR):
        try:
            modules = _imported_modules(path)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        for module in modules:
            if any(_module_matches(module, prefix) for prefix in forbidden):
                problems.append(f"{_relative(path)}: core импортирует {module}")
    return problems


def _check_frontends_imports() -> list[str]:
    allowed = ("scan_core.core",)
    problems: list[str] = []
    for path in _py_files(FRONTENDS_DIR):
        try:
            modules = _imported_modules(path)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        for module in modules:
            if module.startswith("scan_core"):
                if not any(_module_matches(module, prefix) for prefix in allowed):
                    problems.append(f"{_relative(path)}: frontends импортирует {module}")
            elif not _is_stdlib(module) and not any(
                _module_matches(module, prefix) for prefix in FRONTEND_EXTERNAL_ALLOWED
            ):
                problems.append(f"{_relative(path)}: frontends импортирует внешний {module}")
    return problems


def _check_adapters_imports() -> list[str]:
    allowed = (
        "scan_core.core",
        "scan_core.frontends",
        "scan_core.adapters",
    )
    problems: list[str] = []
    for path in _py_files(ADAPTERS_DIR):
        try:
            modules = _imported_modules(path)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        for module in modules:
            if module.startswith("scan_core"):
                if not any(_module_matches(module, prefix) for prefix in allowed):
                    problems.append(f"{_relative(path)}: adapters импортирует {module}")
            elif not _is_stdlib(module):
                problems.append(f"{_relative(path)}: adapters импортирует внешний {module}")
    return problems


def _check_apps_services_imports() -> list[str]:
    problems: list[str] = []
    for directory in APPS_SERVICES_DIRS:
        for path in _py_files(directory):
            try:
                modules = _imported_modules(path)
            except ValueError as exc:
                problems.append(str(exc))
                continue
            for module in modules:
                if _module_matches(module, "tests") or _module_matches(module, "bench"):
                    problems.append(f"{_relative(path)}: импорт {module}")
    return problems


def _forbidden_import(module: str) -> bool:
    return any(_module_matches(module, prefix) for prefix in FORBIDDEN_IMPORT_PREFIXES)


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def _forbidden_call(name: str) -> bool:
    return name in FORBIDDEN_CALL_NAMES or name.startswith("subprocess.")


def _check_forbidden_constructs() -> list[str]:
    problems: list[str] = []
    for directory in PRODUCT_DIRS:
        for path in _py_files(directory):
            try:
                tree = _parse(path)
            except ValueError as exc:
                problems.append(str(exc))
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if _forbidden_import(alias.name):
                            problems.append(f"{_relative(path)}:{node.lineno}: импорт {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    base = _resolved_from(path, node)
                    if _forbidden_import(base):
                        problems.append(f"{_relative(path)}:{node.lineno}: импорт {base}")
                    if base == "urllib" and any(alias.name == "request" for alias in node.names):
                        problems.append(f"{_relative(path)}:{node.lineno}: импорт urllib.request")
                elif isinstance(node, ast.Call):
                    name = _dotted_name(node.func)
                    if _forbidden_call(name):
                        problems.append(f"{_relative(path)}:{node.lineno}: вызов {name}")
    return problems


def _is_name(node: ast.AST, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _is_main_value(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "__main__"


def _is_main_guard(test: ast.AST) -> bool:
    if (
        not isinstance(test, ast.Compare)
        or len(test.ops) != 1
        or not isinstance(test.ops[0], ast.Eq)
    ):
        return False
    left = test.left
    right = test.comparators[0]
    return (_is_name(left, "__name__") and _is_main_value(right)) or (
        _is_name(right, "__name__") and _is_main_value(left)
    )


def _is_print_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "print"
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "print"
        and isinstance(node.value, ast.Name)
        and node.value.id == "builtins"
    )


def _check_prints() -> list[str]:
    problems: list[str] = []
    for directory in PRODUCT_DIRS:
        for path in _py_files(directory):
            try:
                tree = _parse(path)
            except ValueError as exc:
                problems.append(str(exc))
                continue

            def visit(
                node: ast.AST,
                allowed: bool,
                file: Path = path,
            ) -> None:
                if isinstance(node, ast.If) and _is_main_guard(node.test):
                    for child in node.body:
                        visit(child, True)
                    for child in node.orelse:
                        visit(child, allowed)
                    return
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    inner_allowed = allowed or node.name == "main"
                    for child in node.decorator_list:
                        visit(child, allowed)
                    for default in node.args.defaults:
                        visit(default, allowed)
                    for default in node.args.kw_defaults:
                        if default is not None:
                            visit(default, allowed)
                    for child in node.body:
                        visit(child, inner_allowed)
                    return
                if isinstance(node, ast.Call) and _is_print_call(node.func) and not allowed:
                    problems.append(f"{_relative(file)}:{node.lineno}: print вне __main__")
                for child in ast.iter_child_nodes(node):
                    visit(child, allowed)

            visit(tree, False)
    return problems


def _check_notebook_determinism() -> list[str]:
    from scan_core.adapters.notebook import analyze, load

    paths = sorted(NOTEBOOK_CORPUS.rglob("*.ipynb"))
    if not paths:
        return [f"{_relative(NOTEBOOK_CORPUS)}: нет файлов .ipynb"]

    problems: list[str] = []
    for path in paths:
        try:
            first = analyze(load(path))
            second = analyze(load(path))
        except Exception as exc:  # noqa: BLE001
            problems.append(f"{_relative(path)}: {type(exc).__name__}: {exc}")
            continue
        first_json = json.dumps(
            [item.model_dump(mode="json") for item in first],
            ensure_ascii=False,
            sort_keys=True,
        )
        second_json = json.dumps(
            [item.model_dump(mode="json") for item in second],
            ensure_ascii=False,
            sort_keys=True,
        )
        if first_json != second_json:
            problems.append(f"{_relative(path)}: результаты различаются")
    return problems


CHECKS = (
    ("импорты: core", _check_core_imports),
    ("импорты: frontends", _check_frontends_imports),
    ("импорты: adapters", _check_adapters_imports),
    ("импорты: apps и services", _check_apps_services_imports),
    ("запрещённые конструкции", _check_forbidden_constructs),
    ("детерминизм ноутбуков", _check_notebook_determinism),
    ("print вне __main__", _check_prints),
)


def main() -> int:
    failed = False
    for name, check in CHECKS:
        problems = check()
        if problems:
            failed = True
            print(f"FAIL {name}: {'; '.join(problems)}")
        else:
            print(f"OK  {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
