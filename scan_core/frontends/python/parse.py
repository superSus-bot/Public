"""Разбор Python в функции для последующего прослеживания."""

import ast
from dataclasses import dataclass


@dataclass
class ParsedFunction:
    """Функция (или весь модуль), подготовленная к анализу."""

    name: str
    node: ast.AST
    source_lines: list[str]
    start_line: int


def parse_python(source: str, base_line: int = 1) -> list[ParsedFunction]:
    """Разбирает исходник и возвращает функции либо модуль целиком."""
    tree = ast.parse(source)
    lines = source.splitlines()

    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    if not functions:
        return [
            ParsedFunction(
                name="<module>",
                node=tree,
                source_lines=lines,
                start_line=base_line,
            )
        ]

    functions.sort(key=lambda node: node.lineno)
    result: list[ParsedFunction] = []
    for node in functions:
        start = node.lineno - 1
        end = node.end_lineno or node.lineno
        result.append(
            ParsedFunction(
                name=node.name,
                node=node,
                source_lines=lines[start:end],
                start_line=node.lineno + base_line - 1,
            )
        )
    return result
