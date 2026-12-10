"""Метки заражения данных при прослеживании."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Literal

LabelKind = Literal["source", "carrier"]


@dataclass
class TaintLabel:
    """Метка источника или переносчика с цепочкой предшественников."""

    kind: LabelKind
    capability: str
    predecessor: TaintLabel | None = None
    origin: ast.AST | None = None
    flags: set[str] = field(default_factory=set)
    confidence: float = 1.0

    def path(self) -> list[ast.AST]:
        """Возвращает узлы от источника к текущей метке в прямом порядке."""
        nodes: list[ast.AST] = []
        seen: set[int] = set()
        current: TaintLabel | None = self
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            if current.origin is not None:
                nodes.append(current.origin)
            current = current.predecessor
        nodes.reverse()
        return nodes
