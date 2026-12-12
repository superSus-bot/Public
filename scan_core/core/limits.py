"""Лимиты анализа: размер, объём, итерации и время."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

FILE_SIZE = "limit:file_size"
CELLS = "limit:cells"
LINES = "limit:lines"
ITERATIONS = "limit:iterations"
TIME = "limit:time"


@dataclass
class Limits:
    """Значения лимитов по умолчанию."""

    max_bytes: int = 5_000_000
    max_cells: int = 2000
    max_lines: int = 200_000
    max_iters: int = 10_000
    timeout_s: float = 10.0


def check_file_size(path: Path | str, limits: Limits) -> str | None:
    """Флаг, если файл больше допустимого размера."""
    try:
        size = Path(path).stat().st_size
    except OSError:
        return None
    return FILE_SIZE if size > limits.max_bytes else None


def check_cells(count: int, limits: Limits) -> str | None:
    """Флаг, если ячеек больше допустимого."""
    return CELLS if count > limits.max_cells else None


def check_lines(count: int, limits: Limits) -> str | None:
    """Флаг, если строк больше допустимого."""
    return LINES if count > limits.max_lines else None


def check_iterations(count: int, limits: Limits) -> str | None:
    """Флаг, если итераций больше допустимого."""
    return ITERATIONS if count > limits.max_iters else None


def check_time(started: float, limits: Limits, now: float | None = None) -> str | None:
    """Флаг, если с момента started прошло больше допустимого времени."""
    current = time.monotonic() if now is None else now
    return TIME if current - started > limits.timeout_s else None
