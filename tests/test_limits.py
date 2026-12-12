import json
from pathlib import Path

from scan_core.core.limits import Limits
from scan_core.services.orchestrator import analyze, analyze_file


def _write_notebook(path: Path, cells_count: int) -> Path:
    cells = [
        {
            "cell_type": "markdown",
            "metadata": {},
            "source": [f"ячейка {index}\n"],
        }
        for index in range(cells_count)
    ]
    notebook = {
        "cells": cells,
        "metadata": {"kernelspec": {"name": "python3"}},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    path.write_text(json.dumps(notebook), encoding="utf-8")
    return path


def test_large_file_gives_size_flag_without_exception(tmp_path):
    path = tmp_path / "big.ipynb"
    path.write_bytes(b"0" * 6_000_000)

    report = analyze_file(path)

    assert report.findings == []
    assert report.score.value == 0.0
    assert "limit:file_size" in report.incomplete_flags


def test_too_many_cells_gives_cells_flag(tmp_path):
    path = _write_notebook(tmp_path / "many.ipynb", 2)

    report, run = analyze(path, limits=Limits(max_cells=1))

    assert "limit:cells" in report.incomplete_flags
    assert "limit:cells" in run.limits_hit
