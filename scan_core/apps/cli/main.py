"""Командная строка Aardvark."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from scan_core.services.orchestrator import analyze_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan",
        description="Локальная проверка маленьких программ",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="проверить файл и вывести JSON-отчёт")
    analyze.add_argument("file", type=Path, help="путь к файлу")
    analyze.add_argument("-o", "--output", type=Path, help="записать отчёт в файл")
    analyze.add_argument("--pretty", action="store_true", help="печатать JSON с отступами")

    report = subparsers.add_parser("report", help="показать краткое резюме по файлу")
    report.add_argument("file", type=Path, help="путь к файлу")

    return parser


def _cmd_analyze(args: argparse.Namespace) -> int:
    report = analyze_file(args.file)
    indent = 2 if args.pretty else None
    payload = report.model_dump_json(exclude_none=True, indent=indent)
    if args.output is not None:
        args.output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload + "\n")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    report = analyze_file(args.file)
    sys.stdout.write(f"Оценка риска: {report.score.value:g} из 100\n")
    if report.score.explanation:
        sys.stdout.write(f"Объяснение: {report.score.explanation}\n")
    sys.stdout.write(f"Находок: {len(report.findings)}\n")
    for finding in report.findings:
        line = finding.locations[0].line if finding.locations else 0
        sys.stdout.write(f"- {finding.severity}, строка {line}: {finding.evidence}\n")
    if report.incomplete_flags:
        sys.stdout.write("Неполнота: " + ", ".join(report.incomplete_flags) + "\n")
    return 0


def _use_utf8_output() -> None:
    """Печатает в UTF-8 независимо от кодовой страницы Windows."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Точка входа: 0 при успехе, 1 при ошибке."""
    _use_utf8_output()
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {"analyze": _cmd_analyze, "report": _cmd_report}
    try:
        return handlers[args.command](args)
    except Exception as exc:  # noqa: BLE001 - ошибку показываем пользователю
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
