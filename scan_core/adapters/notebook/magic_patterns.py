"""Шаблоны магий и опасного содержимого ноутбуков."""

import re

MAGIC_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"^\s*!\s*"),
        "EXEC",
        "Команда оболочки через !",
    ),
    (
        re.compile(r"^\s*%%\s*(bash|sh|script|powershell|cmd)", re.IGNORECASE),
        "EXEC",
        "Ячейка-оболочка",
    ),
    (
        re.compile(r"get_ipython\(\)\s*\.\s*system\s*\("),
        "EXEC",
        "Вызов через get_ipython().system",
    ),
    (
        re.compile(r"get_ipython\(\)\s*\.\s*run_line_magic\s*\(\s*['\"](bash|sh|script)"),
        "EXEC",
        "Магия оболочки",
    ),
]

OUTPUT_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(
            r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*"
            r"['\"]?[A-Za-z0-9_\-]{16,}['\"]?"
        ),
        "READ_ENV",
        "Похоже на секрет в выводе",
    ),
    (
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "READ_ENV",
        "Ключ доступа AWS в выводе",
    ),
    (
        re.compile(r"-----BEGIN\s+(RSA|DSA|EC|OPENSSH)?\s*PRIVATE KEY-----"),
        "READ_FS",
        "Закрытый ключ в выводе",
    ),
]

HTML_DANGER_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"<script", re.IGNORECASE), "Тег script"),
    (re.compile(r"on\w+\s*=", re.IGNORECASE), "Обработчик события"),
    (re.compile(r"javascript:", re.IGNORECASE), "Ссылка javascript:"),
]
