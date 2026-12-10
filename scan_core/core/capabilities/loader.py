"""Загрузчик словаря действий."""

from pathlib import Path

import yaml

from scan_core.core.contracts import Capability

SEVERITIES = {"low", "medium", "high"}


def load_codes(path: Path | None = None) -> dict[str, Capability]:
    """Читает codes.yaml и возвращает словарь код -> Capability."""
    path = path or Path(__file__).with_name("codes.yaml")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{path.name}: не удалось прочитать файл: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"{path.name}: ошибка разбора YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"{path.name}: ожидался словарь верхнего уровня")  # noqa: TRY004
    if not raw.get("schema_version"):
        raise ValueError(f"{path.name}: отсутствует schema_version")

    categories = raw.get("categories")
    if not isinstance(categories, list) or not categories:
        raise ValueError(f"{path.name}: список categories пуст или отсутствует")

    capabilities = raw.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        raise ValueError(f"{path.name}: список capabilities пуст или отсутствует")

    result: dict[str, Capability] = {}
    for index, item in enumerate(capabilities, start=1):
        where = f"{path.name}: capabilities[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where}: ожидался словарь")  # noqa: TRY004
        code = item.get("code")
        if not isinstance(code, str) or not code.strip():
            raise ValueError(f"{where}: пустой code")
        where = f"{path.name}: код {code}"
        if code in result:
            raise ValueError(f"{where}: повторяющийся код")
        category = item.get("category")
        if category not in categories:
            raise ValueError(f"{where}: категория {category!r} отсутствует в categories")
        severity = item.get("severity")
        if severity not in SEVERITIES:
            raise ValueError(f"{where}: severity {severity!r} не из low/medium/high")
        description = item.get("description")
        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"{where}: пустое description")
        result[code] = Capability(
            code=code,
            category=category,
            severity=severity,
            description=description,
        )
    return result
