# Состояние проекта

Обновлено: <дата>, после завершения подготовки.

## Готово
- Подготовка: окружение `.venv`, установлены pydantic, pytest, ruff, pyyaml; проект зарегистрирован (`pip install -e .`).
- Каркас папок создан (`make_skeleton.py`), заглушки на местах.
- Дымовой тест `tests/test_smoke.py` проходит.
- README с представлением проекта написан.

## Дальше по плану
- День 1: `scan_core/core/contracts.py`, `capabilities/codes.yaml`, `capabilities/loader.py`, `tests/test_contracts.py`. Критерий: pytest зелёный, модели валидируют и отклоняют плохие значения.

## Известные проблемы
- Нет.

## Принятые решения
- tree-sitter отложен до недели 2 (неделе 1 не нужен).
- Корневой `main.py` удалён как лишний (CLI будет в `apps/cli/main.py`).