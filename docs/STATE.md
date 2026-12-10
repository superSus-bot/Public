# Состояние проекта

Обновлено: 10.12.2026, после дня 2.

## Готово
- Подготовка: окружение `.venv`, установлены pydantic, pytest, ruff, pyyaml; проект зарегистрирован (`pip install -e .`).
- Каркас папок создан (`make_skeleton.py`), заглушки на местах.
- Дымовой тест `tests/test_smoke.py` проходит.
- README с представлением проекта написан.
- День 1: контракты данных в `scan_core/core/contracts.py` (pydantic v2, версия схемы, проверки значений).
- День 1: словарь из 11 действий в `capabilities/codes.yaml`, загрузчик `capabilities/loader.py` с проверками и понятными ошибками.
- День 1: тесты `tests/test_contracts.py` — валидация полей, круговой путь JSON, проверки загрузчика. pytest и ruff зелёные.
- День 2: разбор Python в `scan_core/frontends/python/parse.py` — функции и модуль целиком, сквозные номера строк с учётом `base_line`.
- День 2: таблицы `data/mappings/python.yaml` (источники, стоки, переносчики) и сопоставление вызовов в `scan_core/frontends/python/match.py`: псевдонимы импортов, `os.environ["KEY"]`, запуск через `python -m`.
- День 2: образец `data/corpus/py/leak_simple.py` и тесты `tests/test_python_frontend.py`; pytest и ruff зелёные.

## Дальше по плану
- День 3: прослеживание внутри функции.

## Известные проблемы
- Нет.

## Принятые решения
- tree-sitter отложен до недели 2 (неделе 1 не нужен).
- `os.environ["KEY"]` считается источником `os.environ`; действие и уверенность берутся из записи `os.environ.get`.
- Корневой `main.py` удалён как лишний (CLI будет в `apps/cli/main.py`).
