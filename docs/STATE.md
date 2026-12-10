# Состояние проекта

Обновлено: 10.12.2026, после дня 4 и проверки качества.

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
- День 3: таблицы источников, стоков и переносчиков перенесены в ядро `scan_core/core/capabilities/mappings.py`; `match.py` импортирует загрузчик оттуда.
- День 3: метки `TaintLabel` в `scan_core/core/flow/labels.py` и прослеживание внутри функции `scan_core/core/flow/intra.py`: обход сверху вниз, снятие метки при присваивании, слияние операндов, стоки, флаги для `eval`/`exec`/`compile`/`__import__`.
- День 3: запуск `python -m scan_core.core.flow.intra ФАЙЛ` печатает правило, важность и строки пути; образец `data/corpus/py/leak_base64.py`; тесты `tests/test_flow_intra.py`; pytest и ruff зелёные.
- День 4: адаптер Jupyter `scan_core/adapters/notebook/adapter.py` — `detect`, `load`, `analyze`: ячейки, магии оболочки, секреты в выводах, опасный HTML и markdown; шаблоны в `magic_patterns.py`.
- День 4: образцы `safe_simple.ipynb`, `leak_env.ipynb`, `magic_exec.ipynb` и тесты `tests/test_notebook_adapter.py`; pytest и ruff зелёные.
- День 4, проверка качества: `tests/test_notebook_robustness.py` — битый JSON, пустые ячейки, строковые `source` и `outputs.text`, `raw`-ячейки, выводы только с картинкой, магии, детерминизм и вложенный поиск ноутбуков.
- День 4, проверка качества: `scan_core/adapters/notebook/adapter.py` теперь находит `.ipynb` во вложенных папках; `bench/check_quality.py` проверяет направления импортов, запрещённые вызовы и импорты, детерминизм ноутбуков и `print` вне `__main__`; все проверки `OK`.

## Дальше по плану
- День 5: CLI и JSON-отчёт + золотые тесты.

## Известные проблемы
- Резолвер импортов продублирован в `match.py` и `intra.py`; объединить при вводе IR.

## Принятые решения
- tree-sitter отложен до недели 2 (неделе 1 не нужен).
- `os.environ["KEY"]` считается источником `os.environ`; действие и уверенность берутся из записи `os.environ.get`.
- Корневой `main.py` удалён как лишний (CLI будет в `apps/cli/main.py`).
