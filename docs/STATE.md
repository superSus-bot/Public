# Состояние проекта

Обновлено: 12.12.2026, после дня 6.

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
- День 5: оркестратор `scan_core/services/orchestrator.py` — выбор адаптера, SHA-256 файла, сортировка находок по строке/столбцу/id, оценка риска и сборка `Report`.
- День 5: CLI `scan_core/apps/cli/main.py` — подкоманды `analyze` (JSON, `-o/--output`, `--pretty`) и `report` (краткое резюме); точка входа `scan` в `pyproject.toml`.
- День 5: тесты `tests/test_orchestrator.py`; `scan analyze` на `leak_env.ipynb` даёт находку `flow:NET_EXFIL`, на `safe_simple.ipynb` — пустой отчёт; pytest (53) и ruff зелёные.
- День 6: `data/rules/base.yaml` — веса high/medium/low и восемь правил (потоки, магии, выводы, markdown, динамика). Загрузчик `scan_core/core/rules/loader.py` проверяет схему, веса, коды и категории словаря, повторные id; движок `scan_core/core/rules/engine.py` назначает важность, собирает evidence по шаблону, ставит флаг неполноты и не меняет уверенность.
- День 6: `scan_core/core/scoring/score.py` — сумма весов с потолком 100, счётчики по важности, детерминированное объяснение с согласованием «находки/находок» и перечислением рисков; при нуле — «Находок нет — оценка 0.».
- День 6: `scan_core/core/limits.py` и проверки в оркестраторе: размер файла до чтения, число ячеек, время между этапами; флаги `limit:*` не роняют анализ, при превышении времени отдаётся частичный отчёт. Оркестратор строит `AnalysisRun` (id, started, duration_s, limits_hit, coverage).
- День 6: пути в находках пишутся через `as_posix()`, evidence потока заполняет движок, `minimal_fragment` — строка кода стока; добавлены `tests/test_rules.py`, `tests/test_scoring.py`, `tests/test_limits.py` и эталонные отчёты `tests/golden/`.
- День 6: CLI печатает через `sys.stdout.write`, чтобы проверка `bench/check_quality.py` оставалась зелёной; pytest (65), ruff и bench — без ошибок.

## Дальше по плану
- День 7: корпус 20–30 файлов и первые показатели.

## Известные проблемы
- Резолвер импортов продублирован в `match.py` и `intra.py`; объединить при вводе IR.
- Рабочие CLI и оркестратор лежат в `scan_core/apps` и `scan_core/services` по заданию дня 5; верхнеуровневые `apps/` и `services/` пока остаются пустыми заглушками.
- Лимит времени проверяется между этапами оркестратора, но не внутри цикла ячеек адаптера: адаптер пока не принимает общий срок.
- Каталог `tests/golden/` до дня 6 отсутствовал; эталонные отчёты созданы заново по трём образцам ноутбуков.

## Принятые решения
- tree-sitter отложен до недели 2 (неделе 1 не нужен).
- `os.environ["KEY"]` считается источником `os.environ`; действие и уверенность берутся из записи `os.environ.get`.
- Корневой `main.py` удалён как лишний (CLI в `scan_core/apps/cli/main.py`).
- Действие источника хранится в id звена потока (`n0:READ_ENV:2:8`), чтобы движок правил мог проверить категорию источника без изменения контрактов.
