# Пассивное воспроизведение анализа SOC-RL

## Что воспроизводится

Чтение опубликованных таблиц, проверки согласованности, описательные сравнения первых назначений, поддержка последовательных правил, расхождение опубликованных эвристик и независимая рациональная проверка весов. Программы окружения из архива не импортируются и не выполняются. Защитные воздействия, генерация трафика и новые опыты не запускаются.

Команды ниже предназначены для Bash и запускаются **из каталога `external_analysis_v02`**. Требуются Python 3.9 или новее и системная библиотека `libarchive`, доступная через `ctypes.util.find_library("archive")`. Статистические скрипты используют стандартную библиотеку Python; дополнительных Python-пакетов не требуется.

## Закреплённый источник

- Запись: <https://zenodo.org/records/23612021>.
- Архив: `SOC-RL-review.7z`, 753 483 байта.
- SHA-256: `99883bdccd56d66fccfcb3bf36432179fd6a7ee2bfcd44e3c368cdc60305483c`.
- Прямой источник: <https://zenodo.org/records/23612021/files/SOC-RL-review.7z?download=1>.

Проверка SHA-256 обязательна и выполняется до чтения архива. `--download` использует только указанный закреплённый URL и только при отсутствии локального архива. Существующий файл с другой суммой не заменяется; скрипт завершает работу с ошибкой.

## 1. Восстановление выбранных исходных файлов

Создать отдельный рабочий каталог и получить закреплённый архив:

```bash
socrl_work="$(mktemp -d -t socrl-reproduction.XXXXXX)"
python3 socrl/extract_source.py \
  "$socrl_work/SOC-RL-review.7z" \
  "$socrl_work/source" \
  --download
```

Если архив уже имеется, вместо предыдущего вызова использовать его путь и опустить `--download`:

```bash
python3 socrl/extract_source.py \
  /absolute/path/to/SOC-RL-review.7z \
  "$socrl_work/source"
```

Обе формы имеют переносимый интерфейс: `archive output-dir [--download]`. Извлекаются 37 выбранных файлов. Архивные Python-файлы сохраняются как `.py.txt`; они используются только для статической сверки определений. Разрешены только относительные пути внутри корня `SOC-RL-review`; выход из каталога назначения и извлечение ссылок не допускаются. `extraction_manifest.json` содержит относительные пути, размеры и SHA-256 извлечённых файлов.

## 2. Один повторный анализ

Сохранённый анализ и независимая проверка используют структуру `analyze_socrl_passive.py` рядом с `results/`. Для повторного расчёта создаётся точная копия нашего анализатора в рабочем каталоге:

```bash
mkdir -p "$socrl_work/analysis"
cp socrl/analyze_socrl_passive.py "$socrl_work/analysis/analyze_socrl_passive.py"

python3 "$socrl_work/analysis/analyze_socrl_passive.py" \
  "$socrl_work/source/SOC-RL-review/dataset/rl_dataset" \
  "$socrl_work/analysis/results"

python3 socrl/audit_consistency.py \
  "$socrl_work/source/SOC-RL-review" \
  "$socrl_work/analysis/results/consistency_audit.json"

python3 socrl/compare_published_rules.py \
  "$socrl_work/source/SOC-RL-review/dataset/rl_dataset" \
  "$socrl_work/analysis/results"

python3 socrl/review_stats_support.py \
  "$socrl_work/source/SOC-RL-review/dataset/rl_dataset" \
  "$socrl_work/analysis" \
  "$socrl_work/analysis/results/independent_support_review.json"
```

Анализатор читает только шесть первичных `dataset/rl_dataset/*/transitions.csv` и метаданные. `results/transitions.csv` из исходного архива не добавляется: он повторяет наблюдения с другой редакцией reward. Файл `compare_published_rules.py` импортирует только наш пассивный анализатор из пакета, а не программы исходного окружения.

## 3. Сравнение результатов

Проверить побайтовое совпадение всех десяти детерминированных CSV с закреплёнными результатами:

```bash
python3 - "$socrl_work/analysis/results" socrl/results <<'PY'
from pathlib import Path
import hashlib
import json
import sys

actual = Path(sys.argv[1])
expected = Path(sys.argv[2])
checked = []
for path in sorted(expected.glob("*.csv")):
    original = path.read_bytes()
    reproduced = (actual / path.name).read_bytes()
    if original != reproduced:
        raise SystemExit("Mismatch: " + path.name)
    checked.append({"file": path.name,
                    "sha256": hashlib.sha256(reproduced).hexdigest()})
if len(checked) != 10:
    raise SystemExit("Unexpected number of reference CSV files")
review = json.loads((actual / "independent_support_review.json").read_text())
if (review["mismatches"] or review["support_rows"] != 210
        or review["checked_numeric_cells"] != 2310):
    raise SystemExit("Independent support review failed")
print(json.dumps({"csv_files_identical": len(checked), "files": checked,
                  "rational_review_mismatches": review["mismatches"],
                  "max_absolute_difference": review["max_absolute_difference"]},
                 ensure_ascii=False, indent=2))
PY
```

JSON-отчёты дополнительно содержат технические сведения о Python и расположении файлов. На другой машине такие поля могут различаться, сохраняя одинаковые исходные контрольные суммы и числовые результаты. В независимой проверке путь к источнику является метаданными, а не частью оценивания.

## Фактически выполненная проверка этого пакета

В отдельном временном каталоге выполнено одно восстановление из уже имевшегося закреплённого архива и один повторный запуск анализа. Ветка скачивания при этой проверке не использовалась. Результат зафиксирован в `results/reproduction_receipt.json`:

- 37 выбранных файлов извлечены после проверки SHA-256;
- все 10 детерминированных CSV совпали побайтно;
- `analysis_summary.json`, `consistency_audit.json` и `published_rule_disagreement.json` совпали по содержимому;
- независимая проверка совпала после нормализации только префиксов локальных путей;
- 210 строк и 2 310 значений независимо проверены через Fraction: расхождений сверх 1e-12 нет;
- максимальное абсолютное отличие рационального пересчёта от результата с плавающей точкой: 1.7053025658242404e-13;
- закреплённые анализатор, проверяющий скрипт, проверка согласованности и сравнение эвристик не изменились.

Эта проверка подтверждает воспроизводимость опубликованного вторичного анализа. Она не устанавливает истинность первичных сетевых событий, независимость эпизодов, конечный исход вредоносной цели или эффект нашей MTD.
