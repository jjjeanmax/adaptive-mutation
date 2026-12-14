# Переносимый пересчёт MOLE

## Выполненная проверка

Анализатор запущен из каталога `external_analysis_v02/mole` с явными путями к трём входным файлам программы v0.1. Использован уже полученный кеш восьми label-Parquet; сетевые обращения не требовались. DuckDB 1.5.3 подключён из отдельного каталога зависимостей. Выход направлен в новый scratch-каталог, сохранённые результаты пакета не перезаписывались.

Все **пять** выходных файлов совпали с сохранёнными результатами **побайтно**, включая `analysis_result.json`. Анализатор, рисунки и корневые документы пакета этой проверкой не изменялись. Квитанция: [results/portable_reproduction_receipt.json](results/portable_reproduction_receipt.json).

## Запуск после получения репозитория

Из корня репозитория перейдите в каталог анализа:

```bash
cd experiments/article4-service-constraints-lab-v04/external_analysis_v02/mole
```

Относительные пути ниже рассчитаны именно для этого рабочего каталога. Три входных файла уже входят в соседнюю программу v0.1; дополнительное копирование в `mole/source` не требуется.

Для отдельного Python-окружения и отсутствующего кеша первичных таблиц:

```bash
python3 -m venv /tmp/article4_mole_repro_env
/tmp/article4_mole_repro_env/bin/python -m pip install -r requirements.txt
/tmp/article4_mole_repro_env/bin/python analyze_mole_labels.py \
  --source-audit ../../validation_program_v01/source_audits/open_sources_agent_data/mole_endpoint_audit.json \
  --prior-csv ../../validation_program_v01/source_audits/open_sources_agent_data/mole_endpoint_table.csv \
  --prior-daily-summary ../../validation_program_v01/source_audits/prior_lab02/mole/daily_result.json \
  --raw-dir /tmp/article4_mole_raw_labels \
  --output-dir /tmp/article4_mole_recomputed \
  --download
```

`--download` получает только отсутствующие восемь таблиц исходов закреплённой ревизии MOLE; суммарный размер этих файлов — 21 470 байт. Перед чтением проверяются их размеры и SHA-256. Полные события, транскрипты и программы стенда не загружаются. Для имеющегося кеша укажите его путь в `--raw-dir` и уберите `--download` — это полностью локальный пересчёт.

## Сравнение с сохранёнными результатами

В том же рабочем каталоге:

```bash
/tmp/article4_mole_repro_env/bin/python - <<'PY'
from pathlib import Path
import hashlib

reference = Path('results')
recomputed = Path('/tmp/article4_mole_recomputed')
names = [
    'analysis_result.json',
    'by_corpus.csv',
    'confidence_selection.csv',
    'account_clusters.csv',
    'labels_with_scope_and_clusters.csv',
]
for name in names:
    expected = (reference / name).read_bytes()
    actual = (recomputed / name).read_bytes()
    assert actual == expected, f'Byte mismatch: {name}'
    print(name, len(actual), hashlib.sha256(actual).hexdigest())
print('All five result files match byte for byte.')
PY
```

При другой версии читателя или изменении текста программы поля происхождения в JSON могут отличаться; это не следует скрывать удалением полей. Для выполненной здесь проверки использованы неизменённый анализатор и DuckDB 1.5.3, поэтому совпали все байты всех пяти файлов. Получение новых меток или смена исходной ревизии не являются воспроизведением данного результата.

## Точная команда выполненного локального запуска

Рабочий каталог:

```text
/workspace/scratch/57e402c506aa/repo/experiments/article4-service-constraints-lab-v04/external_analysis_v02/mole
```

```bash
PYTHONPATH="/workspace/scratch/57e402c506aa/mole_reliability/deps" \
  "$CODEX_PRIMARY_RUNTIME_PYTHON" analyze_mole_labels.py \
  --source-audit ../../validation_program_v01/source_audits/open_sources_agent_data/mole_endpoint_audit.json \
  --prior-csv ../../validation_program_v01/source_audits/open_sources_agent_data/mole_endpoint_table.csv \
  --prior-daily-summary ../../validation_program_v01/source_audits/prior_lab02/mole/daily_result.json \
  --raw-dir /workspace/scratch/57e402c506aa/mole_reliability/raw_labels \
  --output-dir /workspace/scratch/57e402c506aa/mole_portable_reproduction
```

Рисунки в этой проверке не перестраивались. Их воспроизводимый генератор `plot_sensitivity.py` использует сохранённый `results/analysis_result.json`; зависимости визуализации зафиксированы отдельно в `MANIFEST.json`.
