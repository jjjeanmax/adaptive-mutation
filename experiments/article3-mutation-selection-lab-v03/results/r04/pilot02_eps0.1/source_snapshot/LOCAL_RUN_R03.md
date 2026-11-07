# Lab03 r03 — локальный запуск и скриншоты

Исходники лаборатории и протоколы сохранены без изменения, чтобы не нарушать SHA-256 зарегистрированной серии от 03.11.2026. Этот файл и `restore_evidence.py` добавлены **после** регистрации серии. Лаборатория воспроизводит локальные HTTP-запросы по адресу `127.0.0.1`. Внешних целей нет.

## 1. Получить репозиторий (Linux / Kali)

```bash
# Если репозиторий уже клонирован:
cd ~/adaptive-mutation
git checkout main
git pull --ff-only origin main

# Если клона ещё нет:
# git clone https://github.com/jjjeanmax/adaptive-mutation.git
# cd adaptive-mutation

cd experiments/article3-mutation-selection-lab-v03
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Возможна работа на более новых интерпретаторах, но зарегистрированная серия выполнена на CPython 3.12.14. Если `python3.12` не найден, **не заменять его молча другой версией**, а сообщить фактический вывод `python3 --version`.

## 2. Проверить код и восстановить исторические результаты

```bash
python -m unittest discover -s tests -p 'test_*.py' -v 2>&1 | tee lab03_unittest.log
python restore_evidence.py --check-only | tee lab03_archive_check.log
python restore_evidence.py | tee lab03_archive_restore.log
```

Ожидается **63 теста**, результат `OK`. Контрольная сумма исходного ZIP: `88cca21cfaffc76a447f2e5b3421751a13c8ad0059ae265903937c7a3ba1f479`. Скрипт восстанавливает **только** `results/` из 12 частей архива `evidence/lab03_r03.zip.part00` … `.part11`; источники в каталоге не перезаписываются. Повторный вызов безопасен для идентичных результатов и запрещён при расхождении байтов.

## 3. Новый эксперимент на своём компьютере

Не выполнять в существующую директорию `results/transfer_check_20261103_r03`: она содержит зафиксированные исходные результаты. Использовать новую отметку времени, не менять параметры после фиксации.

```bash
OUT="results/local_transfer_$(date -u +%Y%m%dT%H%M%SZ)"
echo "Результаты: $OUT"
python run_transfer_check.py freeze "$OUT" | tee lab03_freeze.log
python run_transfer_check.py collect "$OUT" | tee lab03_collect.log
python run_transfer_check.py verify "$OUT" | tee lab03_verify.log
python audit_r03_frozen.py "$OUT" "$OUT/frozen_replay_check.json" | tee lab03_audit.log
```

В этом техническом опыте 12 HTTP-эпизодов: два случая (`endpoint_cached`/`binding_cached`), три политики (`P0`, `PI_gated`, `Prule_gated`) и два повтора. Каждая регистрация содержит рассчитанную оценку `S_t` до управляющего решения. Воспроизведение **не является** доказательством точности оценки состояния или преимущества PI.

## 4. Скриншоты для совместного анализа

Отправь скриншоты следующих фрагментов терминала:

1. `git log -1 --oneline`, `python --version` и успешная установка зависимостей.
2. Окончание `lab03_unittest.log`: строка `Ran 63 tests` и `OK`.
3. `lab03_archive_check.log` и `lab03_archive_restore.log`: `status: verified`, контрольная сумма и количество восстановленных файлов.
4. `lab03_freeze.log` и несколько строк `lab03_collect.log`: фиксация протокола и эпизоды с `q`, `gate`, `action`, `goal`.
5. `lab03_verify.log` и `lab03_audit.log`: 12 эпизодов, категории действий, `verification_issues: []`, `maximum_array_error: 0.0`.

Также пришли саму папку **нового** `results/local_transfer_.../` в ZIP либо как архив логов — скриншоты удобны для первичной проверки, но численные данные должны проверяться по JSON. Не изменяй исходные записи и не заменяй неудачные эпизоды.

## 5. Важная граница доказательства

Текущий gate проверяет техническую пригодность оценки состояния, но при всех известных `q=0..5` использует одинаковое правило допуска. Сам класс состояния ещё не меняет ранжирование мутаций. На существующем простом каталоге PI и Prule эквивалентны. Достижение серверной цели во всех зарегистрированных эпизодах не подтверждает эффективность защитного подавления. Содержательное использование состояния потребует нового протокола и независимой разметки в следующей серии.
