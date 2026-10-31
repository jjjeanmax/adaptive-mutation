# Лаборатория статьи 2 — оценка состояния атаки

Единственный рабочий каталог статьи 2: **experiments/article2-attack-state-lab-v02**.
Он расширен вычислительной реализацией P0/P1, онлайн-наблюдателем и диагностикой.
Каталог experiments/lab02 был дубликатом этой лаборатории и удалён из текущей структуры.
Номер лаборатории — 02; редакция алгоритмического кода — r04; номер статьи — 2.
Новая редакция кода не означает новую статью и не создаёт новую лабораторию.

## Состав

- method.py: обучаемая оценка окна, матрицы переходов, объединение и подтверждение состояния.
- testbed.py: контролируемые HTTP-сервисы, штатный клиент, агент и изменение A/B.
- experiment.py: обучение, настройка, фиксация параметров и отдельная тестовая серия.
- online.py: вычисление P0/P1 во время запросов на общей временной шкале.
- diagnostics.py: ошибки на этапах наблюдения, объединения и подтверждения; сопоставление переходов.
- verify_saved.py: повторный расчёт сохранённых результатов без нового обучения.
- bridge_lab01.py, contracts.py: адаптер журналов первой лаборатории и выход StateEstimate.

Связь с первой лабораторией и ограничения интеграции: [LAB_LINKS.md](LAB_LINKS.md).
Параметры и результаты ранее выполненной технической проверки: [VERIFICATION.md](VERIFICATION.md).
История алгоритмических изменений: [CHANGELOG.md](CHANGELOG.md).
Исправление структуры и безопасное обновление локальной копии: [MIGRATION.md](MIGRATION.md).

## Запуск из main

Перед обновлением завершите активные опыты и сохраните их журналы.

```bash
cd ~/Desktop/adaptive-mutation
git switch main && git pull --ff-only origin main
cd experiments/article2-attack-state-lab-v02
mkdir -p results
docker compose build
docker compose run --rm lab python -m unittest discover -s tests -v

RUN="article2_$(date -u +%Y%m%dT%H%M%SZ)"
docker compose run --rm --user "$(id -u):$(id -g)" lab \
  python experiment.py --output "/data/$RUN" \
  --train-repeats 3 --validation-repeats 1 --test-repeats 2 \
  --duration 18 --stage-seconds 2 --action-interval 0.08 \
  --window 0.2 --context-seconds 1.0 --seed 852105 --online

docker compose run --rm lab python verify_saved.py "/data/$RUN"
docker compose version > "results/$RUN/compose_version.txt"
docker version > "results/$RUN/docker_version.txt"
docker compose config > "results/$RUN/compose_resolved.yaml"
docker image inspect adaptive-mutation-lab02:r04 > "results/$RUN/image_inspect.json"
tar -czf "${RUN}.tar.gz" "results/$RUN"
```

Это команда следующей серии, а не сообщение о выполненном Docker-эксперименте.
Актуальная конфигурация — compose.yaml. Старый запуск lab.py pilot относился к ранней
реализации; старый docker-compose.yml не смешивается с новой конфигурацией.
В Docker без установленного Git пропускаются только шесть тестов переноса локального
каталога; 63 теста вычислительной реализации от Git не зависят.

## Данные и воспроизводимость

Каждый новый опыт создаёт отдельный каталог results; существующие каталоги не
перезаписываются. plan.json, environment.json и source_snapshot фиксируют условия,
models.json — параметры до теста. prediction_traces.jsonl сохраняет промежуточные
вычисления; features и labels разделены. diagnostics, online_metrics и state_estimates
содержат разбор ошибок, временные показатели и выходной интерфейс.

examples/pilot_summary_local.json — неизменённый исторический пример раннего пилота,
а не результат r04. Результаты разных редакций не объединяются автоматически.
Прежние исходники доступны в истории Git; дополнительные каталоги лабораторий
ради хранения редакций не создаются. При этом игнорируемые локальные журналы не
хранятся автоматически в Git: их необходимо сохранять отдельно.

## Ограничения

Предоставленные тестовые учётные данные не являются эксплуатацией уязвимости.
A/B, peer и registry работают на разных портах 127.0.0.1 в одном процессе;
Docker запускает их внутри одного контейнера. HTTP 409 при переключении экземпляра
не равнозначен сетевому отключению старого IP в первой лаборатории.
Онлайн-таймер общий; удалённые датчики, распределённая доставка и синхронизация
нескольких машин не проверены. Преимущество P1 не гарантировано. Перенос файлов
не меняет экспериментальные результаты и не создаёт новый научный результат.
