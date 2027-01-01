# Как воспроизвести раннюю серию

Для 240 испытаний статьи 1 используйте [отдельный исполнитель и пересчёт](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/README.md). Сценарий [run_repeated_trials.sh](run_repeated_trials.sh) воспроизводит ранние 90 испытаний. Каждый клиент работает в своей серии.

| Программа | Что делает |
|---|---|
| [agent_cached.py](agent_cached.py) | Сохраняет полученный адрес |
| [agent_adaptive.py](agent_adaptive.py) | Повторно запрашивает адрес по имени после неудачи |
| [legit_load.py](legit_load.py) | Обращается через шлюз |
| [reset_to_a.sh](reset_to_a.sh) и [mutate_to_b.sh](mutate_to_b.sh) | Возвращают исходное состояние и переключают службу |
| [analyze_repeated_trials.py](analyze_repeated_trials.py) | Сопоставляет журналы и границы переключения |

## Пересчёт по сохранённым данным

Работайте в отдельной копии каталога лаборатории. Анализатор записывает две сводки в `results/`. Выполняйте команды из каталога с файлом `docker-compose.yml`. Для пересчёта достаточно Python 3 и оболочки Bash.

```bash
MUTATE_AFTER_FILTER=5 EXPECTED_TRIALS=60 python3 scripts/analyze_repeated_trials.py
```

Сверьте [сводку по сценариям](../results/summary_scenarios.csv) с [сохранённой копией](../results/published/20261003-repeat30/summary_scenarios.csv). Фильтры оставляют 30 испытаний каждого вида и исключают шесть пробных.

## Повторное испытание на изолированном стенде

Нужны Linux, Docker с Compose и свободная сеть стенда `adaptive_mtd_lab`. Используйте отдельную копию с пустым каталогом `results/`, чтобы не смешать серии. Убедитесь, что имена контейнеров из [конфигурации](../docker-compose.yml) свободны.

```bash
chmod +x scripts/*.sh
docker compose up -d --build
curl http://127.0.0.1:18080/resource
```

После ответа экземпляра A запустите серию. Смена происходит через 5 с, каждый клиент выполняет 60 обращений с паузой 0,5 с. После завершения выполните пересчёт по команде выше.

```bash
RUNS=30 TRIALS=60 SLEEP=0.5 MUTATE_AFTER=5 ./scripts/run_repeated_trials.sh
docker compose down
```

В [исходной инструкции](https://github.com/jjjeanmax/adaptive-mutation/blob/d96313353f6e47c242a11d49dd90b03bd66f5f2f/experiments/adaptive-mtd-lab-v01/README.md) приведены отдельные запуски клиентов. [К описанию лаборатории](../README.md).
