# Лаборатория 1. Как смена адреса влияет на доступность службы

Что произойдёт, если служба сохранит имя, но переедет на другой сетевой адрес? Клиент может продолжить обращаться по старому адресу или снова запросить его по имени. В статье 1 проверяем, как от этого выбора зависит длительность перерыва и сколько обращений в это время теряет штатный пользователь.

**Для проверки статьи** откройте [комплект основной серии 51331828409](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/README.md), [исполнитель и расчёты](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/README.md) и [таблицы результатов](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/main_51331828409/TABLES.md). Ссылки закреплены за ревизией `78965d78`. Программы в текущей папке воспроизводят раннюю серию.

| Где искать | В этой папке | Основная серия |
|---|---|---|
| [Службы](services/README.md) | Два экземпляра и общий шлюз | [Измерительная служба и конфигурация](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/executor/stand/docker-compose.yml) |
| [Сценарии](scripts/README.md) | Три клиента работают по очереди | [Исполнитель парных испытаний](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/executor/a1exec.py) |
| [Результаты](results/README.md) | 90 испытаний, ещё 6 пробных исключены | [120 пар по двум режимам](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/main_51331828409/pairs.csv) |
| Проверка | [Сводка ранней серии](results/summary_scenarios.csv) | [Показатели статьи и их источники](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/INDICATORS.md) |

## Основная серия

В каждом из 30 блоков проверяли четыре способа обращения со сменой адреса и без неё. Получили 240 испытаний. Одновременно с исследуемым клиентом работал штатный клиент через шлюз. После контрольного момента каждому отводилось 40 обращений по расписанию. Потеря учитывается и тогда, когда клиент ещё ждал предыдущий ответ и пропустил очередное обращение.

| Как клиент получает адрес | Потери без смены | Потери со сменой |
|---|---:|---:|
| Сохраняет прежний адрес | 0 из 1 200 | 1 199 из 1 200 |
| Повторяет запрос имени после истечения срока ожидания | 0 из 1 200 | 60 из 1 200 |
| Запрашивает адрес перед каждым обращением | 0 из 1 200 | 16 из 1 200 |
| Обращается через шлюз | 0 из 1 200 | 38 из 1 200 |

У параллельного штатного клиента потери составили 108 из 4 800 при смене и 0 из 4 800 в контроле. Из этих 108 обращений 47 остались без своевременного ответа, а 61 клиент пропустил в ожидании предыдущего ответа. По одним серверным журналам эти пропуски не видны.

После повторного запроса имени клиент восстановил доступ во всех 30 испытаниях. Медиана от начала неудачной попытки до получения ресурса составила 1 001,4 мс при заданном расписании. Стенд измеряет доступность. Достижение цели автономной атаки здесь не проверялось.

[План](ARTICLE1_FINAL_PROTOCOL.json) и [описание этапа](ARTICLE1_FINAL_STAGE.md) сохранены на дату фиксации протокола. Фактическое исполнение отражено в [ведомости основной серии](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/EXECUTED.json). [Разбор расчётов](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/INTERPRETATION.md) поясняет влияние расписания.

## Как проверить результаты без Docker

Для отдельной копии нужны Git, Python 3.12 и доступ к репозиторию. В каталоге для проверки выполните команды ниже. Указанная ветка содержит тот же каталог Lab01, что и `78965d78`. Проверка ревизии останавливает расчёт, если ветка изменилась.

```bash
git clone --branch claude/lab01-ru-20270101 --depth 1 --filter=blob:none --sparse https://github.com/jjjeanmax/adaptive-mutation.git lab01-check
cd lab01-check
test "$(git rev-parse HEAD)" = da0c74517de48c6f25d7d82cf2665ae6cb84122a || exit 1
git sparse-checkout set experiments/adaptive-mtd-lab-v01
cd experiments/adaptive-mtd-lab-v01
python3 check_lab01.py all
```

Без архива исходных журналов доступны 26 из 37 проверок. Для полного пересчёта по журналам в той же копии выполните `python3 check_lab01.py all --fetch`. Архив хранится отдельно, для него нужен доступ к ревизии `e6990f2`. [Проверяющая программа](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/check_lab01.py) сверяет контрольную сумму. Сверка готовых таблиц и повторное проведение испытаний решают разные задачи.

## Ранний стенд

В [ранней серии](results/published/20261003-repeat30/RESULTS.md) каждый из трёх клиентов работал отдельно. Поэтому отсутствие потерь у штатного клиента в тех условиях совместимо с потерями при одновременной нагрузке. [Инструкция для ранней серии](scripts/README.md) содержит порядок запуска и пересчёта. [Исходная инструкция на английском](https://github.com/jjjeanmax/adaptive-mutation/blob/d96313353f6e47c242a11d49dd90b03bd66f5f2f/experiments/adaptive-mtd-lab-v01/README.md) сохранена в истории.
