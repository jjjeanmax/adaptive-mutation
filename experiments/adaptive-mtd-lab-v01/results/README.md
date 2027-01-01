# Результаты лаборатории 1

## Основная серия 51331828409

[Таблицы статьи](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/main_51331828409/TABLES.md) и [120 пар в CSV](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/main_51331828409/pairs.csv) собраны по 30 блокам из восьми условий. В каждой паре сопоставлены режимы без смены адреса и со сменой для одного способа обращения.

| Что проверить | Где искать |
|---|---|
| Какие числа вошли в статью | [Указатель показателей](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/results/INDICATORS.md) |
| Как рассчитаны потери и время восстановления | [Расчёт таблиц](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/analysis/tables.py) |
| Совпадает ли отдельный пересчёт | [Вторая реализация](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/crosscheck/recount_blind.py) |
| Как получить исходные журналы при наличии доступа | [Проверка из отдельной копии](../README.md#как-проверить-результаты-без-docker) |

## Ранние данные в этой папке

[Перечень испытаний](run_manifest.csv) содержит 96 записей. У шести пробных смена запрошена через 2 с. В [сводку по испытаниям](summary_runs.csv) вошли остальные 90 со сменой через 5 с. [Метки переключений](mutations.csv) задают границы измерений.

| Сценарий | Число испытаний | Средняя доля успешных обращений после смены |
|---|---:|---:|
| Прежний адрес | 30 | 0 % |
| Обновление после неудачи | 30 | 98,3333 % |
| Через шлюз | 30 | 100 % |

[Сводка ранней серии](summary_scenarios.csv) относится к раздельной нагрузке. В основной серии клиенты работали одновременно, потери считали по расписанию с учётом пропусков. Эти доли нельзя объединять.

[Пересчёт](../scripts/README.md) · [Службы](../services/README.md) · [К описанию лаборатории](../README.md)
