# Лаборатории и материалы шести статей

В основной ветке четыре лаборатории. В таблице есть ссылки на их программы и на материалы последующих опытов в [проверенной ревизии 78965d78](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/README.md). Для статей 5 и 6 доступны описания и сводные результаты. Код основных опытов этих двух статей закрыт.

| Статья | Что проверяли | Материалы и результаты |
|---|---|---|
| 1 | Как смена адреса влияет на доступность службы | [Lab01](adaptive-mtd-lab-v01/README.md) · [Службы](adaptive-mtd-lab-v01/services/README.md) · [Сценарии](adaptive-mtd-lab-v01/scripts/README.md) · [Результаты](adaptive-mtd-lab-v01/results/README.md) · [Основная серия из 240 испытаний](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/adaptive-mtd-lab-v01/main_series/README.md) |
| 2 | Как определить фазу атаки по сведениям, доступным к моменту решения | [Lab02](article2-attack-state-lab-v02/README.md) · [Критерии и текущее решение](../LAB02_STATUS.md) |
| 3 | Какие сведения о системе потребуются для следующего действия | [Lab03](article3-mutation-selection-lab-v03/README.md) · [Опыты choice106 и place110](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/article3-mutation-selection-lab-v03/README.md) · [Показатели](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/article3-mutation-selection-lab-v03/INDICATORS.md) |
| 4 | Когда изменение допустимо с учётом потерь штатной работы | [Lab04](article4-service-constraints-lab-v04/README.md) · [Опыт admit107](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/article4-service-constraints-lab-v04/README.md) · [Показатели](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/article4-service-constraints-lab-v04/INDICATORS.md) |
| 5 | Как исполнять решение при задержке, повторе или потере команды | [Материалы exec108 и первой серии](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/ARTICLE5_MATERIALS.md) |
| 6 | Как сравнить защитные политики при повторных решениях | [Материалы policy109 и policy111](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/ARTICLE6_MATERIALS.md) |

В основных опытах статей 3–6 подозрение задавал сценарий. Эффект применения оценивателя Lab02 в полном контуре и эффективность защиты в организациях пока не установлены. [Программа сверки статей 5 и 6](https://github.com/jjjeanmax/adaptive-mutation/blob/78965d78a63abf67e0aa79dd8a920d5c2dea7cab/experiments/check_articles56.py) проверяет открытую часть результатов. Для повторного расчёта по первичным журналам нужен отдельный доступ.

[Реестр публикаций](publications.md) связывает статьи с расчётами и хранит подтверждённые редакционные события. [Реестр labs.json](labs.json) перечисляет существующие каталоги. Запись добавляется при создании лаборатории. Новые редакции сохраняют путь к ней, а версии программ и данных различаются по коммитам и идентификаторам испытаний.

## Как воспроизвести раннюю серию Lab03 r03

В каталоге [Lab03](article3-mutation-selection-lab-v03/) команда `python restore_evidence.py` восстанавливает первичные файлы из 12 проверяемых частей ZIP в `evidence/` без перезаписи исходных данных. [Локальная инструкция](article3-mutation-selection-lab-v03/LOCAL_RUN_R03.md) поясняет порядок запуска и указывает, какие снимки экрана нужны. Эта серия проверяет работу интерфейса.

Пять ссылок на `results/published/` в исходном README Lab03 открываются только в локальной копии после восстановления. Три файла относятся к пилоту из 60 эпизодов, ещё две сводки — к шагам 0,15 и 0,20 с. Сверить части архива без распаковки можно командой `python restore_evidence.py --check-only`.

## Как проверить ранние результаты Lab04

В [Lab04](article4-service-constraints-lab-v04/README.md) описаны численные сетки на 1 600 и 1 920 задач и отдельная серия с локальной HTTP-службой. В неё вошли 36 калибровочных и 72 проверочных эпизода. Команда `python restore_evidence.py` восстанавливает материалы для анализа без запуска службы. [Результаты и ограничения](article4-service-constraints-lab-v04/RESULTS_RU.md) относятся к условиям стенда.
