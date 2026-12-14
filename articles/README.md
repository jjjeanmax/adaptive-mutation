# Article versions

## Статья 4: завершённый внешний анализ v0.2 — 14 декабря 2026 года

Подготовлен [исследовательский отчёт с собственными результатами](../experiments/article4-service-constraints-lab-v04/external_analysis_v02/README.md): пересчёт 750 первых защитных назначений SOC-RL, сопоставление четырёх опубликованных правил, проверка последовательных весов, уточнение единицы исхода MOLE и чувствительности к составу и отбору. Это продолжение программы v0.1, а не новый вариант полной 66-страничной статьи v0.15.

[Word](https://chatgpt.com/library?file_id=libfile_fde3_f-23e7e837a65c8191b1d947744adc4056_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-00f892a3d2808191a80bc4f6ae730e82_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Фрагмент для рукописи](../experiments/article4-service-constraints-lab-v04/external_analysis_v02/MANUSCRIPT_INSERT.md) · [Код и воспроизведение](../experiments/article4-service-constraints-lab-v04/external_analysis_v02/REPRODUCTION.md) · [Манифест](../experiments/article4-service-constraints-lab-v04/external_analysis_v02/RELEASE_MANIFEST.json).

Важное уточнение прежнего аудита: 960 executed в MOLE — число опубликованных меток назначенных целей. Из 1 199 строк 616 относятся к вкладам участников совместных сценариев, 583 — к отдельным целям. Все строки нельзя считать независимыми полными кампаниями. В SOC-RL внутренние contained и service_up не заменяют независимый конечный исход. Четыре обязательные прикладные проверки остаются открытыми; независимая арифметическая сверка не означает испытания нашей защиты на реальной атаке. [Текущий статус](../experiments/article4-service-constraints-lab-v04/external_analysis_v02/VALIDATION_STATUS.json).

## Статья 4: обязательная прикладная валидация — 14 декабря 2026 года

По уточнению автора v0.15 является завершённым отчётом о локальном механизме; готовность к прикладным выводам диссертации и независимым организационным испытаниям не установлена. Четыре открытых направления стали обязательными проверками. [Программа v0.1 и результаты аудита открытых данных](../experiments/article4-service-constraints-lab-v04/validation_program_v01/README.md) · [Машиночитаемые требования](../experiments/article4-service-constraints-lab-v04/validation_program_v01/VALIDATION_REQUIREMENTS.json).

Документ программы: [Word](https://chatgpt.com/library?file_id=libfile_fde3_f-7e67319c669c81918e228ad969264911_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-126aeee777c88191932e08c79d6106d7_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Идентификаторы и контрольные суммы](../experiments/article4-service-constraints-lab-v04/validation_program_v01/RELEASE_MANIFEST.json).

Восемь первичных таблиц исходов MOLE перечитаны: 1 199 различных размеченных дней, 960 с завершённой целью; контрольные суммы и прежние сводки совпали. Найден и проверен SOC-RL с 7 322 защитными переходами, однако его внутренний показатель локализации не является независимым конечным исходом. Новых испытаний MTD нет. Рукопись и серия v0.15 сохранены; программа продолжения зафиксирована отдельно.

## Полные рукописи для научного руководителя

Полные редакции, включая обновление статьи 4 от 14 декабря 2026 года, оформлены по авторскому образцу `article1_v0.14_FINAL.docx`.

| Статья | Что исследуется | Рукопись и материалы |
| --- | --- | --- |
| 2, v0.41 | Оценка текущей фазы по доступным наблюдениям, различимость назначения одинаковых действий и актуальность оценки к моменту использования | [Word](article2.v0.41.docx) · [PDF](article2.v0.41.pdf) |
| 4, v0.15 | Многокритериальный выбор при заданных гипотезах; уточнения роли базового прогноза и границ сравнений по рецензии; результаты r01–r08 сохранены | [Word](https://chatgpt.com/library?file_id=libfile_fde3_f-4e2329cbab688191add8edb5148da5f3_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-c7a5a66687e8819187256eb7199e7988_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Исходный текст](../experiments/article4-service-constraints-lab-v04/paper/article4_v0.15.md) · [Ответ по замечаниям](../experiments/article4-service-constraints-lab-v04/paper/review_v015/response_consensus_article4.md) |
| 5, v0.4 | Как проверить, что наблюдаемая задача ещё выполняется, когда контроллер использует полученный ответ | [Word](article5.v0.4.docx) · [PDF](article5.v0.4.pdf) · [Архив и пересчёт](article5.v0.2_materials/) |

История статьи 2 включает [v0.36](article2.v0.36.pdf), [v0.39](article2.v0.39.pdf) с [материалами этой редакции](article2.v0.39_supplement.v1.5.pdf) и [v0.40](article2.v0.40.pdf). В v0.41 введение раскрывает научную проблему, цель, задачи, новизну и измеренные результаты. После постановки изложены метод и критерии проверки, затем в этой же рукописи приведены стенд, измерения и расчёты. Предыдущие версии [статьи 4](article4.v0.3.pdf) и [статьи 5](article5.v0.3.pdf) доступны для сопоставления.

## Статья 4, редакционная v0.15 — 14 декабря 2026 года

Сверена присланная рецензия Consensus. В §7 уточнены роль общего запрета при недопуске базового прогноза и различие выполненных внутренних сравнений и отсутствующего общего сравнения опубликованных MTD-методов. Алгоритм, формулы, таблицы, рисунки и экспериментальные данные сохранены. Новых измерений нет.

Рукопись — **66 страниц**. Изменены два абзаца; 62 страницы PDF совпадают по изображению с v0.14, страницы 62–65 проверены после правки. Отдельный ответ по семи замечаниям занимает четыре страницы и различает принятые ограничения и открытые вопросы новых данных.

[Ответ в Word](https://chatgpt.com/library?file_id=libfile_fde3_f-de0189e1ac448191923dff037973f10a_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Ответ в PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-b7ddd14bf8c88191bfcd8114a973bf91_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.15.md) · [Сведения о версии и файлах](../experiments/article4-service-constraints-lab-v04/paper/release_v0.15.json).

## Статья 4, v0.14 — 14 декабря 2026 года

Выполнена восьмая серия на отдельно выделенном GitHub-hosted CI-исполнителе при неизменных зарегистрированных измерительных программах и плане. Завершена первая назначенная попытка: все 255 окон. Протокол закреплён до измерений, данные и архив — в `cb0618951e14fc820597b69ebac73452d023c7c2`.

Перенос проверен раздельно. Неизменная исходная таблица покрыла все 18 основных новых наблюдений, по 6/6 на действие; отдельный вторичный набор также дал 18/18. Процедура с новыми локальными калибровками и квалификациями выполнила строгий критерий повторного допуска в двух из двух назначенных историй. Ограничение старой маской при одинаковых новых прогнозах изменило 12/24 решений: два первых и десять поздних зависимых решений. Это конечные результаты одного нового окружения; физическая независимость серверов, вероятностная гарантия и исполнение политики с импортированной таблицей не установлены.

Получены четыре числовых отзыва и четыре превышения местных прогнозов: 4/180 квалификационных и проверочных окон, отдельно 4/144 в проверке. Нарушений заданных эксплуатационных пределов нет: 0/255. Успешны 28 656/28 800 проверочных операций и 50 745/51 000 операций всех стадий. Ошибок префикса нет. Самостоятельность статьи 4 сохранена: гипотезы заданы опытом, оцениватель статьи 2 не требовался.

Добавлены §5.9 и §6.14, таблицы 29–31 и рисунок 14. Аннотации и заключение сокращены; предыдущие отрицательные результаты сохранены. Полная рабочая рукопись — **66 страниц**, 31 нумерованная таблица, две таблицы алгоритмов, 14 нумерованных формул и 14 рисунков. Все страницы просмотрены; после финальных правок изменённые страницы проверены повторно.

Все 400 файлов архива сверены. Все 255 первичных окон заново обработаны; 33 основных файла анализа и дополнительная проверка переноса совпали побайтово. Повторный анализ не создавал физических окон.

[Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.14.md) · [Результаты и ограничения](../experiments/article4-service-constraints-lab-v04/r08/RESULTS_RU.md) · [Архив и пересчёт](../experiments/article4-service-constraints-lab-v04/r08/REPRODUCTION.md) · [Сведения о версии и файлах](../experiments/article4-service-constraints-lab-v04/paper/release_v0.14.json).

## Статья 4, v0.13 — 14 декабря 2026 года

Завершена сборка рукописи по уже выполненной седьмой серии; новые физические измерения при восстановлении продолжения не запускались. Статья сохраняет самостоятельность: гипотезы заданы экспериментом, готовность оценивателя статьи 2 не требуется.

Выполнены 255 окон одного связанного перехода между двумя версиями прогнозов. В обеих из двух назначенных основных историй прежняя цель отозвана в первой версии и физически исполнена в первом собственном решении второй после новых полных калибровочных наборов и отдельной квалификации. При одинаковых новых прогнозах и остальных входах сохранение прежних запретов меняет 12/24 решений основного варианта: два первых и десять последующих в тех же двух историях. Модельное покрытие в этих решениях восстановлено с 1/2 до 3/4.

Получены четыре числовых отзыва и пять превышений прогнозов, все в первой версии; нарушений заданных эксплуатационных пределов нет ни в 144 проверочных, ни во всех 255 окнах. Успешны 28 644/28 800 проверочных операций. Это локальная функциональная проверка; преимущество обслуживания, предотвращение реального вторжения и перенос на независимый узел не установлены.

Добавлены §5.8 и §6.13, формулы (13)–(14), таблицы 26–28 и рисунок 13. Обновлены обе аннотации, обсуждение и выводы. Полная рабочая рукопись — **62 страницы**, два алгоритма, 14 нумерованных формул, 28 нумерованных таблиц и 13 рисунков. Все страницы просмотрены.

В текущем сеансе сверены 33 сохранённых контрольных суммы результатов и выполнены 896 проверок по 255 поэпизодным записям анализа. Сохранённая ранее проверка полного архива подтверждает 343 файла и 33 побайтно совпавших результата независимого пересчёта; заново сырые журналы в этом сеансе не пересчитывались.

[Word](https://chatgpt.com/library?file_id=libfile_fde3_f-e863df54a8b081919b0293137f8e7465_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-1e72e032bf9481919341ba989f21c7e7_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.13.md) · [Результаты](../experiments/article4-service-constraints-lab-v04/r07/RESULTS_RU.md) · [Воспроизведение](../experiments/article4-service-constraints-lab-v04/r07/README_RU.md) · [Сведения о версии](../experiments/article4-service-constraints-lab-v04/paper/release_v0.13.json).

## Статья 4, v0.12 — 14 декабря 2026 года

Статья остаётся независимой от готовности оценивателя статьи 2. Завершена шестая серия с отдельным пределом p95 100 мс, выбранным после раскрытия r05 и зафиксированным до новых измерений. Исполнены все 255 окон; в проверочной части 96 активных мутаций и 48 сохранений. Четыре истории подтвердили полную цепочку исполнения, превышения прогноза, отзыва и изменения следующего собственного выбора. Всего получены девять числовых отзывов; маска изменила 18 из 48 решений основного варианта, с модельным покрытием 1/2 вместо 3/4 при исходной маске.

У каждого варианта нарушены два из 48 проверочных окон; эксплуатационное преимущество не установлено. Всего нарушенных проверочных окон шесть, ещё одно превышение p95 относится к техническому пилоту. В калибровке и квалификации нарушений пределов нет. Прежние отрицательные результаты и предел 25 мс серии r05 сохранены.

Добавлены §5.7 и §6.12, таблицы 24–25, рисунок 12 и следствие о модельном покрытии при отзыве. Обновлены обе аннотации, введение, обсуждение и заключение. Полная рабочая рукопись — **55 страниц**, два алгоритма, 12 нумерованных формул, 25 нумерованных таблиц и 12 рисунков. Все страницы проверены; архив восстановлен, 26 основных файлов независимого пересчёта побайтно совпали.

[Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.12.md) · [Результаты](../experiments/article4-service-constraints-lab-v04/r06/RESULTS_RU.md) · [Воспроизведение](../experiments/article4-service-constraints-lab-v04/r06/README_RU.md) · [Сведения о версии](../experiments/article4-service-constraints-lab-v04/paper/release_v0.12.json).

## Статья 4, v0.11 — 14 декабря 2026 года

Статья остаётся независимой от готовности оценивателя статьи 2. Завершена пятая серия при 40 операциях/с: все 255 назначенных окон, два полных цикла калибровки, отдельной квалификации и проверки. В обоих циклах квалифицированы a0/aE/aS, однако прогнозы задержки мутаций 42,353–59,978 мс выше предела 25 мс. Все 144 проверочных решения сохранили конфигурацию. При 28 800/28 800 успешных операциях два окна нарушили p95, не превысив базового прогноза. Отзыв и его сравнительная польза не наблюдались.

Добавлены §6.11 и таблицы 22–23, завершён §5.6, обновлены обе аннотации, обсуждение и заключение. Полная рукопись — **50 страниц**, два алгоритма, 12 нумерованных формул, 23 нумерованные таблицы и 11 рисунков. Все страницы визуально проверены. Архив восстановлен; 26 файлов пересчёта совпали побитово.

[Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.11.md) · [Результаты и ограничения](../experiments/article4-service-constraints-lab-v04/r05/RESULTS_RU.md) · [Воспроизведение](../experiments/article4-service-constraints-lab-v04/r05/README_RU.md) · [Сведения о версии и файлах](../experiments/article4-service-constraints-lab-v04/paper/release_v0.11.json).

## Статья 4, v0.10

Статья продолжает самостоятельное исследование выбора при заданных гипотезах о продолжении взаимодействия. Готовность оценивателя статьи 2 не требуется. Уточнено консервативное требование базового прогноза; схема алгоритма 2 теперь явно показывает отказ до формирования U и до квалификации. Схемы обоих алгоритмов и вспомогательных процедур сохранены.

В новой четвёртой серии назначены два цикла. Выполнены 75 окон из максимального плана 255: пилот 3 и две калибровки по 36. В каждой одно окно не соответствовало требованию e=0: в первом цикле одна ошибка префикса, во втором семь в одном окне. Обе таблицы U не построены. Квалификация 36 и проверка политик 144 не начинались; контролируемое ожидание не применялось. В 72 калибровочных окнах успешны 13 108/14 400 операций, ошибки 1 292, нарушение тестовых пределов в 47/72 окнах. Это результат фиксированных калибровочных действий; преимущество последовательного отзыва остаётся неизмеренным.

Все 75 первичных окон подтверждены независимым пересчётом. Архив из 98 файлов восстановлен побитово; первоначальные отказы анализа и две последующие поправки учёта сохранены. Результаты r01–r03 не изменены.

Полная рабочая рукопись — **47 страниц**, два алгоритма, 12 нумерованных формул, 21 нумерованная таблица и 11 рисунков, включая семь блок-схем. Содержимое всех страниц визуально проверено; формулы и таблицы редактируются в Word. [Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.10.md) · [Схемы PNG/SVG](../experiments/article4-service-constraints-lab-v04/paper/figures_v010/) · [Архив и пересчёт](../experiments/article4-service-constraints-lab-v04/r04/README_RU.md) · [Сведения о выпуске](../experiments/article4-service-constraints-lab-v04/paper/release_v0.10.json).

## Статья 4, v0.9

Для каждого алгоритма и существенной процедуры добавлена подробная схема: полный выбор, отдельная квалификация, последовательный контроль допуска, сравнение без числовых пределов, калибровка, исполнение окна и независимый пересчёт. Новая формализация различает исторический допуск и текущую применимость контекста. Прежние числа двух серий сохранены.

В третьей серии после 36 калибровочных окон выполнены 18 квалификационных и 36 проверочных. Итоговая маска допуска для a0/aE/aS равна (0,1,0): a0 и aS дали по одному превышению U из шести, aE прошла все шесть. Отсутствие базового допуска привело к сохранению конфигурации во всех 24 алгоритмических решениях; ещё 12 сохранений были фиксированными. Все 7200 штатных операций успешны. Живого отзыва не наблюдалось; превосходство последовательного контроля не установлено. Неуспех квалификации сохранён без изменения порогов.

Полная рукопись — 43 страницы, два алгоритма, 12 формул, 19 нумерованных таблиц и 11 рисунков; семь рисунков — блок-схемы. Все страницы визуально проверены. [Изменения](../experiments/article4-service-constraints-lab-v04/paper/CHANGES_v0.9.md) · [Схемы PNG/SVG](../experiments/article4-service-constraints-lab-v04/paper/figures_v09/) · [Архив и пересчёт](../experiments/article4-service-constraints-lab-v04/r03/README.md) · [Сведения о выпуске](../experiments/article4-service-constraints-lab-v04/paper/release_v0.9.json).

## Статья 4, v0.8

Сохранена структура v0.7; добавлены 72 калибровочных и 144 проверочных эпизода с реальными префиксными отказами и нагрузками 160/240 операций в секунду. При исходно не превышенном бюджете полный алгоритм получил 0/36 новых нарушений против 24/36 у контроля. Ещё по 12 окон у каждого варианта уже нарушали предел до выбора и сохранены в общей сводке. Полное правило 36 раз из 48 сохранило конфигурацию, уменьшив активное воздействие. Новые прогнозы превышены в 11/144 окнах; предписанная диагностика старой/новой таблицы дала 27/72 и 6/72. Нельзя выводить производственный SLA, вероятностную гарантию или предотвращение реального вторжения.

Рукопись — 30 страниц, 17 нумерованных таблиц, алгоритм, 9 формул и 5 рисунков. [Результаты и отрицательные исходы](../experiments/article4-service-constraints-lab-v04/r02/RESULTS_RU.md) · [Протокол, архив и пересчёт](../experiments/article4-service-constraints-lab-v04/r02/README.md) · [Сведения о выпуске](../experiments/article4-service-constraints-lab-v04/paper/release_v0.8.json).

Предыдущая v0.7: [Word](https://chatgpt.com/library?file_id=libfile_fde3_f-9782264a3b488191ad227e7563bbf2b6_d71d4edae55c8191b34b222066ac5f89&account_id=personal) · [PDF](https://chatgpt.com/library?file_id=libfile_fde3_f-a3648847a33c8191a359d4d5893eb038_d71d4edae55c8191b34b222066ac5f89&account_id=personal).

## Статья 4, v0.7

Сохранена утверждённая структура v0.6: введение, обзор, модель, алгоритм, свойства, методика, результаты, обсуждение и заключение. Добавлены 36 калибровочных и 72 проверочных эпизода с действительной сменой адреса и дескриптора локальной службы. Полный алгоритм нарушил тестовые пределы в 0/24 окнах, контроль без числовых пределов — в 2/24. Три CPU-наблюдения превысили замороженные прогнозы. Старые затронутые сведения не позволили получить документ в 32/32 случаях; после предписанного обновления получено 72/72 документа. Это проверка механизма на разрешённом клиенте, не исход реального вторжения. [Сводка и ограничения](../experiments/article4-service-constraints-lab-v04/RESULTS_RU.md). Предыдущая v0.4 сохранена в [Word](article4.v0.4.docx) и [PDF](article4.v0.4.pdf).

## Статья 2 и Lab02

В [v0.37](article2.v0.37.pdf) подробно рассмотрены две учебные истории EVE-NG. [Редакция v0.38](article2.v0.38.pdf) сохраняет их и добавляет результаты на 24 парах одинаковых чтений с разными адресатами, на 72 заявках с сопоставимым возрастом снимков и на внешних парах событий. Отдельно указаны статистическая единица, ограничения подтверждения назначения по карточке и область проверки актуальности. [Исходы на отложенных окнах EVE-NG](../experiments/article2-attack-state-lab-v02/deployment/corporate-cohort/validation/heldout-independent-metric-audit-20261104.json)

**Редакция v0.36.** Восстановлены введение, обзор исследований, модель угроз и подробное объяснение стенда. Приведены условия регистрации источников, интервальная разметка, обучение, расчёт четырёх тактов конкретного запроса и сравнение результатов с независимым эталоном. В научном обсуждении разобрано, когда видимая смена операции допускает несколько объяснений её назначения. Предыдущая редакция v0.35 доступна в [Word](article2.v0.35.docx) и [PDF](article2.v0.35.pdf). Новая версия обобщает ранее выполненные серии.

**Редакция v0.34.** В заранее зарегистрированной серии один узел Windows обслужил 72 обычные задачи шести лабораторных категорий. По контексту и подтверждённой заявке своевременный верный однозначный ответ получен на 648/648 размеченных тактов, по одному контексту — на 432/648. Все 216 дополнительных успехов относятся к аналогам q₃ и q₅. Преднамеренно ошибочная запись диспетчера исключила эталон в 72/72 сеансах обеих ветвей. Достоверность фаз на подтверждённых инцидентах остаётся неизмеренной. [Статья в PDF](article2.v0.34.pdf) · [Word](article2.v0.34.docx) · [Приложение в PDF](article2.v0.34_lab02_appendix.v1.3.pdf) · [Приложение в Word](article2.v0.34_lab02_appendix.v1.3.docx) · [Протокол и исходные данные](../experiments/article2-attack-state-lab-v02/workflow_phase_controlled/README.md)

**v0.33.** В 12 штатных сеансах на Windows разрешение конкретной задачи сузило вывод до q₀ на 120 из 180 тактов открытого вызова. Во всех этих 120 тактах разрешение уже поступило. Без него и при разрешении на чужой ресурс на всех 180 тактах оставались возможны шесть фаз. Уточнены формула и схема метода, проверен вклад модели в фазовый вывод и выполнена сверка архивов с независимой разметкой. Измерение фаз подтверждённых инцидентов остаётся открытым. [Статья в PDF](article2.v0.33.pdf) · [Word](article2.v0.33.docx) · [Приложение в PDF](article2.v0.33_lab02_appendix.v1.2.pdf) · [Приложение в Word](article2.v0.33_lab02_appendix.v1.2.docx) · [Серия и данные](../experiments/article2-attack-state-lab-v02/workflow_phase_benign_control/README.md)

В v0.32 в серии 48 сеансов исследованы два сбоя. При разрыве доставки обученная модель до возврата клиента обнаружила 16/16 продолжавшихся после разрыва операций каталога и 16/16 операций файла. После потери памяти датчика — 0/16 и 1/16. Добавлены проверка квитанций и воспроизведение модели с двумя признаками. [Статья в PDF](article2.v0.32.pdf) · [Word](article2.v0.32.docx) · [Приложение в PDF](article2.v0.32_lab02_appendix.v1.1.pdf) · [Приложение в Word](article2.v0.32_lab02_appendix.v1.1.docx) · [Серия](../experiments/article2-attack-state-lab-v02/workflow_queue_sensor_restart/README.md)

В v0.31 приведены результаты EVE-NG и двух серий переноса на файловую службу Windows, анализ вклада признаков и проверка работы при отключении телеметрии. Для оценки фазы сформулировано отношение совместимости и проверен диагностический обмен с Lab03. Точность фаз на подтверждённых инцидентах остаётся открытой. [Статья в PDF](article2.v0.31.pdf) · [Word](article2.v0.31.docx) · [Приложение в PDF](article2.v0.31_lab02_appendix.v1.0.pdf) · [Приложение в Word](article2.v0.31_lab02_appendix.v1.0.docx)

В v0.30 описаны обучение двух моделей по наблюдаемой работе сеанса, калибровка и независимая проверка на EVE-NG, в том числе при полном отключении телеметрии. Приведено сравнение с правилом на одних и тех же тактах. [PDF](article2.v0.30.pdf) · [Word](article2.v0.30.docx) · [Код, обученные параметры и результаты](../experiments/article2-attack-state-lab-v02/workflow_queue_admission_fit/README.md)

В v0.29 описаны две новые парные серии EVE-NG с раздельным учётом заявок и восстановлением оценки после молчания источника. Приведены все такты отключения, ошибки на границах вызова клиента и задержка до отдельного получателя. [Рукопись v0.29 в PDF](article2.v0.29.pdf) · [Word](article2.v0.29.docx)

Рабочая редакция v0.28 содержит расчёт предела различения по зафиксированным входам W-Q2 и парную серию с уведомлениями об изменении очереди на 24 сеансах. Экспериментальное приложение к предыдущей редакции v0.27 разбирает ошибки на независимом TEST и измерения в EVE-NG при отключении каналов телеметрии. Проверка на независимо подтверждённых инцидентах остаётся открытой.

- Рукопись v0.28. [PDF](article2.v0.28.pdf) · [Word](article2.v0.28.docx)
- Экспериментальное приложение к v0.28. Различение отдельных заявок, ошибки при восстановлении и доставка ответа на каждом такте. [PDF](article2.v0.28_lab02_appendix.v1.0.pdf) · [Word](article2.v0.28_lab02_appendix.v1.0.docx)
- Рукопись v0.27. [PDF](article2.v0.27.pdf) · [Word](article2.v0.27.docx)
- Экспериментальное приложение v1.1. [PDF](article2.v0.27_lab02_appendix.v1.1.pdf) · [Word](article2.v0.27_lab02_appendix.v1.1.docx)
- [Обзор экспериментов Lab02](../experiments/article2-attack-state-lab-v02/README.md) · [Обученные веса и результаты TEST](../experiments/article2-attack-state-lab-v02/workflow_queue_v2/measured) · [Проверка резервного канала](../experiments/article2-attack-state-lab-v02/workflow_queue_redundancy_live)

## Early article versions

Working title:

**«Модель адаптивного управления динамической мутацией инфраструктуры информационной системы с учётом состояния автономной атаки»**

| Version | File | Short comment |
|---|---|---|
| v0.1 | `article_v0.1.docx` | Initial research draft: problem statement, adaptive-mutation concept, closed-loop architecture, first mathematical notation, protection modes and an initial experiment outline. |
| v0.2 | `article_v0.2.docx` | Deepens the formal model: autonomous attack representation, probabilistic attack-state estimation, risk formulation, protection-state transitions, hysteresis and mapping of attack states to mutation goals. |
| v0.3 | `article_v0.3.docx` | Adds concrete telemetry/features, an interpretable sequential-state estimation baseline, expanded risk model, measurable experiment design, comparison of static/random/adaptive MTD and paper-oriented evaluation metrics. |
| v0.4 | `article_v0.4.docx` | Adds the first pilot experimental results: deterministic A→B infrastructure mutation, cached-vs-adaptive agent traces, measured post-mutation request outcomes, recovery behavior and discussion of knowledge staleness. |
| v0.5 | `article_v0.5.docx` | Expands the practical section into a reproducible experiment narrative: initial configuration, mutation procedure, cached-agent scenario, adaptive-agent scenario, step-by-step observations, comparison table, interpretation and explicit pilot limitations. |
| v0.6 | `article_v0.6.docx` | Adds the repeated experimental series: 90 runs (30 cached, 30 adaptive, 30 legitimate), synchronized mutation events, confidence intervals, recovery/adaptation metrics, SLA-oriented observations, screenshots and quantitative figures. |
| v0.7 | `article_v0.7.docx` | Adds a structured notation/abbreviation glossary, separates mathematical symbols from telemetry and experimental metrics, and resolves notation conflicts in the formal model. |

## Current status

`v0.7` is the current working version.

The article contains the repeated series of 90 controlled runs from v0.6 and now also includes a consolidated notation and abbreviation section for the mathematical model, telemetry vector, experiment metrics, and technical terms.

A GitHub-readable copy of the notation tables is maintained in:

- `articles/notation_v0.7.md`

### Repeated-series configuration

- 30 runs per scenario; 90 runs total.
- `TRIALS=60` per run.
- `SLEEP=0.5 s` between actions.
- `MUTATE_AFTER=5 s`.
- mutation timestamps synchronized through `mutations.csv`.
- analysis filtered with `MUTATE_AFTER_FILTER=5` and `EXPECTED_TRIALS=60`.

### Main repeated-series observations

- **Cached agent:** 0.0% mean post-mutation success; 50 affected failures per run; no reconnaissance action; no observed recovery.
- **Adaptive agent:** 98.3333% mean post-mutation success (run-level 95% interval 98.0621-98.6046%); 1 affected failure and 1 re-observation/re-resolution action per run; recovery observed in all 30 runs.
- **Adaptive recovery:** mean 1316.378 ms from `mutation_complete` to the first successful request after an observed failure; run-level 95% interval 1310.778-1321.977 ms.
- **Adaptive post-failure adaptation:** mean 501.913 ms; run-level 95% interval 501.727-502.098 ms. This is strongly influenced by the configured `SLEEP=0.5 s`.
- **Legitimate client:** 100.0% mean post-mutation success in the separate legitimate-workload series; 0 affected failures; mean successful-request p95 latency 5.066 ms.

The timing values are configuration-dependent because the adaptive client uses a 0.8 s request timeout and a 0.5 s inter-action delay. For methodological comparison, `N_fail` and `N_recon` are treated as more structural adaptation-cost measures.

The legitimate-client runs were performed as a separate scenario, not concurrently with the attacking-agent workload. Therefore the current evidence supports service continuity in this controlled configuration, but does not yet demonstrate SLA preservation under simultaneous adversarial and legitimate load.

## Article 3 — mutation selection (2026-11-03)

- [Редактируемая рукопись v0.3](article3_v0.3.docx) и [PDF для просмотра](article3_v0.3.pdf).
- [Протокол лаборатории r03](lab03_protocol_v0.3.docx).
- [Воспроизводимые исходники и журнал lab03](../experiments/article3-mutation-selection-lab-v03/README.md); [команды локального запуска](../experiments/article3-mutation-selection-lab-v03/LOCAL_RUN_R03.md).

Этот раздел относится к статье 3; историческое описание версий `article_v0.x` выше относится к ранней статье 1. Результаты lab03 пока не доказывают превосходства PI над Prule или переноса точности оценивателя lab02.



