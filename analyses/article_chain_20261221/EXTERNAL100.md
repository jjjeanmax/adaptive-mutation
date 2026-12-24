# Можно ли проверить результат по журналу реального расследования

Сверка 24 декабря 2026 года. По этим источникам новых независимо размеченных задач для проверки шести фаз не получено. Письма не отправлялись, локальные журналы организаций не запрашивались через внешние службы. [Протокол расчёта на стороне держателя](BLIND84.md) оставлен без изменений.

## Данные расследований Sophos

В [методике отчёта 2026 года](https://www.sophos.com/en-us/blog/2026-sophos-active-adversary-report) описан отбор 661 расследования за 2025 год. Аналитики приводили исходные материалы к 52 полям. Для внешней проверки я отдельно прочитал первые строки двух открытых таблиц. Число столбцов в них отличается от внутреннего описания. Содержимое строк отдельных инцидентов не анализировалось.

| Публичная таблица | Столбцы | Идентификатор содержимого Git |
|---|---:|---|
| [2026](https://github.com/sophoslabs/Active_Adversary_Report/blob/main/sophos-aar2026-github-share.csv) | 24 | 54215e88b68012b78d953553c914767a96379cc7 |
| [2025](https://github.com/sophoslabs/Active_Adversary_Report/blob/main/sophos-aar2501-github-share.csv) | 25 | 5b9c0c6fc398b35a4ccb373e85db3c4c0517a9d4 |

Таблицы содержат время начала инцидента и обнаружения, отдельные длительности и сведения об исходах. В заголовках отсутствуют поля для пары «сеанс и задача», последовательности поступления наблюдений, независимых интервалов выполнения и сравнимых штатных задач. Разность двух дат инцидента не позволяет восстановить такие интервалы. Длительность до обнаружения в расследовании нельзя сопоставлять со временем получения ответа оценивателя.

## Leeds Institute for Data Analytics

В [описании проекта](https://lida.leeds.ac.uk/research-projects/machine-learning-methods-for-rapid-cyber-incident-response/) приведён способ сопоставить события Windows с выводами аналитиков по внутренним рабочим документам. Авторы исследовали 9 460 812 записей из четырёх инцидентов. Из них 73 помечены как связанные с действиями нарушителя. Остальные 9 460 739 записей нельзя автоматически считать подтверждёнными штатными задачами. Даже точная отметка события не задаёт начало и конец всей работы, режим управления исполнителем и момент доступности наблюдения защитнику.

Для научной проверки здесь полезнее всего узнать, сохранились ли отдельные первичные документы, по которым можно независимо восстановить интервалы, и связанная телеметрия. Сам факт независимости источника от тестируемого правила следует подтвердить отдельно. Страница проекта не даёт оснований заявить, что такие данные можно получить.

## Вопрос к держателю данных для предварительного согласования

Черновик для автора диссертации. Передача возможна только отдельно по решению автора.

**Subject — Feasibility of a data-holder evaluation using independently reviewed incident timelines**

Dear LIDA research team,

I am a doctoral researcher at Southern Federal University studying whether a defensive monitor can distinguish routine and incident-related tasks that perform the same operation. Your project linking Windows event records to investigation notes is directly relevant to this question.

Could you advise whether an evaluation conducted entirely by the data holder would be feasible? No raw logs, identifiers or incident narratives would need to leave your environment. At this stage, a yes or no for each of the following points would be helpful.

1. Can observations be linked to a particular session and task using information available at observation time? Are event time and the time when monitoring received the event both recorded, with a known clock error?
2. Can separate investigation or execution records establish activity intervals and changes within the task, with uncertain periods left unlabelled? Can reviewers distinguish human-directed activity from autonomous execution?
3. Are independently confirmed routine tasks with comparable operations available? Can the outcome of each task be checked separately?
4. Could a local evaluator receive only anonymised observations, with the reference labels withheld until predictions and their receipt times are fixed? An aggregate table of eligible cases and reasons for exclusion would be sufficient for the initial feasibility assessment.

If this is outside the scope of your current data arrangements, I would appreciate any guidance on an appropriate research contact or access process. Please do not send confidential records by email.

Kind regards
