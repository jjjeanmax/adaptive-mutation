# Можно ли связать наблюдение с независимо размеченной задачей

24 декабря 2026 года. Проверка опубликованной документации. Полученных корпоративных задач с подтверждёнными фазами по этим двум источникам пока нет. Заявки не отправлялись.

## AICyberLake

[Страница проекта NCSA](https://pcao3.web.engr.illinois.edu/projects/aicyberlake/) описывает обезличенный поток с инфраструктуры высокопроизводительных вычислений, сетевые метаданные и отчёты об инцидентах. Доступ рассчитан на отобранные исследовательские группы. Указана [форма интереса](https://go.illinois.edu/aicyberlake-interest-form). Упоминание второй половины 2026 года отражает планы авторов. Публичная доступность полного набора из этой даты не следует.

На [слайде 17 доклада руководителей](https://s3.web-assets.chtc.io/presentations/cici-week-one/cici-new-awards-overview.pdf#page=17) перечислены трассы заданий и материалы расследований. Описания не устанавливают, связываются ли эти источники на уровне отдельного задания. Для проверки фаз требуется отдельно выяснить, существует ли доступная до решения привязка телеметрии к задаче, а также независимая разметка действий внутри задачи. Упоминание автономной системы обнаружения не доказывает автономность участника инцидента. Этот запрос касается другого проекта NCSA, чем архив оповещений PostgreSQL.

### Краткий запрос о пригодности данных на английском

**Subject** — Feasibility of independent task-level evaluation with AICyberLake

Dear AICyberLake team,

I am a doctoral researcher at Southern Federal University studying how a defensive system can estimate the current state of a running task. Before requesting access, I would like to check what could be evaluated on your premises using de-identified data.

Could you tell me whether any recorded incidents can be linked to specific sessions and jobs with stable pseudonyms available to the monitoring system at observation time? Could an independent reviewer use investigation records or separate execution traces to identify the start and end of activities within those jobs, including transitions and routine jobs performing similar operations?

For timing evaluation, are both event time and the time when the defender received each observation available, together with clock uncertainty? We would also need to know whether the control mode of the activity can be independently established as autonomous, human-directed or unknown.

A yes/no answer by field or aggregate counts of eligible incidents and matched routine jobs would be enough at this stage. We could supply a frozen offline estimator for evaluation by your team and receive only aggregate results. No raw logs, identifiers or incident details are requested.

Thank you for considering these questions.

## UWF-ZeekData24

В [методике подготовки данных, раздел 3.6](https://www.mdpi.com/2306-5729/10/5/59) при сопоставлении журнала заданий с записями Zeek по времени и сетевым полям допускается отклонение в одну минуту. 60 с / 0,25 с = 240. Это отношение допуска сопоставления к сроку решения. Оно не измеряет фактическую ошибку часов. Для оценки задержки требуется отдельно подтвердить точность привязки и момент доступности данных потребителю. Автоматизированные упражнения учебного полигона не подтверждают результат на реальных корпоративных инцидентах. Готовая тактика из названия файла не может служить входом распознавания.

## Условие зачёта

Для каждого инцидента до вскрытия эталона фиксируются поступивший поток, достоверность привязки к задаче, временные границы, версия модели и принятый ответ. Эталон хранится отдельно. Проверяющий сопоставляет по одной задаче и отдельно по инциденту, учитывает неизвестные интервалы и погрешность часов. Для вычисления долей нужны числители и знаменатели по всем шести фазам и сопоставимым штатным задачам. Если доступны только одни оповещения или исход инцидента в целом, фазовые показатели на них не определены. При достаточном составе данных применяется [ранее закреплённый протокол](BLIND84.md).
