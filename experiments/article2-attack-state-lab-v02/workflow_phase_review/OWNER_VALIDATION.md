# Независимая проверка на стороне владельца корпоративных журналов

Исследовательский вопрос — с какой частотой защитник **своевременно определяет фазу конкретной задачи**, когда в той же службе выполняют штатные операции того же вида. Для отбора выбран весь согласованный период в заданной службе или заранее заявленный перечень целых инцидентов и контрольных периодов. Нужно сохранить число исключённых задач и причину каждого исключения. Автономность участника подтверждает владелец или расследователь отдельным свидетельством. При неизвестной автономности выборка пригодна для отдельного результата по производственным инцидентам.

## Два раздельных потока данных

| Сторона | Минимальные сведения | Назначение |
| --- | --- | --- |
| Служба наблюдения | Устойчивые псевдонимы участника, сеанса, задачи, ресурса и эпохи. Вид наблюдения, время события и фактического получения, точность часов и условия потери источника | Вход оценивателя. До эксперимента согласуют, какие записи действительно были доступны защитнику и какие утверждения они могут подтвердить. |
| Расследователь и владелец услуги | Для той же задачи — независимое основание принадлежности инциденту либо штатной работе, содержание фазы, её подтверждённый интервал и неопределённые участки. Источник установления перехода и границы времени | Эталон хранится отдельно от прогнозов. Критерии отображения на q₀–q₅ согласуют до открытия тестовой части. Обозначение MITRE или вердикт о сеансе целиком требуют дополнительной привязки. |
| Получатель решения, если есть запись | Псевдоним задачи, исходный такт, фактическое время приёма прогноза и срок полезного применения | Проверка своевременности. В историческом архиве без такого измерения можно оценить содержание прогноза по доступному префиксу, а реальное время доставки останется неизвестным. |

Владелец может сопоставить псевдонимы и выполнить код у себя. Для внешнего отчёта достаточно согласованной агрегированной таблицы. Информация об учётных данных, содержимое запросов и внутренние имена ресурсов для этой заявки не требуются. Код допускает запись с неизвестной фазой.

## Порядок проверки

1. Согласовать со службой, какие операции видны в её журналах, что означает штатная деятельность и для каких задач есть независимое основание различать фазы. Наличие события в сеансе скомпрометированной учётной записи само по себе этого основания не даёт. Если момент границы известен интервалом, разметить гарантированную внутреннюю часть, пограничные такты оставить неопределёнными. Указание точного начала допустимо только при соответствующем свидетельстве.
2. Зафиксировать измеримую цель и срок для службы, словарь источников, допустимую давность, правила сопоставления и версию кода. Разделить данные по целым инцидентам. Все задачи и повторные публикации одного случая принадлежат одной части. Для вывода о переносе между организациями полностью отложить организацию для проверки. Предварительные числа из открытых разборов предназначены для разработки протокола.
3. Подать только доступные к каждому такту оперативные свидетельства. До вскрытия разметки сохранить прогноз, его привязку и независимо засвидетельствовать контрольную сумму файла. Пограничные такты, пропуски предсказаний, потерянные квитанции и неоднозначные ответы учитывать явно. Если корпоративный источник использует другую семантику работы, её регистрируют и проверяют отдельно. [Формат архивов и запуск](EVALUATION.md)
4. Сопоставить результаты с актами владельца. Отдельно привести по каждой фазе число независимых инцидентов и задач, число размеченных тактов, однозначно правильные ответы на **всех** этих тактах, долю неоднозначных ответов, исключение истинной фазы, ошибки на подтверждённых штатных задачах и пропущенные переходы. По времени дополнительно указать подтверждённые получения до окончания задачи, а также поздние и неизвестные получения. Неизвестный эталон исключают только из знаменателя фазовой точности и показывают его объём. Сохраняют результаты в разбивке по инцидентам и службам, чтобы длинная запись одного наблюдателя не подменяла перенос на новые случаи. [Расчёт сроков](DELIVERY_ENDPOINT.md)

## Доступ к первичным материалам

**METR и Hugging Face.** Для исследования подтверждённого автономного инцидента нужны псевдонимная таблица связей между задачами и событиями обеих сторон, независимые интервалы и происхождение временных отметок. Запуски одного инцидента образуют один кластер. Исследователям можно предложить вариант сверки у держателей материалов с передачей только агрегатов. [Независимое расследование](https://metr.org/blog/2026-08-26-openai-hugging-face-incident-investigation/) · [Контакт METR](https://metr.org/contact)

**NCSA/UIUC.** Авторы предоставляют исследователям по запросу месячную выгрузку оповещений вокруг подтверждённого инцидента PostgreSQL. Следует уточнить, сохранены ли дополнительные связующие псевдонимы, независимые интервалы и заведомо штатные операции. В статье фаза и автономность каждой задачи в выдаваемой выгрузке не установлены. Авторы запрашивают письмо с институционального адреса, университетскую страницу, Gmail для предоставления доступа и описание работы. Условия ограничивают передачу исходных данных за пределы группы соавторов. [Условия владельцев](https://github.com/idashlab/SOC_Measurement_Usenix24_related_material#dataset-release) · [Научная публикация](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin)

### Черновик письма группе NCSA/UIUC

Subject — Research access to the PostgreSQL incident alert data and feasibility of task-level validation

Dear Dr. Chen and Professor Wang,

I am studying how a defensive system can estimate the current stage of an incident from evidence already available at decision time. I would like to request research access to the one-month alert dataset described in your USENIX Security paper. My university profile is [university webpage]. The Gmail account for Drive access is [researcher’s Gmail].

Could you clarify whether it is possible to associate any alert or service observation with a pseudonymous session and a particular task, and to link that task to a separately adjudicated activity interval? We are especially interested in ordinary tasks that perform the same type of operation as an incident-related task. Approximate time bounds, unlabelled periods and unavailable fields are valuable to us. We would also welcome a local evaluation in which the source records and the linkage table stay with your team.

We would use the materials for this study and restrict access to the approved co-authors under your stated terms. Our planned report would distinguish event-level results from independently verified task-level results and document the uncertainty of the timestamps. Please let us know which outputs your team permits us to share.

Kind regards,

[Researcher’s name and institutional affiliation]

### Короткий запрос исследователям METR

Subject — Privacy-preserving linkage for defensive phase evaluation in the July 2026 investigation

Dear METR research team,

We are evaluating a passive defensive method for estimating the phase of an individual task during a corporate incident. We compared the anonymized run timeline in your investigation with the milestones made public by Hugging Face. The two public views use different identifiers, and several runs overlap each milestone.

Would an approved researcher be able to test a pre-specified estimator against a de-identified linkage between victim-side events and an independently reviewed task interval, including ambiguous cases, ordinary concurrent activity and timestamp uncertainty? Aggregates from a computation run by the data owners would suffice. We would be interested in learning which parts can be verified from records that were actually available to the defender at the time, and whether such a linkage exists at all.

Kind regards,

[Researcher’s name and institutional affiliation]
