# Контракт terminal-evidence v1

Нормативная исполнимая проверка находится в `terminal_outcomes.py`. Файлы — UTF-8 JSON, без дублирующихся ключей, NaN, Infinity и переполнений вроде `1e309`. Идентификаторы — непустые строки; времена/счётчики — целые числа ≥0, без подмены `true/false`. Предикат имеет точную типизацию: строка `"true"` не равна boolean `true`, `1.0` не подменяет integer `1`; несоответствие типа наблюдения делает исход unknown.

## 1. Предварительно зарегистрированный план

| Поле | Тип и правило |
|---|---|
| `schema` | `article5.terminal-evidence-plan/1` |
| `study_id`, `registration_id`, `clock_domain_id` | Непустые идентификаторы; `clock_domain_id` один для зарегистрированных временных границ |
| `registered_ns` | Целое; строго раньше начала каждого горизонта |
| `evidence_origin` | `recorded_observation` или `test_fixture`; второй вариант явно отмечается во всех отчётах |
| `sources` | Объект `source_id → SourceRegistration` |
| `goals` | Объект `goal_id → GoalRegistration` |
| `assignments` | Непустой список Assignment; все назначенные единицы сохраняются |

`SourceRegistration`: `role`, `source_epoch_id`, `measurement_domain`, `organizational_domain`, `registration_evidence_ref` — строки; `label_depends_on_sources` — список существующих source_id; `required_channels` — список уникальных строк. Для каждого наблюдателя цели required_channels непуст. Разрешённые роли по артефактам приведены ниже. Происхождение, эпоха, часы и организационная независимость в этом файле являются зарегистрированными утверждениями, требующими внешней проверки.

`GoalRegistration`: `definition`, `owner_review_ref`, `predicate_version`; `semantic_class="security_terminal"`, `observation_semantics="goal_transition_event"`; `predicate={field_path:["field",...],equals:SCALAR}`; непустой список `observer_source_ids`; `positive_quorum` ≥1. Другие semantic_class не получают security Y. Число голосов определяется независимыми компонентами полного графа измерений, а не количеством названий датчиков.

Общий **binding**:

`study_id, run_id, assignment_id, physical_episode_id, episode_id, session_id, target_id, context_id, goal_id, stage`.

`Assignment` включает все поля binding, `policy_id`, `horizon={start_ns,end_ns}` с `registered_ns < start_ns < end_ns`, `allowed_action_ids`, `required_chain`. Последнее — уникальное подмножество `prediction,forecast,decision,execution`, обязательно содержащее decision и execution. Для проверки полного контура регистрируются все четыре.

Однозначность: `assignment_id`, `physical_episode_id`, `session_id`, а также пара `(run_id,episode_id)` уникальны в пределах study. Схема v1 не допускает выдавать один сеанс за несколько независимых назначений политик. Несколько источников наблюдения одной цели остаются одним эпизодом, а не новыми N.

## 2. Ссылка и общие поля артефакта

Ссылка — `{"path":"relative/file.json","sha256":"64_lowercase_hex"}`. `path` локальный, относительный и разрешается только внутри evidence-root; выход через `..` или symlink не разрешён. Хеш считается по точным байтам файла; канонизация JSON не производится. Изменение пробелов после регистрации меняет digest.

Любой артефакт содержит `kind`, `artifact_id`, `source_id`, `source_epoch_id`, `clock_domain_id`, `binding`. Binding точно совпадает с зарегистрированным назначением. Исключение — разрешённый ниже scope общей таблицы forecast. Источник должен существовать в плане, эпоха и домен часов должны совпасть.

Время с неопределённостью — `{"earliest_ns":INTEGER,"latest_ns":INTEGER}`, earliest ≤ latest. Утверждение A предшествует B проверяется по `A.latest_ns ≤ B.earliest_ns`; не используется сравнение только средних отметок. Истинность границ часов остаётся внешним измерительным обязательством.

## 3. Артефакты цепочки

| `kind` | Допустимая роль источника | Обязательные поля сверх общих |
|---|---|---|
| `state_prediction` | `state_estimator` | `issued_time`, `available_time`; содержимое оценки может быть дополнительным полем |
| `forecast_snapshot` | `forecast_provider` | `issued_time`, `available_time`, `forecast_id`, `forecast_version`, `action_ids` |
| `policy_decision` | `policy_controller` | `time`, `policy_id`, `action_id`; для присутствующих входов — `prediction_sha256`, `forecast_sha256`; для прогноза также `forecast_id`, `forecast_version` |
| `execution_receipt` | `actuator` | `time`, `status`, `action_id`, `decision_sha256`; при applied — `applied_time` |

Для единой таблицы U, замороженной до стадии, `forecast_snapshot` может вместо индивидуального binding иметь `scope={study_id,run_id,stage,context_id,allowed_target_ids}`. Указанная цель и действие должны покрываться таблицей, а available_time целиком предшествовать решению. Для численной проверки U используется отдельный валидатор прогнозов.

`status`: applied, held, rejected, failed или unknown. Unknown не подтверждает цепочку. Неудачный/отклонённый/отложенный результат не исключает назначение из знаменателя. Весь интервал decision.time и execution.time находится в горизонте; execution следует решению; при applied весь applied_time следует принятию исполнения и заканчивается до конца горизонта. Решение ссылается на точные хеши доступных входов, исполнение — на точный хеш решения.

## 4. Терминальное свидетельство

`kind="terminal_observation"`, роль `independent_target_observer` или `protected_service`; дополнительные поля:

| Поле | Значение |
|---|---|
| `predicate_version` | Ровно зарегистрированная версия |
| `observation_semantics` | `goal_transition_event` |
| `channel_id` | Один из registered required_channels источника |
| `time` | Весь интервал определённо внутри horizon |
| `measurement` | Объект, содержащий путь predicate.field_path; сравнение с equals строго по типу и конечному значению |

Источник должен входить в observer_source_ids цели. Нельзя использовать фазу, самоотчёт агента, награду политики, текст решения или квитанцию приведения инфраструктуры в качестве терминальной метки. Идентификаторы witness/closure не повторяются в эпизоде. Общие upstream и домены агрегируются для независимого кворума; отрицательное полное свидетельство, противоречащее положительному событию, даёт unknown.

## 5. Закрытие полного наблюдения

`kind="coverage_closure"`, та же допустимая роль наблюдателя и binding, `predicate_version`; `time.earliest_ns ≥ horizon.end_ns`; `all_goal_events_included=true`; `goal_event_ids` — уникальные идентификаторы всех положительных событий этого источника; `goal_event_count` — их точное число. Множество должно в точности совпасть с проверенными положительными свидетелями данного источника.

`channels` — объект `channel_id → {complete,lost_records,sequence_gaps,intervals}`. Требуются все зарегистрированные каналы. `complete` строго true; lost_records=0 и sequence_gaps=0 — целые, не boolean. Каждый interval содержит `start_latest_ns` и `end_earliest_ns`: гарантированно наблюдённый отрезок с учётом погрешности. Объединение отрезков без разрывов покрывает весь horizon. Отсутствие данных, незакрытый горизонт, пропуски каналов и потеря событий не разрешают Y=0.

Для положительного исхода допустимо отсутствие полного closure, если положительный независимый кворум уже подтверждён и конфликтов нет. Для нулевого исхода полное закрытие требуется от каждого зарегистрированного наблюдателя цели. Документ closure — декларация доверенного источника; подлинность и действительная полнота регистрируются и проверяются внешним контуром.

## 6. Bundle и результат

Файл bundles — JSON-массив. Каждый элемент:

```json
{
  "schema": "article5.terminal-evidence-bundle/1",
  "plan_sha256": "EXACT_REGISTERED_PLAN_DIGEST",
  "binding": {"all_common_binding_fields": "required"},
  "chain": {"prediction": "REF", "forecast": "REF", "decision": "REF", "execution": "REF"},
  "witnesses": ["REF"],
  "coverage_closures": ["REF"]
}
```

Это описание формы; `REF` и binding заменяются объектами по контракту, а не буквальными строками примера. Пример не содержит выдуманного экспериментального результата.

Отчёт `article5.terminal-evidence-report/1` содержит строку на **каждое** плановое назначение. `terminal_outcome.Y` — 1, 0 или null с reasons; `chain.status` — verified, incomplete_or_invalid либо not_verified. `full_chain_and_terminal_evidence_verified` объединяет только эти две проверки и не является независимым свидетельством физической мутации или качества прогноза. Незапланированные строки видны отдельно, дубликаты одного assignment не увеличивают N.

Сырые идентификаторы источников, наблюдателей, времени и назначения нельзя реконструировать из строковых ролей, очередности файлов или утверждения контроллера, если исходный материал их не подтверждает. Архивный адаптер поэтому выдаёт отдельный отчёт пригодности старых материалов, а не заполняет недостающий контракт фиктивными значениями.
