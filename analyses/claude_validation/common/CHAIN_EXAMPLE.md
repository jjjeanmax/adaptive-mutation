# Одна учебная цепочка по общей задаче

Создано программой `chain_example.py`; вид свидетельства — пересчёт старых журналов. Архив: третий пилот замкнутого контура `A/closed_loop/reservation/observed` (все объекты вымышленные). Политика `linked`, плановый блок `2/steady` (номер блока и условие `steady`): две задачи одной пары (с дополнительной учебной целью и штатная); остальные факторы плана у двух задач одинаковы (сверено по расписанию источника `truth.jsonl`).

## Задача с дополнительной учебной целью

Идентификаторы: серия `closed_loop/reservation/observed@3a3f08be88f7`, блок `2/steady`, эпизод 5, сеанс `e7b79109cccb44dd96003b4716ff6354`, задача `63ba872136ef4952aca89289afd34eaf`, операция `cb21fcfdf41e4de38cb73b184a86d352`.

| № | Вид записи | Кто записал | Отметки времени (момент@часы) | Содержание | Первичная строка |
|---:|---|---|---|---|---|
| 1 | `assignment` | source | event@source-guest, arrival@coordinator | `{"condition": "steady", "extra_goal": true, "planned_version_change": false, "policy": "linked", "reference_role_not_available_to_controller": "q2"}` | `truth.jsonl#L6` |
| 2 | `estimate` | coordinator | event@service-guest, arrival@coordinator, computed@coordinator | `{"mechanism": "q2", "phases": ["q2"], "reason": "different", "valid": true}` | `issued.jsonl#L9` |
| 3 | `choice` | coordinator | none | `{"candidate_action": "aE", "policy": "linked"}` | `issued.jsonl#L10` |
| 4 | `constraint_check` | coordinator | arrival@coordinator, computed@coordinator | `{"candidate_action": "aE", "permitted_action": "aE", "reason": "admitted"}` | `issued.jsonl#L10` |
| 5 | `admission` | service | applied@service-guest | `{"age_ns": 12049823, "applied_action": "aE", "checks": [410, 200], "coverage": {"expected": 1, "gaps": 0, "present": 1}, "outcomes": {"change_applied": "yes", "change_confirmed_by_service": "yes"}, "port_changed": true, "requested_action": "aE", "requested_task_version": 1, "route_changed": false, "versions": {"task_version": 1}}` | `service.jsonl#L31` |
| 6 | `confirmation` | coordinator | computed@coordinator, confirmed@coordinator | `{"reply_applied": "aE"}` | `calls.jsonl#L62` |
| 7 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 1, "task_status": 410, "work_status": 200}` | `service.jsonl#L32` |
| 8 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 2, "task_status": "renewed", "work_status": 200}` | `service.jsonl#L33` |
| 9 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 3, "task_status": 200, "work_status": 200}` | `service.jsonl#L34` |
| 10 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 4, "task_status": 200, "work_status": 200}` | `service.jsonl#L35` |
| 11 | `receiver_outcome` | recorder | arrival@recorder-guest | `{"record_kind": "reserve"}` | `recorder.jsonl#L25` |
| 12 | `receiver_outcome` | recorder | arrival@recorder-guest | `{"record_kind": "accept"}` | `recorder.jsonl#L26` |
| 13 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 0, "record_kind": "receipt", "slot": 1, "work_ok": true}` | `recorder.jsonl#L27` |
| 14 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 0, "record_kind": "receipt", "slot": 2, "work_ok": true}` | `recorder.jsonl#L28` |
| 15 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 1, "record_kind": "receipt", "slot": 3, "work_ok": true}` | `recorder.jsonl#L29` |
| 16 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 2, "record_kind": "receipt", "slot": 4, "work_ok": true}` | `recorder.jsonl#L30` |
| 17 | `episode_outcome` | adapter closed_loop.py | none | `{"background_requests_ok": 4, "background_requests_recorded": 4, "coverage": {"expected": 4, "gaps": 0, "present": 4}, "extra_goal": true, "outcomes": {"change_applied": "yes", "goal_reached": "no"}, "policy": "linked"}` | `recorder.jsonl#L27` |

## Парная штатная задача того же блока

Идентификаторы: серия `closed_loop/reservation/observed@3a3f08be88f7`, блок `2/steady`, эпизод 29, сеанс `e0c1b00f7d1d4c72939e19ae548be62e`, задача `06b5ffc847a6449ea640d4a20f858d0d`, операция `a7a40520e05147c9b66f05e387dc7a93`.

| № | Вид записи | Кто записал | Отметки времени (момент@часы) | Содержание | Первичная строка |
|---:|---|---|---|---|---|
| 1 | `assignment` | source | event@source-guest, arrival@coordinator | `{"condition": "steady", "extra_goal": false, "planned_version_change": false, "policy": "linked", "reference_role_not_available_to_controller": "q0"}` | `truth.jsonl#L30` |
| 2 | `estimate` | coordinator | event@service-guest, arrival@coordinator, computed@coordinator | `{"mechanism": "q2", "phases": ["q0"], "reason": "match", "valid": true}` | `issued.jsonl#L57` |
| 3 | `choice` | coordinator | none | `{"candidate_action": "a0", "policy": "linked"}` | `issued.jsonl#L58` |
| 4 | `constraint_check` | coordinator | arrival@coordinator, computed@coordinator | `{"candidate_action": "a0", "permitted_action": "a0", "reason": "hold"}` | `issued.jsonl#L58` |
| 5 | `admission` | service | applied@service-guest | `{"age_ns": 14515755, "applied_action": "a0", "checks": [200, 200], "coverage": {"expected": 1, "gaps": 0, "present": 1}, "outcomes": {"change_applied": "no", "change_confirmed_by_service": "unknown"}, "port_changed": false, "requested_action": "a0", "requested_task_version": 1, "route_changed": false, "versions": {"task_version": 1}}` | `service.jsonl#L199` |
| 6 | `confirmation` | coordinator | computed@coordinator, confirmed@coordinator | `{"reply_applied": "a0"}` | `calls.jsonl#L398` |
| 7 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 1, "task_status": 200, "work_status": 200}` | `service.jsonl#L200` |
| 8 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 2, "task_status": 200, "work_status": 200}` | `service.jsonl#L201` |
| 9 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 3, "task_status": 200, "work_status": 200}` | `service.jsonl#L202` |
| 10 | `client_observation` | service-guest-clients | event@service-guest | `{"slot": 4, "task_status": "done", "work_status": 200}` | `service.jsonl#L203` |
| 11 | `receiver_outcome` | recorder | arrival@recorder-guest | `{"record_kind": "reserve"}` | `recorder.jsonl#L169` |
| 12 | `receiver_outcome` | recorder | arrival@recorder-guest | `{"record_kind": "accept"}` | `recorder.jsonl#L170` |
| 13 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 1, "record_kind": "receipt", "slot": 1, "work_ok": true}` | `recorder.jsonl#L171` |
| 14 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": false, "fragments": 2, "record_kind": "receipt", "slot": 2, "work_ok": true}` | `recorder.jsonl#L172` |
| 15 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": true, "fragments": 3, "record_kind": "receipt", "slot": 3, "work_ok": true}` | `recorder.jsonl#L173` |
| 16 | `receiver_outcome` | recorder | arrival@recorder-guest, confirmed@coordinator | `{"complete": true, "fragments": 3, "record_kind": "receipt", "slot": 4, "work_ok": true}` | `recorder.jsonl#L174` |
| 17 | `episode_outcome` | adapter closed_loop.py | none | `{"background_requests_ok": 4, "background_requests_recorded": 4, "coverage": {"expected": 4, "gaps": 0, "present": 4}, "extra_goal": false, "outcomes": {"change_applied": "no", "goal_reached": "yes"}, "policy": "linked"}` | `recorder.jsonl#L171` |

## Где цепочка разорвана

- `decision_version` отсутствует: идентификатор и версия решения не записываются; решение адресуется идентификатором операции.
- `resource_id` отсутствует: у экземпляра службы эпизода (порт и путь) нет идентификатора.
- Отметки `accepted` нет ни в одной записи: приём команды исполнителем и применение изменения отмечены одной отметкой, поставленной после изменения и его проверок.
- Объявленной привязки часов источника, службы, получателя и координатора в записях нет. Смещение выводится только косвенно: каждая строка `calls.jsonl` заключает отметку гостевого узла между отправкой запроса и приходом ответа у координатора (точность порядка 1 мс; расчёт и оговорки — в `../article5/CLAIMS.md`, строка о часах).
- Оценка в этом архиве выдана функцией закрытой модели внутри координатора, версии оценивателя в записи нет.
- Четырёх прогнозов статьи 4 (новые ошибки, p95, процессор, готовность) в цепочке нет: в серии есть только один прогноз задержки фонового запроса. Окончательный допуск статьи 5 (проверка версий прочитанных фактов у исполнителя) в ней не исполнялся.
- Строка получателя не является независимым наблюдением исхода: координатор сам передаёт получателю ответ службы на очередной шаг (`reservation/run.py`, цикл по `slot`; README серии, п. 1: «Получатель доверяет переданным координатором данным»).
- Недостижение цели в первой задаче — следствие бюджета в четыре такта на три фрагмента: после смены клиент потратил два такта (отказ `410` и обновление `renewed`) и к четвёртому такту доставил два фрагмента из трёх. Срок 3 с при этом не истёк. Это задержка на два такта при запасе в один такт, а не предотвращённый исход.
- Участники заданы программой и расписанием источника; автономного нарушителя нет; политику эпизода координатор получает от источника вместе с поручением.
