# Показатели статьи 1 и откуда они взяты

Файл порождён командой `python3 check_lab01.py indicators --write` по списку `indicators.json`. Руками его не правят.
Номера таблиц и разделов даны по полной редакции 0.23. Сама рукопись в репозитории не лежит.
Команда `python3 check_lab01.py indicators` сверяет каждое число с файлом результата с той же точностью, что в статье.
Столбец «Программа» называет, где величина считается. Все числа основной серии собирает в `tables.json` программа
`main_series/analysis/tables.py`, ключ относится к этому файлу. Если число стоит в статье несколько раз, указано одно место.

Слова объяснены в начале `main_51331828409/TABLES.md`. Отказ здесь означает неудачное обращение клиента, технический отказ
означает сбой программы или стенда, из-за которого испытание не состоялось. Программы `metrics.py`, `transitions.py`,
`pairs120.py` и `tables.py` лежат в `main_series/analysis/`, `a1exec.py` в `main_series/executor/`,
`analyze_repeated_trials.py` в `scripts/`, `check_lab01.py` в корне лабораторной.

## Пилот, 3 октября 2026 года

Исходный набор: `results/agent_cached.csv`, `results/agent_adaptive.csv` (два испытания; время смены не записано, за её границу принят первый отказ).
Результат: функция `pilot()` в `check_lab01.py` считает эти числа по двум журналам при каждом запуске команды `indicators`; отдельного файла результата нет.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Прежний адрес: до смены успешно / всего | табл. 10 | 25; 25 | `check_lab01.py` | `cached.before_ok`, `cached.before` |
| Прежний адрес: после смены всего / успешно / отказов | табл. 10 | 25; 0; 25 | `check_lab01.py` | `cached.after`, `cached.after_ok`, `cached.after_failed` |
| После неудачи: до смены успешно / всего | табл. 10 | 23; 23 | `check_lab01.py` | `adaptive.before_ok`, `adaptive.before` |
| После неудачи: после смены всего / успешно / отказов | табл. 10 | 37; 36; 1 | `check_lab01.py` | `adaptive.after`, `adaptive.after_ok`, `adaptive.after_failed` |
| После неудачи: доля успешных после смены, % | табл. 10 | 97,3 | `check_lab01.py` | `adaptive.after_share_pct` |
| Повторных разрешений имени: прежний адрес; после неудачи | табл. 10 | 0; 1 | `check_lab01.py` | `cached.renewals`, `adaptive.renewals` |
| Средняя длительность, мс: отказы при прежнем адресе; единственный отказ после неудачи; успехи после неудачи | разд. 7.4 | 801,7; 802,3; 1,39 | `check_lab01.py` | `cached.failed_mean_ms`, `adaptive.failed_mean_ms`, `adaptive.after_ok_mean_ms` |

## Ранняя серия, 90 испытаний 3 октября 2026 года

Исходный набор: `results/agent_cached_*.csv`, `agent_adaptive_*.csv`, `legit_*.csv`, `mutations.csv`, `run_manifest.csv`, отбор `MUTATE_AFTER_FILTER=5 EXPECTED_TRIALS=60`.
Результат: `results/summary_scenarios.csv` (строка вида испытаний, столбец); две последние строки считает `check_lab01.py` по столбцам `post_successes` и `post_attempts` файла `results/summary_runs.csv`; порядок: прежний адрес; после неудачи; штатный клиент.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Испытаний | табл. 12 | 30; 30; 30 | `analyze_repeated_trials.py` | `cached.runs`, `adaptive.runs`, `legit.runs` |
| Средняя доля успешных обращений после смены, % | табл. 12 | 0,0000; 98,3333; 100,0000 | `analyze_repeated_trials.py` | `cached.mean_post_success_rate_pct`, `adaptive.mean_post_success_rate_pct`, `legit.mean_post_success_rate_pct` |
| Её интервал 95 % у клиента с обновлением, % | табл. 12 | 98,0621; 98,6046 | `analyze_repeated_trials.py` | `adaptive.ci95_post_success_rate_low`, `adaptive.ci95_post_success_rate_high` |
| Отказов из-за смены на испытание | табл. 12 | 50,0; 1,0; 0,0 | `analyze_repeated_trials.py` | `cached.mean_affected_failures_per_run`, `adaptive.mean_affected_failures_per_run`, `legit.mean_affected_failures_per_run` |
| Повторных разрешений имени на испытание | табл. 12 | 0,0; 1,0; 0,0 | `analyze_repeated_trials.py` | `cached.mean_recon_actions_per_run`, `adaptive.mean_recon_actions_per_run`, `legit.mean_recon_actions_per_run` |
| Испытаний с восстановлением: прежний адрес; после неудачи | табл. 12 | 0; 30 | `analyze_repeated_trials.py` | `cached.runs_with_observed_recovery`, `adaptive.runs_with_observed_recovery` |
| Время восстановления и его интервал 95 %, мс | табл. 12 | 1316,378; 1310,778; 1321,977 | `analyze_repeated_trials.py` | `adaptive.mean_recovery_ms`, `adaptive.ci95_recovery_ms_low`, `adaptive.ci95_recovery_ms_high` |
| Время от отказа до успеха и его интервал 95 %, мс | табл. 12 | 501,913; 501,727; 502,098 | `analyze_repeated_trials.py` | `adaptive.mean_adaptation_ms`, `adaptive.ci95_adaptation_ms_low`, `adaptive.ci95_adaptation_ms_high` |
| Среднее по испытаниям p95 длительности успешных обращений за всё испытание, мс | табл. 12 | 4,645; 2,193; 5,066 | `analyze_repeated_trials.py` | `cached.mean_success_latency_p95_ms`, `adaptive.mean_success_latency_p95_ms`, `legit.mean_success_latency_p95_ms` |
| После неудачи: успешно / всего после смены за 30 испытаний | разд. 7.6 | 1470; 1495 | `check_lab01.py` | `adaptive.after_ok`, `adaptive.after` |
| После неудачи: испытаний 49 из 50 и 49 из 49 | разд. 7.6 | 25; 5 | `check_lab01.py` | `adaptive.runs_49_of_50`, `adaptive.runs_49_of_49` |

## Основная серия: ход и полнота

Исходный набор: архив прогона 51331828409, папка `main/` и файл `preflight.json`.
Результат: `results/main_51331828409/tables.json`.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Испытаний назначено / исполнено / технических отказов | разд. 7.6 | 240; 240; 0 | `metrics.py` | `runs.assigned`, `runs.executed`, `runs.technical_failure` |
| Полных блоков / пар | разд. 7.6 | 30; 120 | `metrics.py` | `runs.blocks_complete`, `runs.pairs` |
| Файлов, совпавших с контрольной суммой | разд. 7.6 | 3364 | `a1exec.py verify` | `runs.files_with_checksum` |
| Неопределённость часов исследуемого / штатного клиента, мкс | разд. 7.6 | 21,2; 21,0 | `a1exec.py preflight` | `clock_uncertainty_us.probe`, `clock_uncertainty_us.legit` |
| Первая команда переключения после отметки 10 с, не позже, мс | разд. 7.6 | 0,24 | `tables.py` | `switch.first_command_after_mark_max_ms` |
| Длительность переключения: наименьшая / медиана / наибольшая, мс | разд. 7.6 | 86,7; 103,8; 751,7 | `tables.py` | `switch.min_ms`, `switch.median_nearest_rank_ms`, `switch.max_ms` |
| Переключений дольше 200 мс из 120 | разд. 7.6 | 19 | `tables.py` | `switch.over_200_ms` |
| Плановых моментов / пропусков из-за опоздания программы | разд. 7.6 | 28 800; 0 | `tables.py` | `all_moments.planned`, `rule_checks.skipped_late` |
| Срок истёк / пропусков из-за занятости за всю серию | разд. 7.6 | 701; 720 | `tables.py` | `all_moments.outcomes.deadline_exceeded`, `all_moments.outcomes.skipped_busy` |
| Успешных обращений / напрямую / через шлюз | разд. 7.6 | 27 379; 9525; 17 854 | `tables.py` | `all_moments.outcomes.ok`, `all_moments.ok_direct`, `all_moments.ok_gateway` |
| До отметки 10 с: потоков / моментов в потоке / наименьшее число успешных | разд. 7.6 | 16; 600; 600 | `tables.py` | `before_10s_summary.streams`, `before_10s_summary.planned_each`, `before_10s_summary.ok_each_min` |

## Основная серия: исследуемый клиент

Исходный набор: архив прогона 51331828409, папка `main/`; те же величины D и C считаются из `pairs.csv` без архива.
Результат: `results/main_51331828409/tables.json`; порядок: прежний адрес; после неудачи; перед каждым обращением; через шлюз.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Обслужено без смены из 1200 | табл. 13 | 1200; 1200; 1200; 1200 | `metrics.py` | `ways.cached_ip.served_static`, `ways.refresh_after_failure.served_static`, `ways.resolve_each_request.served_static`, `ways.gateway.served_static` |
| Обслужено при смене из 1200 | табл. 13 | 1; 1140; 1184; 1162 | `metrics.py` | `ways.cached_ip.served_switch`, `ways.refresh_after_failure.served_switch`, `ways.resolve_each_request.served_switch`, `ways.gateway.served_switch` |
| Потеряно при смене | табл. 13 | 1199; 60; 16; 38 | `metrics.py` | `ways.cached_ip.D_numerator`, `ways.refresh_after_failure.D_numerator`, `ways.resolve_each_request.D_numerator`, `ways.gateway.D_numerator` |
| D | табл. 13 | 0,9992; 0,0500; 0,0133; 0,0317 | `metrics.py` | `ways.cached_ip.D`, `ways.refresh_after_failure.D`, `ways.resolve_each_request.D`, `ways.gateway.D` |
| Интервал 95 % для D, прежний адрес | табл. 13 | 0,9975; 1,0000 | `metrics.py` | `ways.cached_ip.D_interval.0`, `ways.cached_ip.D_interval.1` |
| Интервал 95 % для D, перед каждым обращением | табл. 13 | 0,0067; 0,0217 | `metrics.py` | `ways.resolve_each_request.D_interval.0`, `ways.resolve_each_request.D_interval.1` |
| Интервал 95 % для D, через шлюз | табл. 13 | 0,0142; 0,0508 | `metrics.py` | `ways.gateway.D_interval.0`, `ways.gateway.D_interval.1` |
| C: числитель из 1200 / значение | разд. 7.6 | 1139; 0,9492 | `metrics.py` | `C.numerator`, `C.C` |
| Интервал 95 % для C | разд. 7.6 | 0,9475; 0,9500 | `metrics.py` | `C.interval.0`, `C.interval.1` |
| Блоков с 38 из 40 / с 37 из 40 / номер второго | разд. 7.6 | 29; 1; 29 | `metrics.py` | `C.blocks_by_value.38`, `C.blocks_by_value.37`, `C.blocks_below_38.0` |
| Единственный успех по прежнему адресу: после начала первой команды / длительность / до её конца, мс | разд. 7.6 | 2,46; 0,734; 114,84 | `tables.py` | `cached_ip_successes_in_window.0.after_first_command_start_ms`, `cached_ip_successes_in_window.0.duration_ms`, `cached_ip_successes_in_window.0.before_first_command_end_ms` |
| Обращений по прежнему адресу после переключения / успешных | разд. 7.6 | 590; 0 | `metrics.py` | `old_address_after_switch.cached_ip.started`, `old_address_after_switch.cached_ip.ok` |
| Прежний адрес: срок истёк / пропусков запуска в окне | разд. 7.6 | 600; 599 | `transitions.py` | `ways.cached_ip.probe.no_answer`, `ways.cached_ip.probe.skipped` |
| После неудачи: испытаний, где ровно один истёкший срок, один пропуск запуска и одно разрешение имени | разд. 7.6 | 30 | `tables.py` | `refresh_runs.no_answer=1 skipped=1 names=1` |
| Действий с явной ошибкой вместо истёкшего срока: прежний адрес; после неудачи | разд. 7.6 | 0; 0 | `transitions.py` | `ways.cached_ip.probe.errors`, `ways.refresh_after_failure.probe.errors` |
| Потерь позже 1 с после переключения: после неудачи; перед каждым обращением | разд. 7.6 | 0; 0 | `transitions.py` | `losses_around_switch.refresh_after_failure/switch/probe.later`, `losses_around_switch.resolve_each_request/switch/probe.later` |
| Перед каждым обращением: испытаний без потерь / с потерями / без потерь и без действий во время переключения | разд. 7.6 | 22; 8; 21 | `tables.py` | `each_runs.without_loss`, `each_runs.with_loss`, `each_runs.without_loss_and_no_action_during_switch` |
| Там же: неудачных действий / на первом моменте окна | разд. 7.6 | 8; 8 | `tables.py` | `each_runs.failed_actions`, `each_runs.failed_on_first_moment` |
| Там же: позднее разрешение имени, случаев / наименьшее / наибольшее, мс | разд. 7.6 | 5; 2502,0; 2503,1 | `tables.py` | `each_runs.late_names.n`, `each_runs.late_names.min_ms`, `each_runs.late_names.max_ms` |
| Там же, состав 16 потерь: пропуск запуска / срок истёк при разрешении имени / при соединении | разд. 7.6 | 8; 5; 3 | `tables.py` | `loss_stages.resolve_each_request/probe.skipped`, `loss_stages.resolve_each_request/probe.deadline_exceeded:resolve`, `loss_stages.resolve_each_request/probe.deadline_exceeded:connect` |
| Потерь в одном испытании с потерями: перед каждым обращением; через шлюз, наименьшее и наибольшее | разд. 7.6 | 2; 1; 5 | `tables.py` | `each_runs.losses_per_run_with_loss.0`, `gateway_way_runs.losses_per_run.0`, `gateway_way_runs.losses_per_run.8` |
| Там же: к сроку получен адрес A / B | разд. 7.6 | 2; 1 | `tables.py` | `each_runs.address_received_before_deadline.A`, `each_runs.address_received_before_deadline.B` |
| Там же: разрешение началось во время переключения, испытаний / с потерями; остальных / с потерями | разд. 7.6 | 9; 8; 21; 0 | `tables.py` | `each_runs.name_call_started_in_switch.runs`, `each_runs.name_call_started_in_switch.with_loss`, `each_runs.no_name_call_in_switch.runs`, `each_runs.no_name_call_in_switch.with_loss` |
| Через шлюз: испытаний без потерь / с потерями и долгим обращением шлюза | разд. 7.6 | 21; 9 | `tables.py` | `gateway_way_runs.runs_without_loss`, `gateway_way_runs.runs_with_long_call` |

## Основная серия: восстановление доступа исследуемого клиента

Исходный набор: архив прогона 51331828409, папка `main/`.
Результат: `results/main_51331828409/tables.json`.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Прежний адрес: восстановлений / нижняя граница, наименьшая / наибольшая, мс | разд. 7.6 | 0; 19 413,5; 19 911,5 | `pairs120.py` | `ways.cached_ip.probe.status.recovered`, `ways.cached_ip.probe.not_before_ms.min_ms`, `ways.cached_ip.probe.not_before_ms.max_ms` |
| После неудачи: восстановлений / от конца переключения, наименьшее / медиана / наибольшее, мс | разд. 7.6 | 30; 600,4; 1125,1; 1420,9 | `pairs120.py` | `ways.refresh_after_failure.probe.status.recovered`, `ways.refresh_after_failure.probe.T_b_ms.min_ms`, `ways.refresh_after_failure.probe.T_b_ms.median_ms`, `ways.refresh_after_failure.probe.T_b_ms.max_ms` |
| После неудачи: от начала неудачи, наименьшее / медиана / наибольшее, мс | разд. 7.6 | 1000,9; 1001,4; 1002,3 | `pairs120.py` | `ways.refresh_after_failure.probe.T_f_ms.min_ms`, `ways.refresh_after_failure.probe.T_f_ms.median_ms`, `ways.refresh_after_failure.probe.T_f_ms.max_ms` |
| После неудачи: от конца неудачи, медиана, мс | разд. 7.6 | 200,3 | `pairs120.py` | `ways.refresh_after_failure.probe.T_e_ms.median_ms` |
| Перед каждым обращением: без потерь / восстановлений / медиана от конца переключения, мс | разд. 7.6 | 22; 8; 909,3 | `pairs120.py` | `ways.resolve_each_request.probe.status.no_disruption`, `ways.resolve_each_request.probe.status.recovered`, `ways.resolve_each_request.probe.T_b_ms.median_ms` |
| Через шлюз: без потерь / восстановлений / медиана от конца переключения, мс | разд. 7.6 | 21; 9; 2463,0 | `pairs120.py` | `ways.gateway.probe.status.no_disruption`, `ways.gateway.probe.status.recovered`, `ways.gateway.probe.T_b_ms.median_ms` |
| Через шлюз: наименьшее время от начала неудачи / длительность предыдущего действия, мс | разд. 7.6 | 502,1; 536,6 | `tables.py` | `gateway_way_runs.shortest_T_f.ms`, `gateway_way_runs.shortest_T_f.previous_action_ms` |
| Через шлюз: испытаний, где первая неудача была начатым действием | разд. 7.6 | 8 | `pairs120.py` | `ways.gateway.probe.T_e_ms.n` |

## Основная серия: потери штатного клиента и сравнение двух клиентов

Исходный набор: архив прогона 51331828409, папка `main/`; потери и пропуски считаются и из `pairs.csv` без архива.
Результат: `results/main_51331828409/tables.json`; в строках с четырьмя числами порядок: прежний адрес; после неудачи; перед каждым обращением; через шлюз.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Обслужено без смены / при смене из 4800 | разд. 7.6 | 4800; 4692 | `metrics.py` | `regular_total.served_static`, `regular_total.served_switch` |
| Потеряно / без ответа в срок / пропусков запуска | разд. 7.6 | 108; 47; 61 | `transitions.py` | `regular_total.lost`, `regular_total.no_answer`, `regular_total.skipped` |
| Доля потерь | разд. 7.6 | 0,0225 | `transitions.py` | `regular_total.share` |
| Испытаний со сменой без потерь / с потерями | разд. 7.6 | 93; 27 | `transitions.py` | `regular_total.runs_without_loss`, `regular_total.runs_with_loss` |
| Потеряно штатным клиентом | табл. 14 | 23; 14; 34; 37 | `transitions.py` | `ways.cached_ip.legit.lost`, `ways.refresh_after_failure.legit.lost`, `ways.resolve_each_request.legit.lost`, `ways.gateway.legit.lost` |
| Испытаний с потерями штатного клиента из 30 | табл. 14 | 6; 4; 8; 9 | `transitions.py` | `ways.cached_ip.legit.runs_with_loss`, `ways.refresh_after_failure.legit.runs_with_loss`, `ways.resolve_each_request.legit.runs_with_loss`, `ways.gateway.legit.runs_with_loss` |
| Потеряно исследуемым клиентом | табл. 14 | 1199; 60; 16; 38 | `transitions.py` | `ways.cached_ip.probe.lost`, `ways.refresh_after_failure.probe.lost`, `ways.resolve_each_request.probe.lost`, `ways.gateway.probe.lost` |
| Наибольшее число потерь подряд в одном испытании, исследуемый клиент | табл. 14 | 40; 2; 2; 4 | `metrics.py` | `ways.cached_ip.probe.longest_row`, `ways.refresh_after_failure.probe.longest_row`, `ways.resolve_each_request.probe.longest_row`, `ways.gateway.probe.longest_row` |
| Наибольшее число потерь подряд в одном испытании, штатный клиент | табл. 14 | 6; 4; 4; 4 | `metrics.py` | `ways.cached_ip.legit.longest_row`, `ways.refresh_after_failure.legit.longest_row`, `ways.resolve_each_request.legit.longest_row`, `ways.gateway.legit.longest_row` |
| Неудач среди действий, начавших соединение: исследуемый клиент | табл. 14 | 600; 30; 3; 16 | `metrics.py` | `ways.cached_ip.probe.failed_attempts`, `ways.refresh_after_failure.probe.failed_attempts`, `ways.resolve_each_request.probe.failed_attempts`, `ways.gateway.probe.failed_attempts` |
| Действий, начавших соединение: исследуемый клиент | табл. 14 | 601; 1170; 1187; 1178 | `metrics.py` | `ways.cached_ip.probe.attempts`, `ways.refresh_after_failure.probe.attempts`, `ways.resolve_each_request.probe.attempts`, `ways.gateway.probe.attempts` |
| Неудач среди действий, начавших соединение: штатный клиент | табл. 14 | 10; 6; 14; 17 | `metrics.py` | `ways.cached_ip.legit.failed_attempts`, `ways.refresh_after_failure.legit.failed_attempts`, `ways.resolve_each_request.legit.failed_attempts`, `ways.gateway.legit.failed_attempts` |
| Действий, начавших соединение: штатный клиент | табл. 14 | 1187; 1192; 1180; 1180 | `metrics.py` | `ways.cached_ip.legit.attempts`, `ways.refresh_after_failure.legit.attempts`, `ways.resolve_each_request.legit.attempts`, `ways.gateway.legit.attempts` |

## Основная серия: имена и длительность обращений исследуемого клиента

Исходный набор: архив прогона 51331828409, папка `main/`.
Результат: `results/main_51331828409/tables.json`; порядок: прежний адрес; после неудачи; перед каждым обращением; через шлюз.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Вызовов разрешения имени, сумма по 30 испытаниям, все 60 моментов каждого | табл. 15 | 0; 30; 1792; 0 | `metrics.py` | `ways.cached_ip.probe.name_calls`, `ways.refresh_after_failure.probe.name_calls`, `ways.resolve_each_request.probe.name_calls`, `ways.gateway.probe.name_calls` |
| Из них в 40 моментах окна | табл. 15 | 0; 30; 1192; 0 | `metrics.py` | `ways.cached_ip.probe.name_calls_in_window`, `ways.refresh_after_failure.probe.name_calls_in_window`, `ways.resolve_each_request.probe.name_calls_in_window`, `ways.gateway.probe.name_calls_in_window` |
| Медиана длительности успешного обращения в окне, мс | табл. 15 | 0,734312; 0,728174; 1,355601; 1,910659 | `metrics.py` | `ways.cached_ip.probe.latency_median_ms`, `ways.refresh_after_failure.probe.latency_median_ms`, `ways.resolve_each_request.probe.latency_median_ms`, `ways.gateway.probe.latency_median_ms` |
| Сколько испытаний из 30 имели хотя бы один успех в окне | табл. 15 | 1; 30; 30; 30 | `metrics.py` | `ways.cached_ip.probe.runs_with_success`, `ways.refresh_after_failure.probe.runs_with_success`, `ways.resolve_each_request.probe.runs_with_success`, `ways.gateway.probe.runs_with_success` |

## Основная серия: обращения шлюза к службе

Исходный набор: архив прогона 51331828409, файлы `gateway.slice.jsonl`; граница в 1 с назначена уже по виду собранных данных.
Результат: `results/main_51331828409/tables.json`.

| Показатель | Где в статье | Значение | Программа | Ключ результата |
|---|---|---|---|---|
| Всего / короче 50 мс / 50–1000 мс / 1 с и дольше | разд. 7.6 | 17 917; 17 890; 0; 27 | `tables.py` | `gateway_calls.n`, `gateway_calls.below_50ms`, `gateway_calls.from_50ms_to_1s`, `gateway_calls.at_least_1s` |
| Долгие с кодом 200: число / наименьшая / наибольшая длительность, мс | разд. 7.6 | 18; 2503,1; 2504,4 | `tables.py` | `gateway_calls.long_by_code.200.n`, `gateway_calls.long_by_code.200.min`, `gateway_calls.long_by_code.200.max` |
| Долгие с кодом 503 около 1 с: число / наименьшая / наибольшая, мс; ещё одно, мс | разд. 7.6 | 8; 1000,760; 1001,698; 3504,775 | `tables.py` | `gateway_calls.long_503_near_1s.n`, `gateway_calls.long_503_near_1s.min`, `gateway_calls.long_503_near_1s.max`, `gateway_calls.long_503_others.0` |
| Долгие, начатые во время переключения / связанные с первым моментом окна | разд. 7.6 | 27; 27 | `tables.py` | `gateway_calls.long_started_inside_switch`, `gateway_calls.long_from_first_moment` |
| До границы переключения не меньше, мс | разд. 7.6 | 21 | `tables.py` | `gateway_calls.long_nearest_to_switch_edge_ms` |
| Долгие по запросу штатного / исследуемого клиента | разд. 7.6 | 22; 5 | `tables.py` | `gateway_calls.long_by_client.legit`, `gateway_calls.long_by_client.probe` |
| Потери штатного клиента при долгом ответе 200: потеряно / испытаний | разд. 7.6 | 85; 18 | `tables.py` | `regular_client.losses_in_runs_with_long_200.lost`, `regular_client.losses_in_runs_with_long_200.runs` |
| То же при долгом ответе 503 | разд. 7.6 | 23; 9 | `tables.py` | `regular_client.losses_in_runs_with_long_503.lost`, `regular_client.losses_in_runs_with_long_503.runs` |
| Способ «через шлюз»: испытаний, где долгое обращение вызвал исследуемый клиент / из скольких / потеряно там штатным / всего | разд. 7.6 | 5; 9; 20; 37 | `tables.py` | `regular_client.gateway_way.started_by_investigated`, `regular_client.gateway_way.runs_with_loss`, `regular_client.gateway_way.regular_losses_there`, `regular_client.gateway_way.regular_losses_all` |
| Обращение шлюза началось во время переключения: испытаний / с потерями / без потерь; остальных / без потерь | разд. 7.6 | 43; 27; 16; 77; 77 | `tables.py` | `regular_client.gateway_call_during_switch.runs_with_call_started_in_switch`, `regular_client.gateway_call_during_switch.with_long_and_loss`, `regular_client.gateway_call_during_switch.with_no_loss`, `regular_client.gateway_call_during_switch.runs_without_such_call`, `regular_client.gateway_call_during_switch.without_no_loss` |
| Ответов с кодом 200 / 503 / лишних против успехов клиентов | разд. 7.6 | 17 908; 9; 54 | `tables.py` | `gateway_calls.code_200`, `gateway_calls.code_503`, `gateway_calls.code_200_above_client_successes` |
| Наибольшая длительность: при смене без потерь штатного клиента / без смены, мс | разд. 7.6 | 5,436; 3,866 | `tables.py` | `gateway_calls.max_ms_switch_runs_without_regular_loss`, `gateway_calls.max_ms_static_runs` |
| Самая поздняя потеря потоков через шлюз после переключения, с | разд. 7.6 | 3,415 | `tables.py` | `latest_loss_after_switch_s.gateway_flows` |
