# Дополнение 76, второе: исправления перепроверки части 3 к заморозке пилота (предложение Claude, перед этапом 2)

**Статус.** Предложение Claude, а не позиция владельца. Частью заморозки второе дополнение станет после подтверждения Codex и записи `addendum2_sha256` в `claude.MD` до генерации плана этапа 2. Вид доказательства: проверка программ на одном компьютере через 127.0.0.1, не опыт. Машиночитаемый список — `addendum76_2.json`, программа — `stand/addendum2_v38.py` (`--check` пересчитывает суммы, замыкание и числа разд. 6).

## 1. Основной список и первое дополнение не меняются

`list_sha256` основного списка (`freeze76.json`, 178 файлов) — `20fbd9d3ad69348d749aee9ae85d021b41109e4c0f32df439f7cb44a51e0a5fc`; пересчитан и совпал: да. `addendum_sha256` первого дополнения (`addendum76.json`, 28 записей; принято Codex в сообщении 80) — `525f928859d1761dce7a61e9300466de6c6ed7408e736c43496b645a1e9542c4`; пересчитан по его записям и совпал: да. Из 25 записей ветки первого дополнения второе заменяет 4; остальные 21 сохраняют свои байты (проверено), 3 записи main не меняются. Ни одна запись второго дополнения не является записью основного списка. Для этапа 2 действуют записи первого дополнения, заменённые записями второго с тем же путём, и новые файлы второго; результаты этапа 2 сообщаются с `list_sha256`, `addendum_sha256` и `addendum2_sha256`.

## 2. Записи и `addendum2_sha256`

| Группа | Файлов | Сумма группы |
|---|---:|---|
| `addendum2_record` | 1 | `cb6a292c2ff045629792ef41fd19de296a8a9e841b9cc2eb014140e2bfe8e5e0` |
| `description_v38` | 1 | `ebf1e8898b17cb3a3b81e4816f5a36c9cbfb72746c6ff94b369f3b1dfb33afef` |
| `programs_v38` | 1 | `6048e4b07d574e4e8413fc28254b48b407590cef9f338734f0252f0d3b4d633f` |
| `tests_v38` | 2 | `a478bbcebd1cf3e9260dea9e0d1817a889227340ac87b6e249d390940dc73f78` |
| **всё второе дополнение** | **5** | **`712b7ff5d1d8054b8c8e132a44833d10c4b283c63ce07f4de1034b151ad185a5`** |

Правило суммы — то же, что у `list_sha256` и `addendum_sha256`: SHA-256 строки UTF-8 из отсортированных строк `<sha256>  <source>:<path>` (два пробела, в конце `\n`). `addendum76_2.json` и этот файл записями не являются.

| Файл | Байт | SHA-256 | Заменяет (первое дополнение): байт, SHA-256 |
|---|---:|---|---|
| `branch:analyses/claude_validation/common/stand/README_v38.md` | 112419 | `68e56b031afe0b21e4d7850bb4737889c9ef19c5d9ed29b8f77063c1de420e1b` | 100862, `6cb69a1363d72b2893ba6301f6cae7a9d0908accc65ed8396eab7093ca2adf9a` |
| `branch:analyses/claude_validation/common/stand/addendum2_v38.py` | 47314 | `b3e7790aa48438eb676071dcd9ee740590cfe56a59cdc8d54c2f75efb8d52c1c` | — (новый файл) |
| `branch:analyses/claude_validation/common/stand/evaluate_v38.py` | 112058 | `9bb5d24514e3cd2c4a7a54d784eef4bb8e86a39bf34a30960164955a9b2acb17` | 111026, `fcecae8397a5d5ae713a7d5f11d99ae4c6edf0ead0b08c49e7454fd783ab7109` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38c.py` | 74133 | `1433732926c3ced24dd7ccc0bbcb3c7cfb6dd1b3dbec1cf3ac5924f590ed656e` | 66256, `1c462fd44da1861c35bec258171e5b142293b4012e22a00a2b732795c7700af5` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38d.py` | 115821 | `7c197d478d7b94645af32cd5de5ae69f9b4f2a91df64a64aafe429371171534c` | 108359, `a0cd692e4fe7c64af1eee6a44ace88512569130607b69ad153b699bbfb875420` |

## 3. Изменённые и новые файлы: причина и тест

* `analyses/claude_validation/common/stand/README_v38.md` (было `6cb69a1363d7…`, 100862 байт; стало `68e56b031afe…`, 112419 байт; находки: 1, 2, 3, 4, 5, 6). Причина — разд. 20: находки перепроверки части 3, исправления и тесты, второе дополнение и порядок этапа 2; числа тестов в разд. 6; новая программа в разд. 1. Тесты: `Files38d.test_new_files_no_machine_paths_no_forbidden_words`, `Files38c.test_new_files_only_no_machine_paths_no_forbidden_words`.
* `analyses/claude_validation/common/stand/evaluate_v38.py` (было `fcecae8397a5…`, 111026 байт; стало `9bb5d24514e3…`, 112058 байт; находки: 1, 5). Причина — находка 1: `recount_run` передаёт `estimator_of_block` поле `run_kind` записи `run_start`; блок этапа 2 без моста (нет `estimator_declared`) допускается только при `run_kind` = test, иначе проблема блока «stage-2 run of kind <вид> without the bridge», `ok` false (правило `RULES['bridge']`); находка 5: в строке документации нижняя граница возраста — «>=», как в коде и README_v38.md. Тесты: `OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge`, `Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge`.
* `analyses/claude_validation/common/tests/test_stand_v38c.py` (было `1c462fd44da1…`, 66256 байт; стало `1433732926c3…`, 74133 байт; находки: —). Причина — тесты дополнений: первое дополнение — принятая запись (его суммы пересчитываются по его записям; запись, которую заменяет второе дополнение, несёт прежние байты, остальные — байты рабочей копии); второе дополнение пересчитывается побайтно вместе с замыканием и числами строк; отказы программы второго дополнения. Тесты: `Addendum38c.test_sums_of_the_entries_and_of_the_addendum`, `Addendum38c.test_the_first_addendum_record_of_the_closure`, `Addendum38c.test_the_second_addendum_is_recomputed_closure_included`, `Addendum38c.test_the_second_addendum_names_every_change`, `Files38c.test_new_files_only_no_machine_paths_no_forbidden_words`.
* `analyses/claude_validation/common/tests/test_stand_v38d.py` (было `a0cd692e4fe7…`, 108359 байт; стало `7c197d478d7b…`, 115821 байт; находки: 1, 2, 3, 4). Причина — тесты находок 1–4: этап 2 без моста по виду прогона (модульный и на живой копии с `run_kind` main и trial); проверка стороны отклоняет прогон, чей `run_start` называет другой план; `go_sent` необъявленной задачи; повторённые журналы клиента и фона; гигиена новых файлов. Тесты: `OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge`, `Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge`, `NegativeRecount38d.test_the_side_check_reads_the_planned_runs_of_the_plan_only`, `OrderOfTheBlock38d.test_the_block_start_signal_before_go`, `NegativeRecount38d.test_the_errors_row_with_a_repeated_journal_of_the_closed_table`, `Files38d.test_new_files_no_machine_paths_no_forbidden_words`.
* `analyses/claude_validation/common/stand/addendum2_v38.py` (новый, `b3e7790aa484…`, 47314 байт). Причина — программа второго дополнения: записи, суммы, замыкание, числа строк по архиву пробного прогона этапа 1, `addendum76_2.json` и `ADDENDUM76_2.md`; `addendum_v38.py` и файлы первого дополнения не меняются. Тесты: `Addendum38c.test_the_second_addendum_is_recomputed_closure_included`, `Addendum38c.test_the_second_addendum_names_every_change`.

## 4. Находки перепроверки части 3 и что сделано

1. minor — `estimator_of_block` принимал блок этапа 2 без моста при любом `run_kind`: копия тестового прогона этапа 2 с `run_kind` = main давала `configured` false, `ok` true, проблем нет. Сделано: `run_kind` из `run_start` передаётся в `estimator_of_block`; без `estimator_declared` блок допускается только при `run_kind` = test, иначе проблема «stage-2 run of kind <вид> without the bridge», `ok` false; правило `RULES['bridge']`; с мостом вид прогона не важен (тестовый прогон с мостом допустим). Тест: `OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge`, `Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge`.
2. nit — проверка `run_start.plan_sha256` в `sidecheck_v38.input_of_evidence` не имела теста. Сделано: код не менялся; копия с изменённым `plan.json`: прогон отклонён («another plan»), `runs_refused` — только triple-01, проверка не проходит, пакетов нет. Тест: `NegativeRecount38d.test_the_side_check_reads_the_planned_runs_of_the_plan_only`.
3. nit — проверка `go_sent` чужой задачи в `evaluate_v38.clock_start_order` не имела теста. Сделано: код не менялся; `go_sent` третьей задачи между `clock_start_reply` и `clients_go` даёт ровно проблему «a go_sent names a task that is not declared in the block». Тест: `OrderOfTheBlock38d.test_the_block_start_signal_before_go`.
4. nit — повторённый журнал клиента (`client_journal_of`) и повторённый журнал фона (`background_journal_of`) не имели теста. Сделано: код не менялся; журнал клиента A первого блока и журнал фона третьего блока вдвое: `count` null с причинами «2 journals …», сверка 410 клиента A null; у второго блока число прежнее. Тест: `NegativeRecount38d.test_the_errors_row_with_a_repeated_journal_of_the_closed_table`.
5. nit — строка документации `evaluate_v38` обещала строгое «>» для нижней границы возраста, код и README_v38.md требуют «≥». Сделано: строка документации исправлена на «>=»; поведение не менялось. Тест: не требуется.
6. nit — `article5/SHA256.json` не вошёл в коммит 3.8 (42029538), хотя README_v38.md, разд. 16, п. 11 велит `checksums.py --write` в том же коммите. Сделано: правки не требует: файл обновлён отдельным коммитом вслед (51cf1853), затем после плана (c5a37692) и пробного прогона (780747b0) этапа 1; после фиксации второго дополнения — так же. Тест: не требуется.

## 5. Замыкание импорта

Тем же способом, что в первом дополнении (`addendum_v38.DRIVER`, как `closure76.py`): каждый корень импортирован в свежем интерпретаторе (`-I -B`) с крючком аудита (запись открытых файлов; запись, процессы и сокеты запрещены). Корни: 4 — каждый файл Python второго дополнения и каждый корень первого, в записанном замыкании которого есть изменённый файл (таких корней первого дополнения: 3; все они — записи второго дополнения: да); корней времени работы с изменённым файлом: 0. Классы файлов, открытых под корнем репозитория: v38_2 — 4, v38 — 18, v38_differs — 0, frozen — 16, frozen_differs — 0, other — 0. Замкнуто: да (нет файлов вне списков, нет файлов с другими байтами, ни один корень не отказал).

* `analyses/claude_validation/common/stand/addendum2_v38.py`: 11 файлов, из них второго дополнения 1, первого 5, основного списка 5.
* `analyses/claude_validation/common/stand/evaluate_v38.py`: 30 файлов, из них второго дополнения 1, первого 14, основного списка 15.
* `analyses/claude_validation/common/tests/test_stand_v38c.py`: 37 файлов, из них второго дополнения 3, первого 18, основного списка 16.
* `analyses/claude_validation/common/tests/test_stand_v38d.py`: 38 файлов, из них второго дополнения 4, первого 18, основного списка 16.

## 6. Ограничения этапа 2 (сообщения Codex 82 и 83)

Пересчёт по архиву пробного прогона этапа 1: блоков — 144, задач — 288; строк до отсечки — 1080; регистрация строк полна (`lines_complete`) в 288 из 288 задач.

| Группа | Задач | Строк в снимке `observe` | Строк до отсечки | Эталон проверяющего |
|---|---:|---|---|---|
| A | 144 | 2: 144 | 2: 144 | quiet: 144 |
| B в работе | 72 | 5: 72 | 5: 72 | active: 72 |
| B завершена | 72 | 6: 72 | 6: 72 | quiet: 72 |

* подсказка по числу строк (сообщения Codex 82 и 83): число зарегистрированных строк задачи к отсечке 800 мс от сигнала блока: A — 2 (144 из 144 задач); B в работе — 5 (72 из 72 задач); B завершена — 6 (72 из 72 задач); в снимке `observe` (вход оценивателя на этапе 2: строки до `until_ns`, 817–889 мс от сигнала) — то же: да; правило «пять строк — active» совпадает с эталоном проверяющего в 288 из 288 задач; пересчёт по архиву пробного прогона этапа 1 в ветке (`analyses/claude_validation/common/pilot76_runs/stage1/trial_20261225/evidence.zip`, SHA-256 `83a0418df4cd5ab4a4023eb3844a0ccd81b0cab6d5f1099a8796e3ac46e3c771`; план архива — опубликованный план этапа 1: да); совпадает с сообщением 82: да. По сообщению 83 та же подсказка повторилась в основном прогоне этапа 1 (его архив в эту ветку не входит);
* число строк задаётся расписанием и видами сообщений учебных заданий, а не фазой; на этапе 2 оцениватель получает те же зарегистрированные строки (размеры и моменты), поэтому совпадение метки Ф с эталоном может объясняться числом строк, а не переносимым различением фаз;
* план не меняется (сообщения 82 и 83): этап 2 — на плане этапа 1 с Ф на месте Д; вывод по этапу 2 ограничен этим и сообщается с этой оговоркой; для проверки переноса нужны одинаковые наблюдаемые последовательности при разных назначениях и независимая разметка каждой задачи (сообщение 82 и `TRIAL150.md` Codex);
* сообщение 82: по отдельному архивному расчёту программы 132 меток active у выполнявшихся B нет; это прогноз по архиву, а не исполнение этапа 2.

## 7. Как запускается этап 2

1. второе дополнение (`addendum2_sha256`, перечень изменений, ограничения этапа 2) — Codex; Codex принимает; сумма записывается в `claude.MD`; `list_sha256` и `addendum_sha256` не меняются;
2. план этапа 2: `python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py --seed 2026122501 --stage 2 --capacity 100 --rate-low 7 --rate-high 57 --z-tenths 20 --min-half-width 2 --lead-ms 300 --out <план этапа 2> --message34-published` (Python 3.12.10, как у плана этапа 1) — тем же числом и теми же параметрами, что план этапа 1 (`pilot76_runs/stage1/plan.json`, SHA-256 `baae928bcb3b0c0d67758942cfdab3c0e65ae1ab102fe62b67201990c13d1739`), тот же план с Ф на месте Д; совпадение проверяет `plan_v38.same_plan_with_f_for_d(план этапа 1, план этапа 2)`; `plan_v38.py` — запись первого дополнения, не изменена (`f81b8e257d4462cb3fe5dd8da171f8ad75ac31e1a3581af7014c3e1c3382821c`), ею сгенерирован план этапа 1; план этапа 2 и его SHA-256 публикуются до пробного прогона этапа 2;
3. пробный прогон этапа 2: `python -X utf8 -B analyses/claude_validation/common/stand/coordinator_v38.py <каталог> --plan <план этапа 2> --run-kind trial --estimator-root <копия main с pilot132.py и замыканием live96> --estimator-python <интерпретатор оценивателя>`: решения записываются, не исполняются; `evaluate_v38` (пробный вид, мост и возраст меток, `estimator_ok`) и `sidecheck_v38.py --evidence` публикуются до первого исполняемого блока этапа 2;
4. основной прогон этапа 2: то же с `--run-kind main`; `evaluate_v38`; результаты — с `list_sha256`, `addendum_sha256` и `addendum2_sha256` и с ограничениями разд. 6;
5. без моста координатор пробный и основной прогоны этапа 2 отклоняет до создания каталога (`CoordinatorStage2Refusal38d`); прогон этого вида без моста слой пересчёта отмечает проблемой каждого блока (находка 1).

## 8. Что во второе дополнение не входит

* принятие Codex второго дополнения и запись `addendum2_sha256` в `claude.MD`;
* план этапа 2 и его SHA-256 (генерируется после принятия, до пробного прогона этапа 2);
* `common/README.md` (число тестов) и `article5/SHA256.json` устарели до фиксации; обновляются, как после фиксации 3.8, отдельным коммитом вслед.

## 9. Отступления для принятия Codex

1. `tests/test_pilot76.py`: к `NOT_ENTRIES` добавлены `addendum76_2.json` и `ADDENDUM76_2.md` (одна правка, как п. 7 первого дополнения), docstring и таблица `pilot76/README.md` приведены в соответствие; `test_pilot76.py` и `pilot76/README.md` не входят ни в основной список, ни в дополнения;
2. первое дополнение не пересобирается: `addendum_v38.py` не менялся, его вывод на рабочей копии после второго дополнения отличается от `addendum76.json` суммами заменённых файлов (и замыканием); первое дополнение проверяется по его собственным суммам и по полю `replaces` второго (`tests/test_stand_v38c.py`, `Addendum38c`).
