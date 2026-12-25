# Дополнение 76: файлы stand-v3.8 к заморозке пилота (предложение Claude, сообщение 34)

**Статус.** Предложение Claude, а не позиция владельца. Частью заморозки дополнение станет после подтверждения Codex и записи `addendum_sha256` в `claude.MD` до генерации плана (сообщение 78: новые файлы — отдельным дополнением с суммами). Вид доказательства: проверка программ на одном компьютере через 127.0.0.1, не опыт. Машиночитаемый список — `addendum76.json`, программа — `stand/addendum_v38.py` (`--check` пересчитывает суммы и замыкание).

## 1. Основной список не меняется

`list_sha256` основного списка (`freeze76.json`, 178 файлов) — `20fbd9d3ad69348d749aee9ae85d021b41109e4c0f32df439f7cb44a51e0a5fc`; пересчитан и совпал: да. Ни одна запись дополнения не является записью основного списка. Результаты сообщаются с обеими суммами.

## 2. Записи и `addendum_sha256`

| Группа | Файлов | Сумма группы |
|---|---:|---|
| `programs_v38` | 17 | `67e87b46f92647f46382c4920825023284c0005345fb822d96d4ecc2b9d22569` |
| `expected_v38` | 2 | `6c52a2537089113600050447f78e9c50abcd39522f3f136742a8d2bbef313394` |
| `description_v38` | 1 | `e3e3be98dcc6f94f589f1a59c2c1d32b281070c89368f6467abdcf4263e99b6a` |
| `tests_v38` | 4 | `03955a3a64e5b47a59fd46867341a1f5e9be17007a660a00ed9ee4359897d6ef` |
| `addendum_record` | 1 | `8e02abd94538c9f4ba6334f289a61f70f83fc860de3325a6c753c893cb70ae90` |
| `estimator_codex` | 3 | `4111fe8a1e28c2491adc4f9cb40ac08bf05fab693d1aabb838313d76128a0f31` |
| **всё дополнение** | **28** | **`525f928859d1761dce7a61e9300466de6c6ed7408e736c43496b645a1e9542c4`** |

Правило суммы — то же, что у `list_sha256`: SHA-256 строки UTF-8 из отсортированных строк `<sha256>  <source>:<path>` (два пробела, в конце `\n`). `addendum76.json` и этот файл записями не являются.

| Файл | Байт | SHA-256 |
|---|---:|---|
| `branch:analyses/claude_validation/common/stand/README_v38.md` | 100862 | `6cb69a1363d72b2893ba6301f6cae7a9d0908accc65ed8396eab7093ca2adf9a` |
| `branch:analyses/claude_validation/common/stand/adapter_v38.py` | 37651 | `9113513b81b9ddb13c741cac3d543eca00969a160841351e5856a3b5859afd99` |
| `branch:analyses/claude_validation/common/stand/addendum_v38.py` | 43671 | `e748960b5c02b0a19cacab7cb73edff90e10fda04e9c7ffb65949938230c60b1` |
| `branch:analyses/claude_validation/common/stand/as_v38.py` | 1687 | `975afbeff30fd3d55121608a532bfce40423284d794a565805f9a8bb446aeec9` |
| `branch:analyses/claude_validation/common/stand/background_v38.py` | 6291 | `82ae853d5ee2523ef59645c44afb09be3f9e9f97dacff86c8d6ba3ad7637c3bc` |
| `branch:analyses/claude_validation/common/stand/base_v38.py` | 6481 | `c38b7373de730dc64641951eca311d19fddd849b05398a403317f6ce0c711b99` |
| `branch:analyses/claude_validation/common/stand/client_v38.py` | 11504 | `1711dcd588c20c2ac5db9eb3fbac61587ceda94d37f97d01027ec8fd97b3efb7` |
| `branch:analyses/claude_validation/common/stand/controller_v38.py` | 23475 | `4e6aed44fe2a35db02f417fa74ea0d63f9c25235af2a3bc6c277bacf382485b5` |
| `branch:analyses/claude_validation/common/stand/coordinator_v38.py` | 47294 | `43e62d593a107ffc09eb0fe4b6c205b84a1790aa337c61a5a8ecda83b5c23a6d` |
| `branch:analyses/claude_validation/common/stand/estimator_v38.py` | 38579 | `82a031f6ec3e66573d3b867b502a165a521a4f7ac0069453477071d77e9b1052` |
| `branch:analyses/claude_validation/common/stand/evaluate_v38.py` | 111026 | `fcecae8397a5d5ae713a7d5f11d99ae4c6edf0ead0b08c49e7454fd783ab7109` |
| `branch:analyses/claude_validation/common/stand/executor_v38.py` | 11648 | `dd3e8d31ba8d851dcf4f3e2f783324bb0641307da04c55f626b261e5d56f04ff` |
| `branch:analyses/claude_validation/common/stand/expected_v38.json` | 30620 | `39e2033ca25ffabb5a835804397c73d8477b9911bef4a47bfad5c9d8cc8e40ba` |
| `branch:analyses/claude_validation/common/stand/expected_v38.md` | 4799 | `6f7fd17a05d48680b5de7d4d1055c559d6f8d7092ae37d447a7d8f16e9fad243` |
| `branch:analyses/claude_validation/common/stand/expected_v38.py` | 15777 | `c6ff5258093dd6ae925e0d7ac30ba95aed272f730c784f898fba96179b6e1e9b` |
| `branch:analyses/claude_validation/common/stand/forecaster_v38.py` | 11621 | `3cce7f02b616583463a86d5b719c6be4953c7112d064a97345e223667bade3d4` |
| `branch:analyses/claude_validation/common/stand/plan_v38.py` | 14066 | `f81b8e257d4462cb3fe5dd8da171f8ad75ac31e1a3581af7014c3e1c3382821c` |
| `branch:analyses/claude_validation/common/stand/recipient_v38.py` | 34819 | `e6bd3f8f1ffd73fced1f8fa68ed4aaff4f695500054de73cde90f6134e2fbf27` |
| `branch:analyses/claude_validation/common/stand/reference_v38.py` | 9926 | `2cf3b31605492b580926b104c959dd812e40e83d051c703ee72bedd6a1263499` |
| `branch:analyses/claude_validation/common/stand/service_v38.py` | 15597 | `83bf4f8b76dd44620d27beadebd4f0bb1d1e48e84ee844c758eb873bf51931ab` |
| `branch:analyses/claude_validation/common/stand/sidecheck_v38.py` | 16688 | `1fb773420fc581d86516b37e9a503d7e26cb3db55b63a85807dac5fd9e162d54` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38.py` | 97293 | `6127b06be0dedb0c63c4e885f1444f64fd20b12c09152331047f1a1ea30e4760` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38b.py` | 50108 | `69de8852e5bc667c45a07e439abc226fc037b4f4fe68d28fe9f787120932e69c` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38c.py` | 66256 | `1c462fd44da1861c35bec258171e5b142293b4012e22a00a2b732795c7700af5` |
| `branch:analyses/claude_validation/common/tests/test_stand_v38d.py` | 108359 | `a0cd692e4fe7c64af1eee6a44ace88512569130607b69ad153b699bbfb875420` |
| `main:analyses/article_chain_20261221/PILOT132.md` | 8515 | `cee1fdf56132fd7a655155796d69ea62fe38c45649b2c5b92dbd85b3335e991d` |
| `main:analyses/article_chain_20261221/pilot132.py` | 4704 | `1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c` |
| `main:analyses/article_chain_20261221/test_pilot132.py` | 3102 | `8978597c76f0008dc44ff7bcece68524bcf80a659548a7ba40b3db992fc9e732` |

## 3. Замыкание импорта

Каждый файл Python ветки из списка импортирован в свежем интерпретаторе (`-I -B`) с крючком аудита `closure76.py` (запись открытых файлов; запись, процессы и сокеты запрещены). Корни времени работы — `node_v3.py` (его запускает `as_v38.py` через `runpy`, импорт `as_v38` его не открывает) и `meter_v3.py` (его импортирует `node_v3 --role meter` при работе) — импортированы тем же способом, как корни `closure76.py`; открыто файлов: 4, из них в основном списке с теми же байтами: 4. Классы файлов, открытых под корнем репозитория: v38 — 22, v38_differs — 0, frozen — 17, frozen_differs — 0, other — 0. Замкнуто: да (нет файлов вне обоих списков и нет файлов основного списка с другими байтами). Оцениватель Codex запускается отдельным процессом со своим интерпретатором; его замыкание — 71 файл группы (а) (`manifest76_live96.txt`) и `pilot132.py` — проверяет `estimator_v38.py check`. Во время работы программы 3.8 читают ещё только замороженные данные: `pilot76/enum76_r3_result.json`, `pilot76/zeros76_r4_result.json`, `pilot76/manifest76_live96.txt`, `pilot76/freeze76.json` (последний — сам основной список).

## 4. Начальное число

Одно число на оба этапа — `2026122501` (`plan_v38.DECLARED_SEED`; PILOT76.md, разд. 3: этап 2 — «на том же плане»). Тем же числом и теми же параметрами этап 2 даёт тот же план с Ф на месте Д (`plan_v38.same_plan_with_f_for_d`). Без `--message34-published` генератор число отклоняет. Версия Python 3.12.10 (CPython) записывается в план рядом с числом.

## 5. Параметры до пробного прогона (предложение)

Ёмкость C = 100 записей `accept` за 1000 мс; темпы фона: низкий 7/с, высокий 57/с; правило интервала `count_sqrt`, Z = 20 (z = 2,0), не меньше 2 записей; опережение фона 300 мс. Основание: цель PILOT76.md, разд. 2 (около 250 ‰ и около 750 ‰ ёмкости); в окне подсчёта к решению около 18 обращений измерителя (синтетическая тройка части 1, темп фона 25/с: подсчёты 42, 45, 45), отсюда n = 18 + темп.

| Сторона | Темп, 1/с | n | Прогноз, ‰ | Интервал, записей | Интервал, ‰ | Не пересекает 500 ‰ |
|---|---:|---:|---:|---|---|---|
| low | 7 | 25 | 250 | 15–35 | 150–350 | да |
| high | 57 | 75 | 750 | 57–93 | 570–930 | да |

Проверка пробным прогоном (решения записываются, не исполняются):

* каждый блок пробного прогона: сторона прогноза равна целевой стороне ячейки, интервал не пересекает 500 ‰ (низкая: верх интервала < 500 ‰, высокая: низ интервала ≥ 500 ‰);
* покрытие горизонта и ошибка прогноза (`evaluate_v38`) сообщаются по ячейкам со знаменателями;
* пробный блок не по той стороне меняет темп до основного прогона с записью (PILOT76.md, разд. 2); план тогда генерируется заново из того же начального числа с новым темпом и публикуется с новой SHA-256;
* проверка стороны (`sidecheck_v38`) по пакетам пробного прогона проходит.

## 6. Порядок генерации плана

Кто: Claude (PILOT76.md, разд. 8). Когда: после записи `addendum_sha256` и параметров в `claude.MD` и до пробного прогона.

1. сообщение 34: `addendum_sha256`, `list_sha256` основного списка (не изменён), параметры и таблица ожиданий (`expected_v38.json`) — Codex;
2. Codex принимает; суммы записываются в `claude.MD`;
3. план этапа 1: `python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py --seed 2026122501 --stage 1 --capacity 100 --rate-low 7 --rate-high 57 --z-tenths 20 --min-half-width 2 --lead-ms 300 --out <план> --message34-published` (Python 3.12.10); план и его SHA-256 публикуются;
4. пробный прогон этапа 1 (`coordinator_v38.py --run-kind trial`); проверки разд. 5, проверка стороны (`sidecheck_v38.py --evidence`), таблица теневых решений по парам и таблица «метка × эталон» (`evaluate_v38`) публикуются до первого исполняемого блока;
5. основной прогон этапа 1 (`--run-kind main`); `evaluate_v38`, результаты — с `list_sha256` и `addendum_sha256`;
6. этап 2 — на том же плане (PILOT76.md, разд. 3): тем же числом 2026122501 и теми же параметрами `plan_v38.py --seed 2026122501 --stage 2 ...` даёт тот же план с Ф на месте Д (`plan_v38.same_plan_with_f_for_d`); пробный и основной прогоны этапа 2 координатор принимает только с мостом к оценивателю (`--estimator-root`, `--estimator-python`), после подтверждения Codex.

Программа — `analyses/claude_validation/common/stand/plan_v38.py`, SHA-256 `f81b8e257d4462cb3fe5dd8da171f8ad75ac31e1a3581af7014c3e1c3382821c` (запись дополнения).

## 7. Оцениватель Codex (этап 2)

`pilot132.py` (main 470724aa, SHA-256 байтов LF `1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c`), один процесс на блок в отдельной копии 71 файла группы (а) и `pilot132.py` (копию делает и проверяет `coordinator_v38` по `--estimator-root`, `--estimator-python`); окружение — Python 3.12.10, numpy 2.5.4, scipy 1.18.1, scikit-learn 1.9.1, joblib 1.6.0, threadpoolctl 3.8.0 (запись `estimator_declared` прогона). Контроллер запускает процесс по сообщению `prepare` до `block_start` и `background_go` и ждёт строку готовности; после `observe` — одна строка входа и один ответ; метка берётся сразу через `at_use` с возрастом от отправки `observe` до использования после ответа, по часам контроллера (без него — «нет», `elapsed_unknown`; время обмена с процессом — `send_elapsed_ns` записи `estimate`); конец процесса ожидается после `action_ack`. Порядок (`estimator_prepare_reply` с готовностью до `block_start` и `background_go`) и возраст против времени обмена проверяет `evaluate_v38`. Вход — только зарегистрированные получателем строки обеих задач (байты с LF, конец строки и её регистрация в нс от сигнала `clock_start`, флаг полноты; момент снимка из `line_clock`), со свежими псевдонимами; ролей, команд, номеров частей и эталона во входе нет; метка по расписанию не восстанавливается. При отсутствии, просрочке или неоднозначности — «нет», `no_change`, причина в записи `estimate` и в знаменателе.

## 8. Что в дополнение ещё не входит

* результаты пробного прогона: параметры разд. 5 — предложение, которое проверит пробный прогон (сторона прогноза, интервал, покрытие, задержка D с оценивателем на этапе 2);
* принятие Codex отступлений README_v38.md (разд. 15, 17, 18; перечень — разд. 9 этого файла);
* `common/README.md` (число тестов) и `article5/SHA256.json` устарели до фиксации (README_v38.md, разд. 16, п. 11).

## 9. Отступления для принятия Codex (README_v38.md, разд. 15, 17, 18)

1. прогон = тройка: у каждой тройки свои процессы и свой `run_id`, один получатель на прогон (README_v38.md, разд. 10, 15, п. 1);
2. контроллер — отдельная программа `controller_v38.py` (D на его часах, как в 3.5); `base_v38.py` и `as_v38.py` — новые файлы сверх перечня (разд. 15, п. 2);
3. `diagnostic_reference` передаётся контроллеру в каждом блоке этапа 1: теневое решение Д пишется до исполнения во всех блоках (разд. 15, п. 3);
4. подсчитанная замена основы в `base_v38`: `accept` объявленного фонового клиента не считается обращением с неизвестным `request_id` (разд. 15, п. 4);
5. порядок задач в сообщении `block` измерителю равен порядку открытия (разд. 15, п. 5);
6. прогноз — по подсчёту службы за 1000 мс до `count`; он смещён вниз на часть обращений измерителя (разд. 15, п. 6);
7. `tests/test_pilot76.py`: к `NOT_ENTRIES` добавлены два файла дополнения, docstring и таблица `pilot76/README.md` приведены в соответствие (разд. 17, п. 1; разд. 18);
8. файлы `stand-block/2` проверяются пересчётом `coordinator_v38.block_file_v2`, а не проверкой основы (разд. 17, п. 2);
9. блок «не исполнен» даёт `unknown` и для потерь A (разд. 17, п. 5);
10. `at_use` загружается в процессе контроллера из проверенной копии; процесс оценивателя запускает контроллер по сообщению `prepare` координатора до `block_start`; конец процесса ожидается после `action_ack`, вне D (разд. 18);
11. регистрация входящих строк: сигнал `clock_start` координатора перед GO клиентам (порядок по журналу координатора: `clock_start_reply`, запись `go_sent` перед GO каждому клиенту, `clients_go`; его проверяет `evaluate_v38`); начало отсчёта и моменты — `perf_counter` получателя (монотонные часы с шагом 100 нс; `time.monotonic` здесь шагает по 15,625 мс); строка регистрируется записью `line` сразу после записи, которую она вызвала; свой цикл сервера `serve_lines` (разд. 18, 19);
12. ЦП службы: разность показаний `process_time` после соседних `cut` одного процесса; для первого блока прогона предыдущее показание — запись `process_time` сразу после записи `start` службы (до первого блока служба простаивает: координатор только спрашивает `hello`), поэтому первый блок измеряется вместе с простоем до него (разд. 18, 19);
13. знаменатели — из `plan.json`; `runs.json` слоем пересчёта не читается (разд. 18);
14. одно начальное число 2026122501 на оба этапа; план этапа 2 — тот же план с Ф на месте Д (разд. 18);
15. в проверке стороны новое поле вне поведения `registration` (полнота регистрации строк); строки задачи — поведение (разд. 18);
16. тестовый прогон этапа 2 без моста допустим (метка «нет», `estimator_not_configured`); пробный и основной прогоны этапа 2 — только с мостом (разд. 18, п. 8 отступлений).
