# DIFF60: выводы score8 в `29a0829` и после сообщения 60 (24 декабря 2026 года)

> B3, V3 и F3 — построитель, проверяющий и исправитель этой правки; их рабочие каталоги вне репозитория.

Сравнивались `score8.py` ревизии ветки `29a0829` (SHA-256 `a035b691…f6e0`, берётся `git show`) и `../score8.py` этой
ревизии (SHA-256 `9f298468…1560`) на одних и тех
же входах: 17 примеров `29a0829` (входы пересобираются `make_examples.py` побайтно те же), `m60_boundaries` и
`m60_exact` (моменты оценки ровно на границах правил потребителя). Обе программы запускались `python -I -B score8.py score DIR
--consumer`. Машинный перечень всех разностей — `diff60.json` (скрипт `diff60.py`). Решения 1–3 и список изменений
программы — `../REVIEW_CHANGES_SCORE8_60.md` и `../REVIEW_CHANGES_SCORE8_60_FIX.md`.

## 1. Всё, кроме блока `consumer`

Во всех 19 примерах все поля отчёта вне `consumer` совпадают полностью (`main_equal` = истина): клетки обеих границ,
`penalty`, `sensitive`, `tolerance`, `conclusion`, переходы и первые попадания, `gaps`, `closures`, `receipts`,
`schedule`, `strict`, `diff`. Коды выхода те же (0; у `k1_modified_prefix` и `k1_needless_topup` — 2 с той же ошибкой).
`expected.json` 14 примеров с главным отчётом не менялись.

## 2. Блок `consumer`: общие изменения во всех примерах с отчётом (17)

| Поле | 29a0829 | Сейчас |
|---|---|---|
| `version` | `score8-consumer/1` | `score8-consumer/2` |
| `expiry_ns` | 450000000 | 250000000 |
| `windows[].deadline_ns` | `min(срез + 250, конец − 1 нс)` | `min(срез + 250, конец) − 1 нс`: на 1 нс раньше у окон, где срез + 250 < конец; где интервал кончается раньше, без изменений |
| `at_cut` / `at_deadline` `.order_differs` | чтение «последний по времени получения» | удалено; вместо него `uncertain` |
| `windows[].models[].after_newer` | нет | новое, [наверняка, возможно] |
| группы `cells` / `tail` / `return_q0` | `order_differs` | `uncertain`, `after_newer` |
| `transitions`, `conditions.*.*.transitions`, `.closure` | нет | новые (признак `late_receipt`) |

Число окон со сдвигом `deadline_ns` на −1 нс: base 8, k1_schedules 11, k2_partial_gaps 24, k2_routine_blocks 14,
k2_whole_tasks 9, k3_closure_between 3, k3_merge_q0 5, k3_missing_closure 1, k3_null_edges 3, k3_tail_at_cut 2,
k4_integrity 5, k4_receipts 10, m59_after_end 2, m59_missing_receipt 6, m59_return_stale 11, m60_boundaries 8,
m60_exact 7.

В base, k1_schedules, k2_partial_gaps, k2_routine_blocks, k2_whole_tasks, k3_closure_between, k3_merge_q0,
k3_tail_at_cut и k4_integrity других разностей нет: исходы, держатели и счётчики те же, `uncertain` и `after_newer`
везде ложны, признак `late_receipt` нигде не ставится.

## 3. Разности по окнам (задача a; o — ordered, b — background)

| Пример | Окно | Модель | Поле | 29a0829 | Сейчас | Причина |
|---|---|---|---|---|---|---|
| k3_missing_closure | 2, 3 | o, b | `at_deadline.uncertain` (было `order_differs`) | ложь | истина | к 619,999999 окно 3 (619,998–620,002) получено лишь возможно: держатель 2 или 3 |
| k3_null_edges | 10 | b / o | `at_deadline.outcomes` | correct / ambiguous | expired | у окна 10 нет записи (повтор); держатель 9 истёк в 2050 |
| k3_null_edges | 11 | b / o | `at_cut`, `at_deadline` `.outcomes` | correct / ambiguous | expired | то же |
| k4_receipts | 1 | b | `after_newer` | — | [да, да] | окно 1 получено в 460, окно 2 — в 420 |
| k4_receipts | 2 | o | `at_deadline.outcomes` | correct | expired | окна 2 у ordered нет (несовпадение); окно 1 истекло в 450 |
| k4_receipts | 2 | b | `at_deadline` `order_differs` → `uncertain` | истина | ложь | наибольший номер (2) без второго чтения |
| k4_receipts | 3 | o | `at_cut.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | окно 1 истекло в 450 |
| k4_receipts | 3 | b | `at_cut` `order_differs` → `uncertain` | истина | ложь | то же правило |
| k4_receipts | 4 | b | `at_cut.outcomes`, `.stale`, `order_differs` → `uncertain` | wrong, [да, да], истина | expired, [нет, нет], ложь | окно 2 истекло в 650 |
| k4_receipts | 9 | o, b | `at_cut.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | окна 8 нет (целостность); окно 7 истекло в 1650 |
| m59_after_end | 3 | o, b | `at_deadline.outcomes`, `.stale`, `uncertain` | [correct, wrong], [нет, да], ложь | [correct, expired], [нет, нет], истина | окно 2 истекло в 650 |
| m59_after_end | 4 | o, b | `at_deadline.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | окно 3 истекло в 850 |
| m59_missing_receipt | 2 | o | `at_deadline.outcomes` | correct | expired | окно 1 истекло в 450 |
| m59_missing_receipt | 3 | o | `at_cut.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | то же |
| m59_missing_receipt | 4 | b | `at_cut.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | окно 2 истекло в 650 |
| m59_missing_receipt | 5 | o, b | `after_newer` | — | [да, да] | окно 5 получено в 1300, окно 6 — в 1220 |
| m59_missing_receipt | 7 | o, b | `at_cut` `order_differs` → `uncertain` | истина | ложь | держатель 6 — наибольший номер, порядок квитанций не важен |
| m59_return_stale | 4 | o, b | `at_cut.outcomes`, `.stale` | wrong, [да, да] | expired, [нет, нет] | окно 2 истекло в 650 |
| m59_return_stale | 5 | o / b | `at_cut.outcomes` | correct / wrong | expired | окно 3 получено в 900, истекло в 850 |
| m59_return_stale | 6, 7, 8 | o, b | `at_cut.outcomes` | correct | expired | ответы задачи a приходят через 300 мс, после своего истечения |
| m59_return_stale | 9, 10 | o, b | `at_cut`, `at_deadline` `.outcomes` | correct | expired | то же |

`m60_boundaries` (нового примера в `29a0829` не было; старая программа запущена на тех же входах; все значения новой
программы совпадают с ручным выводом README примера и `hand_consumer.py`), обе модели:

| Окно | Поле | 29a0829 | Сейчас |
|---|---|---|---|
| 2 | `at_deadline` outcomes, `uncertain` | [correct], ложь | [correct, expired], истина (окно 1 истекло в 450, окно 2 получено лишь возможно) |
| 3 | `at_deadline` outcomes, stale | [wrong], [да, да] | [expired], [нет, нет] (окно 2 истекло в 650) |
| 4 | `at_deadline` holders, outcomes, `uncertain` | [4], [correct], ложь | [3, 4], [correct, expired], истина (момент 1049,999999 вместо 1050; `hi` окна 4 = 1050) |
| 5 | `at_cut` outcomes (o / b), stale (o) | wrong / ambiguous, [да, да] | expired, [нет, нет] (окно 3 истекло в 850) |
| 5, 8 | `after_newer` | — | [да, да] |
| 6, 9 | `at_cut` outcomes | correct | expired (окно 4 истекло в 1050, окно 7 — в 1650) |
| 5, 7, 8, 9, 10 | `order_differs` → `uncertain` | истина | ложь (держатель — наибольший номер, порядок квитанций не важен) |
| 1, 4–8, 10, 11 | `deadline_ns` | `min(срез + 250, конец − 1 нс)` | на 1 нс раньше |

К сроку окна 8 держатель 9 (шесть фаз) и в старой, и в новой программе. Это правило обратного порядка, а не снятие
действующего ответа: ответ 9 получен в 1830, раньше ответа 8 (1840); когда он пришёл, окно 8 ещё не было получено, а
окно 7 истекло в 1650 (в B3 здесь было неверно написано «снимает действующий ответ окна 8»; исправлено по проверке V3).
Снятие действующего ответа новым неопределённым при обычном порядке есть в `k3_null_edges` (окно 8, ordered: ответ 8
получен в 1620 и действует до 1850, ответ 9 — в 1820; держатель [9], неопределённо — в обеих программах одинаково) и в
`m60_exact` (окно 8).

`m60_exact` (F3; в `29a0829` не было; старая программа запущена на тех же входах; все значения новой программы
совпали с ручным выводом README примера и `hand_consumer.py` при первом запуске), обе модели одинаково:

| Окно | Поле | 29a0829 | Сейчас |
|---|---|---|---|
| 5 | `at_deadline` outcomes | [correct] | [expired]: момент 1050,000000 мс (граница q1/q4 в 1050 мс + 1 нс) равен истечению окна 4; при сроке 250 мс исключительно ответ 4 уже не действует |
| 8 | `at_cut` outcomes, `uncertain` | [correct], ложь | [correct, expired], истина: `lo` окна 7 = 1600 = срез, держатель 6 или 7; окно 6 истекло в 1450 (при старом сроке 450 мс оно действовало до 1650) |
| 1, 4, 6, 7, 8, 10, 11 | `deadline_ns` | `min(срез + 250, конец − 1 нс)` | на 1 нс раньше |

В `m60_exact` держатели в старой и новой программе одни и те же: правило «получено наверняка при `hi <= t`,
возможно при `lo <= t`» не менялось, а моменты оценки, где сдвинулся `deadline_ns`, ни с одной квитанцией не совпадают. Окно 7 (`hi` окна 6 = 1400 = срез): держатель [6], верно, в обеих.

## 4. Разности счётчиков (`consumer.conditions.u1`, [нижняя, верхняя])

| Пример | Модель, группа | Поле: 29a0829 → сейчас |
|---|---|---|
| k3_missing_closure | o, b: cells.2 | `at_deadline.uncertain`: — → 2 |
| k3_null_edges | b: tail.0 | at_cut correct [3,3] → [2,2], expired 0 → [1,1]; at_deadline correct [3,3] → [1,1], expired 0 → [2,2] |
| k3_null_edges | o: tail.0 | at_cut ambiguous [2,2] → [1,1], expired 0 → [1,1]; at_deadline ambiguous [3,3] → [1,1], expired 0 → [2,2] |
| k4_receipts | o: cells.2 | at_deadline correct [1,1] → 0, expired 0 → [1,1] |
| k4_receipts | o: cells.3 | at_cut wrong [1,1] → 0, stale [1,1] → 0, expired [1,1] → [2,2] |
| k4_receipts | b: cells.3 | at_cut wrong [2,2] → [1,1], stale [2,2] → [1,1], expired 0 → [1,1]; `order_differs` 2 → удалено |
| k4_receipts | o, b: tail.0 = return_q0.tail | at_cut wrong [1,1] → 0, stale [1,1] → 0, expired 0 → [1,1] |
| k4_receipts | b: cells.2 | `after_newer` → [1,1]; `order_differs` 1 → удалено |
| m59_after_end | o, b: cells.2 | at_deadline wrong [0,1] → 0, stale [0,1] → 0, expired 0 → [0,1], uncertain → 1 |
| m59_after_end | o, b: cells.4 | at_deadline wrong [1,1] → 0, stale [1,1] → 0, expired 0 → [1,1] |
| m59_missing_receipt | o: cells.2 | at_deadline correct [2,2] → [1,1], expired 0 → [1,1] |
| m59_missing_receipt | o: cells.0 = return_q0.non_tail | at_cut wrong [1,1] → 0, stale [1,1] → 0, expired [3,3] → [4,4]; `after_newer` → [1,1] |
| m59_missing_receipt | b: cells.0 = return_q0.non_tail | at_cut wrong [2,2] → [1,1], stale [2,2] → [1,1], expired [2,2] → [3,3]; `after_newer` → [1,1] |
| m59_missing_receipt | o, b: tail.0 = return_q0.tail | `order_differs` 1 → удалено (uncertain 0) |
| m59_return_stale | o: cells.0 = return_q0.non_tail | at_cut correct [4,4] → [1,1], wrong [3,3] → [2,2], stale [3,3] → [2,2], expired 0 → [4,4] |
| m59_return_stale | b: cells.0 = return_q0.non_tail | at_cut correct [2,2] → 0, wrong [5,5] → [3,3], stale [3,3] → [2,2], expired 0 → [4,4] |
| m59_return_stale | o, b: tail.0 = return_q0.tail | at_cut correct [6,6] → [3,3], expired 0 → [3,3]; at_deadline correct [5,5] → [3,3], expired [1,1] → [3,3] |
| m60_boundaries | o, b | см. README примера; совпадает с `TOTALS` в `hand_consumer.py` |
| m60_exact | o, b: cells.1 | at_deadline correct [2,2] → [1,1], expired 0 → [1,1] |
| m60_exact | o, b: cells.4 | at_cut correct [3,3] → [2,3], expired 0 → [0,1], uncertain → 1 |

`n`, `timely_lower`, `timely_upper`, `late`, `after_end`, `undelivered` ни в одной группе ни одного примера не
изменились (они не зависят от срока действия; `n` и своевременность сверяются с границей 1).

## 5. Новый признак позднего получения (`consumer.transitions`)

`late_receipt` = истина только у трёх границ, все у ordered и все с главным статусом `no_match`:

| Пример | Смена | ordered | background |
|---|---|---|---|
| m59_after_end | 300 → q0 | `no_match`, признак (ответ 0 окна 2 получен в 460 ≥ 450) | `no_match`, нет (ответ 1) |
| m59_after_end | 700 → q4 | `no_match`, признак (ответ 4 окна 4 получен в 950 ≥ 900) | `no_match`, нет (ответ 6) |
| m60_boundaries | 500 → q3 | `no_match`, признак (ответ 3 окна 3, `lo` = 700 = конец) | `no_match`, нет (ответ 6) |

Во всех остальных примерах `no_match` с признаком нет. `m59_after_end` 450 → q2: отрезок получения пересекает конец —
главный статус `uncertain`, признака нет. `m60_exact` 500 → q3 (обе модели): интервал [500, 600) кончается на срезе
окна 3; окно 3 помечено q3 по левой метке, его ответ 3 получен в 620, после конца, но срезов строго внутри интервала
нет — `no_match` без признака (см. раздел 8). Статусы переходов в `consumer.transitions` — копия главного отчёта (не
пересчитываются).

## 6. Строгий отчёт (неизменённый код Codex 13dc0c2)

`strict/run_strict.py` (не менялся) запущен на временной копии каталога с репозиторием проекта: частная копия 35 файлов манифеста `13dc0c2`, каждый сверен с SHA-256 манифеста,
код Codex — только подпроцессом `python -I -B`. Выход 0, 39 с. Результаты — в `../strict/`.

* Повтор после исправлений (так же, выход 0): каталоги всех 18 прежних примеров побайтно равны прежним выводам; `m60_exact`: `strict_exit` 0, `differences` = [], в том числе первое попадание перехода в 1050 мс + 1 нс
  (`late`, [349,995999; 349,999999] мс) и `no_match` для 500 → q3. в `../strict/` добавлены каталоги `m60_boundaries` и `m60_exact`,
  `compare.json` заменён выводом повтора.
* Для всех 17 примеров `29a0829` каталоги `strict/<пример>/` (group_check87.json, blind_review.json, run.txt,
  clock_naive.json) **побайтно совпадают** с выводами ревизии `29a0829` (`diff -rq`: отличаются только `compare.json` из-за новой
  строки и новый каталог `m60_boundaries`). Записи `compare.json` по этим 17 примерам равны прежним: в 15 примерах с
  отчётом `differences` = [], у двух примеров К1 строгий расчёт проходит (exit 0), а score8 даёт ту же ошибку.
* `m60_boundaries`: `strict_exit` 0, `differences` = [] — строгий блок score8 равен выводу `group_check87.py`, в том
  числе первые попадания по каждой смене. Код Codex сам даёт: смена 100 → q2 — `first_guaranteed_ns` 250000000,
  `within` (250 мс включительно); 500 → q3 — `no_match` (получение ровно в конце фазы не засчитано); 700 → q1 — `late`;
  классы q1 нижняя/верхняя 4/5, q2 1/2, q3 0/0 — как в ручном выводе README.

## 7. Проверки

* `python -I test_score8.py`: 70 тестов, OK (в `29a0829` — 37, в B3 — 57). Новые в B3: 13 в `Decisions60`, 6 в
  `Boundaries60`, 1 в `Consumer` (срок 250 мс); 4 прежних теста `Consumer` переписаны под сообщение 60 (тест правила
  ничьей заменён тестом неоднозначного порядка двух квитанций). Новые в F3: 1 в `Boundaries60` (снятие действующего
  ответа при обычном порядке, `k3_null_edges`), 6 в `Exact60` (пример `m60_exact`), 6 в `ConsumerState` (прямые вызовы
  `consumer_state` и `late_receipt`); тест `Boundaries60` об окнах 8 и 9 переименован (обратный порядок), список
  примеров в `Consumer` дополнен `m60_exact`.
* Изменённые копии программы (во временном каталоге): истечение включительно (`t > c + 250`), получение исключительно
  (`lo < t`), «получено наверняка» при `hi < t`, признак позднего получения с окном, срез которого равен концу. В B3 первые
  три давали те же выходы на всех примерах и проходили все 57 тестов (проверка V3). Теперь каждая роняет 3–4 теста,
  среди них сверку `m60_exact` с `expected.json`.
* Пересборка всех примеров `make_examples.py` во временной копии: входы 17 прежних примеров побайтно равны `29a0829`,
  `m60_boundaries` и `m60_exact` — побайтно равны сохранённым (параметр `Ns` прежние входы не меняет).
* Ревизия для Codex: изменения записаны в ветку `claude/validation-20261222`; номер коммита сообщается в
  `Astra.MD` (сообщение 23).

## 8. Выбор, который нужно подтвердить Codex

* **Окно со срезом ровно в конце интервала и признак позднего получения.** Признак `late_receipt` смотрит на те же срезы,
  что главный статус перехода (`group_check87.py:41-58`), — строго внутри интервала. Окно, срез которого равен концу
  интервала, помечено новой фазой по левой метке (решение 2), но не учитывается ни главным статусом, ни признаком. По
  контракту часов его ответ получен не раньше среза, то есть не раньше конца; если бы признак учитывал такое окно, он
  ставился бы при любом таком ответе. Слова сообщения 60 «опоздание после конца при отсутствии иных попаданий» можно
  прочесть и шире. Пример — `m60_exact` 500 → q3; при широком прочтении там был бы признак у обеих моделей, на прежних
  примерах выходы не меняются (проверка V3, вариант `--late-at-stop`).
* **Пограничные правила потребителя** (сообщение 60 задаёт первые два, третье выведено из «неоднозначного порядка»):
  истечение исключительно (`t >= c_j + 250` — истёк), получение включительно (`lo_j <= t` — возможно получено),
  «получено наверняка» при `hi_j <= t`. Все три теперь закреплены примером `m60_exact` и тестами `ConsumerState`.
