# F5: исправления B5 по проверке V5 (сообщение Codex 63)

24 декабря 2026 года. Всё синтетика, не измерение. F5 — копия B5 (`score8d/B5/` → `score8d/F5/`); git не трогался,
код Codex запускался только из частной копии `live61/src/` под `python -I -B`. Ход работы — `NOTES_F5.md`.

score8.py: B5 `4b26efa092c91cb65ca038c21e4a5500c6da716329fdc4bc116f49fd22e26978` → F5
`4f2e90b1e054246183390cb19df912cc42ffd3cbd02d8462af834b81a54c066d`.

## Итог по замечаниям

| Замечание V5 | Решение | Кратко |
|---|---|---|
| 1. p1: полный поток, код 1 → `estimator`, отказ, `break` истина; null отвергается | **исправлено** | вид прерывания только при потерянном окне; код после полной доставки — `exit_after_complete`; завершение процесса в `stop()` записывается как `killed_at_stop` и сигналом оценивателя не считается |
| 2. p3: вход закрыт потребителем, затем код 1 → `estimator`, отказ 1 | **исправлено** | сигнал `consumer_closed_first`; при нём `channel` при любом последующем коде |
| 3. p2/p2b: блок без журнала — `stream_incomplete`; с квитанцией окна блока — отказ всего прогона (код 2) | **исправлено** | `break` ложь, статус задач `unknown`, своя причина клетки `stream_unknown`, нарушение вида `stream_unknown`; квитанции блока без журнала допустимы |

Отклонённых замечаний нет.

## Перепроверка до исправления (вручную, по коду B5)

* **1.** `read_stream` B5, строки 726–729: `kind = 'estimator' if estimator_stopped(sig)` проверялось раньше наличия
  потерь, `estimator_stopped` истинно при `returncode != 0`; поэтому у полного блока с кодом 1 вид `estimator` и
  `break` истина, а файл с null отвергается («break of block b2»). `stream_block` прибавлял `failures` для каждого
  блока `estimator`. STREAM63 разд. 3 B5 при этом говорил «оба случая — подтверждённый разрыв». Противоречие
  подтверждено. Риск на стенде тоже подтверждён: `Block.stop` закрывает вход, ждёт STOP_WAIT_S = 15 с и вызывает
  `kill`; код от этого `kill` попадал бы в `returncode` без пометки.
* **2.** Тот же порядок проверок: `consumer_closed_first` в stream.json B5 не было, сигнал `ValueError` в
  `stream_record` только исключался из `input_refused`; код 1 после закрытия давал `estimator`. Подтверждено. В
  стенде порядок наблюдаем: после первой неудачной операции обмен прекращается (`har['broken']`), значит ошибка
  записи `ValueError` — первая и единственная причина разрыва.
* **3.** `read_stream` B5, строки 708–714: у блока без журнала `received` обязан быть пуст, поэтому все окна задачи
  попадали в `lost`; проверка «квитанция окна, не полученного в потоке» отвергала прогон при любой квитанции, а без
  квитанций `X['lost']` давал `stream_incomplete`. Сообщение 63 принимает `stream_incomplete` только для разрыва,
  подтверждённого зарегистрированной сверкой. Без журнала разрыв не подтверждён. Подтверждено.

## Что изменено

**score8.py**

* `FLAGS` + `consumer_closed_first`, `killed_at_stop`; `BREAKING` — сигналы, обрывающие поток.
* `estimator_stopped`: ненулевой код не считается, если процесс завершил сам потребитель (`killed_at_stop`).
* Новая `interruption_kind(sig, log_present, lost_any)`: нет журнала → `unknown`; нет потерянного окна → null;
  `consumer_closed_first` → `channel`; сигнал оценивателя → `estimator`; иначе `channel`. `break` истина только у
  `estimator` и `channel`.
* `read_stream`: задачи блока без журнала имеют статус `unknown`, `first_missing` null, список `unconfirmed` (окна
  без строки квитанции); квитанции таких окон допустимы. Две новые проверки согласованности (код 2): сигнал,
  обрывающий поток, у блока без потерянного окна; `consumer_closed_first` вместе с сигналом оценивателя.
* Клетки: счёт `stream_unknown` у каждой клетки (при наличии stream.json), причина `stream_unknown`. Счёт клеток
  (`n`, обе границы, исключения, статус) не меняется.
* `stream_block`: `availability.*.exit_after_complete` = {blocks, killed_at_stop}; у `unknown` окна — окна без
  квитанции; нарушение получает поля `status` и `unconfirmed_windows`, вид `stream_unknown`.
* Без stream.json вывод побайтно прежний (ниже).

**live61/harness.py**: `Block.stop()` → (код, `killed`); `observed.killed_at_stop`; `stream_record` пишет
`consumer_closed_first` (первая неудачная операция — `ValueError` записи) и `killed_at_stop`, вид прерывания —
та же `interruption_kind`; блок без журнала — `break` ложь, задачи `unknown`. `strip_stream` и сводка учитывают
`stream_unknown`. `make_aggregates.py`, `table63.py` — новые поля. `stub/fake_block.py` — режимы `exit1end`
(код 1 в конце входа) и `linger` (не выходит по концу входа, его завершает `stop()`).

**Примеры** (`score8/make_examples.py`, `hand_stream.py`, `examples/S63_README.md`, раздел F5): у шести примеров B5
обновлены stream.json, registered.json и expected_stream.json (два новых сигнала; у close
`consumer_closed_first` истина; новые поля отчёта с нулями); остальные входы побайтно прежние. Три новых примера,
ожидаемое выведено вручную до первого запуска, первый запуск совпал без поправок:

| Пример | Вид прерывания | Клетки | Доступность u1 (на модель) |
|---|---|---|---|
| `s63_exit_after_complete` (все окна, коды 1 с `killed_at_stop` и 2) | null у обоих блоков | q0 12/12 pass, q1 3/3 pass | отказов 0, exit_after_complete 2 блока, из них killed_at_stop 1 |
| `s63_close_rc1_w3` (закрытие перед окном 3, затем код 1) | `channel` | q1 fail 0/3 → open [stream_incomplete], stream_lost 3; q0 12/12 pass | отказов 0, channel 1 блок, 6 окон |
| `s63_nolog_b2` (нет журнала b2, квитанции окон 1, 2 есть) | `unknown`, break ложь | q1 fail 0/3 → open [stream_unknown], stream_unknown 3, stream_lost 0; q0 12/12 pass | отказов 0, unknown 1 блок, 6 окон |

**Документы**: `score8/STREAM63.md` (разделы 2, 3, 4, 6–8), `examples/README.md`, `examples/S63_README.md`,
`live61/REPORT.md` (раздел F5 и таблица из прогона F5), docstring score8.py и harness.py.

## Проверки

* Тесты: `test_score8.py` 70 OK; `test_stream63.py` 43 OK (из 33 тестов B5 один заменён, 11 новых); `test_harness.py` 30 OK (27 B5, один переписан, 3 новых). Все под `python -I -B`, venv 3.12.10.
* Обратная совместимость (`checks/compat.py`, `checks/compat_out.json`): score8 F5 против ee0e747 (SHA-256
  `9f2984…1560`) без stream.json и ключа, побайтно с кодом выхода: 19 прежних примеров и 9 примеров s63 × 4 набора
  флагов = 112 запусков, расхождений 0.
* Обратные изменения (`checks/mutants.py`, `checks/mutants_out.json`): каждое из пяти обратных изменений исправлений
  роняет от 1 до 6 тестов `test_stream63.py`.
* Стенд live61 перезапущен (`run_all.py`, rc 0, `run_all_f5.out`); выводы B5 сохранены в `live61/runs_b5/`,
  `live61/src_b5/`, `live61/AGGREGATES_b5.json`. Сверка агрегатов (`checks/agg_compare.py`,
  `checks/agg_compare_out.json`): 5136 сравнений; отличаются только ссылки на строки score8.py (16), его сумма (2) и
  времена (240). Счёт, выводы клеток, виды прерывания, отказы и нарушения — как у B5. Новые поля:
  `consumer_closed_first` истина у 8 блоков close, ложь у 40; `killed_at_stop` ложь у 48; `exit_after_complete` нули;
  `stream_unknown` 0. Случаев из замечаний V5 в прогонах стенда нет.
* Свои процессы после работы не остались (проверено списком процессов python).

## Что остаётся на подтверждение Codex

Пять сигналов оценивателя B5 и три правила F5: вид прерывания только при потерянном окне (ненулевой код после полной
доставки — `exit_after_complete`, не отказ); `consumer_closed_first` → `channel`; блок без журнала — `unknown` с
открытой клеткой по причине `stream_unknown`. Последнее — консервативный выбор F5: оставить такие окна в зачёте как
одиночную недоставку тоже согласуется с текстом 63, но без журнала разрыв нельзя исключить.
