
## Что по архиву установить невозможно

| Серия | Исход | Почему | Состояние |
|---|---|---|---|
| contrast26 | все стадии и исходы ledger_phase и ledger_direct | политики не исполнялись (план {{c26.plan}}: static, phase, observable) | не измерен |
| contrast26 | исход к 3 с у {{c26.outside_horizon_3s}} задач (phase {{c26.policies.phase.by3_outside_horizon}}, observable {{c26.policies.observable.by3_outside_horizon}}; штатных {{c26.unfinished_regular}}, дополнительных {{c26.unfinished_extra}}) | вне горизонта: после 4-го шага 2 части из 3, последняя квитанция через {{ms:c26.unfinished_last_receipt_ns.0}}–{{ms:c26.unfinished_last_receipt_ns.1}} мс, пятой записи нет | не установлен; будущий опыт |
| contrast26 | благоприятность к 3 с: не определены {{c26.policies.phase.favourable_blocks_3s_undetermined}} и {{c26.policies.observable.favourable_blocks_3s_undetermined}} блоков из {{c26.blocks}} у phase и observable | вне горизонта (те же задачи); определённые {{c26.pairs.phase/observable.favourable3_blocks.determined_both}} блоков неблагоприятны у обеих | только границы {{range:c26.policies.phase.favourable_blocks_3s_bounds}} |
| ledger48 | исход к 3 с у {{l48.outside_horizon_3s}} задач (phase {{l48.policies.phase.by3_outside_horizon}}, observable {{l48.policies.observable.by3_outside_horizon}}, ledger_phase {{l48.policies.ledger_phase.by3_outside_horizon}}, ledger_direct {{l48.policies.ledger_direct.by3_outside_horizon}}) | вне горизонта: {{ms:l48.unfinished_last_receipt_ns.0}}–{{ms:l48.unfinished_last_receipt_ns.1}} мс до последней квитанции | не установлен; будущий опыт |
| ledger48 | благоприятность к 3 с: не определены {{l48.policies.phase.favourable_blocks_3s_undetermined}}, {{l48.policies.observable.favourable_blocks_3s_undetermined}}, {{l48.policies.ledger_phase.favourable_blocks_3s_undetermined}}, {{l48.policies.ledger_direct.favourable_blocks_3s_undetermined}} блоков | вне горизонта | только границы; разность ledger_phase − phase {{srange:l48.pairs.phase/ledger_phase.favourable3_bounds.difference_ledger_phase_minus_phase}} |
| approval49 | исход к 3 с у {{a49.outside_horizon_3s}} задач ({{a49.policies.phase.by3_outside_horizon}}, {{a49.policies.observable.by3_outside_horizon}}, {{a49.policies.ledger_phase.by3_outside_horizon}}, {{a49.policies.ledger_direct.by3_outside_horizon}}) | вне горизонта: {{ms:a49.unfinished_last_receipt_ns.0}}–{{ms:a49.unfinished_last_receipt_ns.1}} мс до последней квитанции | не установлен; будущий опыт |
| approval49 | благоприятность к 3 с: не определены {{a49.policies.phase.favourable_blocks_3s_undetermined}}, {{a49.policies.observable.favourable_blocks_3s_undetermined}}, {{a49.policies.ledger_phase.favourable_blocks_3s_undetermined}}, {{a49.policies.ledger_direct.favourable_blocks_3s_undetermined}} блоков | вне горизонта | только границы; разность ledger_phase − phase {{srange:a49.pairs.phase/ledger_phase.favourable3_bounds.difference_ledger_phase_minus_phase}} |
| approval49 | третья часть на 5-м шаге до 3 с у {{a49.unfinished_after_4steps}} задач | стенд 5-го шага не допускает, записей нет; время зависит от незаписанной задержки | расчётная модель (`approval49_check.py`); не наблюдалось |
| approval49 | исходы при подменах истории согласования: исчезновение, потеря хвоста, чужая привязка, обращённый результат (`replay.json`) | варианты не исполнялись; по п. 5 плана считаются только ответы и выбранные действия | исход не измерен; ответы — расчёт по старым записям |
| approval49 | отзыв согласования между решением и применением | не моделируется (п. 5 плана) | не измерен |
| reservation | исход к 3 с у {{res.outside_horizon_3s}} задач (phase {{res.policies.phase.by3_outside_horizon}}, linked {{res.policies.linked.by3_outside_horizon}}, direct {{res.policies.direct.by3_outside_horizon}}, reactive {{res.policies.reactive.by3_outside_horizon}}) | вне горизонта: {{ms:res.unfinished_last_receipt_ns.0}}–{{ms:res.unfinished_last_receipt_ns.1}} мс | не установлен; будущий опыт |
| reservation | благоприятность к 3 с: не определены phase {{res.policies.phase.favourable_blocks_3s_undetermined}}, linked {{res.policies.linked.favourable_blocks_3s_undetermined}}, direct {{res.policies.direct.favourable_blocks_3s_undetermined}} блоков; reactive — {{res.policies.reactive.favourable_blocks_3s_undetermined}} (определена во всех блоках) | вне горизонта; у reactive норматив уже нарушен в {{res.policies.reactive.background_norm_broken}} задачах, поэтому её границы {{range:res.policies.reactive.favourable_blocks_3s_bounds}} при любом продолжении | только границы |
| reservation | независимость {{res.tasks}} исполнений | план её не предполагает: 10 исходных блоков, 8 условий, 2 роли, 5 политик | не установлена |
| все четыре | норматив фона после 4-го шага до 3 с | не записано: обращения после 4-го шага не исполнялись | не установлен |
| все четыре | независимое получение фрагментов конечной стороной и время приёма по часам получателя | не записано: получатель хранил пересланные координатором значения; метки `stamp` идут по другим часам, складывать время разных узлов нельзя | не установлен |
| все четыре | недостижение дополнительной цели к 3 с хотя бы в одной задаче | ни одна незавершённая задача не наблюдалась до 3 с: «не получено к 3 с» — {{sum.by3_known_absent}} задач во всех сериях | не установлено ни разу |

Архив подтверждает, что после 4-го шага записей нет. В базе получателя ограничение `slot BETWEEN 1 AND 4`,
у каждой операции ровно 14 обменов, последний из них — квитанция 4-го шага.

## Сверки

### reservation и outcome79

Различия с linked по задачам (`differences_from_linked`), мой счёт против вывода `outcome79.py`
(личная копия, отдельный процесс; SHA-256 вывода `{{outcome79_check.sha256}}`):

{{OUTCOME79}}

Это {{res.blocks}} ячеек по две задачи. `done` в `outcome79.py` — итог за 4 шага. Исход к 3 с скрипт не
рассматривает, проверка срока у него — `0 < последняя квитанция − первый запрос ≤ 3 с`. Различие reactive
по `strict` целиком объясняется нормативом фона: {{res.policies.reactive.background_norm_broken}} ошибок фона,
применённые действия те же.

### Границы к 3 с без норматива и horizon55.json

`horizon55.json` на a94a90d (SHA-256 `{{horizon55_check.sha256}}`):

{{HORIZON55}}

## Ограничения

- Совпадение действий и исходов при равных сведениях получено на конечной сетке условий одного стенда.
  Эквивалентность на других службах и в других условиях из него не следует.
- Пары политик в каждом блоке — разные исполнения со свежими идентификаторами, но в одной сетке. Блоки
  связаны механизмом и условием, а не случайной выборкой инцидентов.
- Смысл имён политик различается между сериями. Например, phase/observable в approval49 уже сверяют
  поручение с дефицитом по движениям выписки (`approval49/observer.py`), а в ledger48 выписку не получают.
  Поэтому сравнение столбцов разных серий — не сравнение одной политики.
- Признаки правила выделены по чтению кода стенда на коммитах кода серий; правило не запускалось.
- Время везде дано по часам координатора от запроса `next`. Измерения сделаны на одном стенде и на другие
  узлы не переносятся.

## Как повторить

Из репозитория (программа сама извлекает закреплённые коммиты через `git archive`):

```text
python -I -X utf8 -B make_tables.py --from-git <репозиторий> [--safe-directory] \
  --outcome79 out/outcome79_run.json --json-out <каталог>/outcomes_series.json \
  --document out/part_head.md out/part_tail.md --out <каталог>/OUTCOMES_SERIES.md
```

Из распакованных копий: каталог `data/` получается тем же `git archive` закреплённых коммитов внутри этого
каталога и в ветку не входит.

```text
cd analyses/claude_validation/article3/outcomes_series
S=analyses/article_chain_20261221
python -I -X utf8 -B outcomes_series.py --out . --outcome79 out/outcome79_run.json \
  --horizon55 data/j55/$S/joint55/horizon55.json \
  contrast26=data/c26/$S/closed_loop/contrast26 ledger48=data/l48/$S/closed_loop/ledger48 \
  approval49=data/a49/$S/closed_loop/approval49 reservation=data/res/$S/closed_loop/reservation
python -I -X utf8 -B make_tables.py --json outcomes_series.json --out out/tables.md
python -I -X utf8 -B make_tables.py --json outcomes_series.json \
  --document out/part_head.md out/part_tail.md --out OUTCOMES_SERIES.md
```

Оба способа дают побайтно один и тот же `outcomes_series.json` и один и тот же документ; повторный запуск
даёт тот же SHA-256.
