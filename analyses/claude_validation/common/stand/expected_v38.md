# Таблица ожиданий пилота 76 (expected_v38.py)

Модель замысла, не результат: выведено из `enum76_r3_result.json` и `zeros76_r4_result.json` (группа plan76 `freeze76.json`, суммы сверены). Вид доказательства: проверка программ на одном компьютере через 127.0.0.1, не опыт.

Обозначения: смена A / смена B / исход B / 410 и продления у A; «0 (i)» — нуль по построению (при любой метке), «0 (ii)» — нуль только при верной метке Ф; для Д (вход — эталон закрытого плана) — пока эталон плана равен эталону журнала. A_loss — пара (число 410, число продлений) у A; слой пересчёта сверяет его с наблюдением по каждой величине отдельно (`evaluate_v38.against_expectations`).

## Этап 1: К, П, Д

| Ячейка | К | П | Д | К-П | К-Д | П-Д |
|---|---|---|---|---|---|---|
| c1 (running, low) | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) |
| c2 (running, high) | нет / нет / `delivered` / 0 и 0 | да / да / `not_delivered_confirmed` / 1 и 1 | нет / да / `not_delivered_confirmed` / 0 и 0 | B_outcome: различие; A_loss: различие; A_outcome: 0 (i) | B_outcome: различие; A_loss: 0 (ii, эталон); A_outcome: 0 (i) | B_outcome: 0 (ii, эталон); A_loss: различие; A_outcome: 0 (i) |
| c3 (completed, low) | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) |
| c4 (completed, high) | нет / нет / `delivered` / 0 и 0 | да / да / `delivered` / 1 и 1 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: различие; A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (ii, эталон); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: различие; A_outcome: 0 (i) |

## Этап 2: К, П, Ф

| Ячейка | К | П | Ф | К-П | К-Ф | П-Ф |
|---|---|---|---|---|---|---|
| c1 (running, low) | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) |
| c2 (running, high) | нет / нет / `delivered` / 0 и 0 | да / да / `not_delivered_confirmed` / 1 и 1 | нет / да / `not_delivered_confirmed` / 0 и 0 | B_outcome: различие; A_loss: различие; A_outcome: 0 (i) | B_outcome: различие; A_loss: 0 (ii); A_outcome: 0 (i) | B_outcome: 0 (ii); A_loss: различие; A_outcome: 0 (i) |
| c3 (completed, low) | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (i); A_outcome: 0 (i) |
| c4 (completed, high) | нет / нет / `delivered` / 0 и 0 | да / да / `delivered` / 1 и 1 | нет / нет / `delivered` / 0 и 0 | B_outcome: 0 (i); A_loss: различие; A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: 0 (ii); A_outcome: 0 (i) | B_outcome: 0 (i); A_loss: различие; A_outcome: 0 (i) |

## Утверждения сообщения 78

* При нулевой цене и верных метках эквивалентность П и Ф по исходу B ожидаема (сообщение 78): да (при нулевой цене П и Ф не различаются ни по одной величине ни в одной ячейке при верных метках).
* При ненулевой цене преимущество может касаться только нагрузки на A (сообщение 78): да (при объявленной цене П и Ф различаются только потерями A, ячейки c2, c4).

Ошибки метки (этап 2): из 36 сочетаний П и Ф различаются по исходу B или потерям A в 14 (по исходу B — 6, по потерям A — 12).
