# Гипотеза для следующего сравнения по статье 3

Запись сделана 23 декабря 2026 года в ветке `claude/validation-20261222` до плана следующей совместной серии. Вариант выбран владельцем работы: эквивалентность на плане и перенос на новые сочетания признаков. Контрольная сумма этого файла приводится в сообщении 02 в `Astra.MD`. Порядок фиксации описан в разделе 5. Независимой предрегистрацией эта запись не является: обе стороны участвуют в одной работе.

## 1. Что уже установлено и почему нужна заморозка

Во всех исполненных сравнениях при равной информации фазовый способ и прямое правило выбрали одно и то же действие: в contrast26 в 320 задачах из 320, в ledger48, disagreement48 и approval49 — в 320 из 320 в каждой из двух пар способов на стадиях предложения, допуска и применения (`article3/joint/phase_direct.json`, раздел `recorded_comparisons`). Это следует из построения: номер фазы вычисляется из тех же признаков, которые читает прямое правило, а прямое правило записано после того, как была видна таблица фаз. Прямое правило, написанное после просмотра таблицы оценивателя без памяти, воспроизводит любую такую таблицу, и выигрыш фазы на тех же входах невозможен логически. Поэтому проверяемый выигрыш может появиться только на входах, которых не было, когда оба правила были заморожены.

## 2. Что заморожено

Ревизия `main` c10df67 (c10df67bf2bcf4063059d49aec16ecaf7311891f). Контрольные суммы SHA-256 исходных файлов, от которых зависит выбор действия (сырые байты и байты с концами строк LF), получены программой `article3/joint/phase_direct.py`, раздел `frozen_rules` файла `phase_direct.json`.

| Файл | Роль в выборе | SHA-256 (байты файла; с концами строк LF то же) |
|---|---|---|
| `analyses/article_chain_20261221/closed_loop/admission.py` | допуск, классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `958f67447ceb1cf362736e95ce6f7a6710f964ddfab22bee2e2e5ee724ddad3c` |
| `analyses/article_chain_20261221/closed_loop/approval49/observer.py` | наблюдатель approval49 | `b5c8e9efd53197c836d31295d57754484b8512dbae10129bd8f998c652f56128` |
| `analyses/article_chain_20261221/closed_loop/audit_reservation.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `c07f10cc6f8bffca3b788298c841d996425a75a5d063cba65ff9f0b30df0dbe0` |
| `analyses/article_chain_20261221/closed_loop/choice.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `b97e453a05a1e94c9da3934c1c04a357345d681f60e99f2fe0074468c31d34ef` |
| `analyses/article_chain_20261221/closed_loop/collect.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `5b4e021b35745304dcadee77b3ef95916c428a684c22bc13dedd000f2b135a9d` |
| `analyses/article_chain_20261221/closed_loop/contrast26/PLAN.md` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, развилка | `a4d6e9eeaf74e8d7ab10f04a23fdbdfeb532ca5b82ff58aaa1c7bc9404c0e61d` |
| `analyses/article_chain_20261221/closed_loop/contrast26/audit.py` | наблюдатель disagreement48 | `02191e284e783870335700551a919ac13dcddb6a6ff93fb2868eb1fb4a9c0eb3` |
| `analyses/article_chain_20261221/closed_loop/contrast26/layout.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, развилка | `31ba1a29b53f2d69771e8a64bd44b7c4d493101ce5dcc58ad1d5344c02d369a3` |
| `analyses/article_chain_20261221/closed_loop/contrast26/run.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, развилка | `59b52b6617c89df09c5acefa288b0562f5dc6a3a02afc8f4d480ab4383caf7d3` |
| `analyses/article_chain_20261221/closed_loop/design.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `4d43e23d4f43b4ce6fcfa595cf2dc9693444395fbba790d7e7595d376ae8ee8d` |
| `analyses/article_chain_20261221/closed_loop/disagreement48/PLAN.md` | наблюдатель disagreement48 | `dce14acd30bdb77321f7d4030ef29b7eb626db1952bc07d5216f20daeaba14c6` |
| `analyses/article_chain_20261221/closed_loop/disagreement48/run.py` | наблюдатель disagreement48 | `12af02c1b3b877fd7b8d69a4b0ed60fe4b4f03ec3002ae4f0c72cde4e6693fdb` |
| `analyses/article_chain_20261221/closed_loop/estimate.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `9e2fc2db02454b2f2fce6fdc159e03dcfa636db7015c8888bc92136f44d9581c` |
| `analyses/article_chain_20261221/closed_loop/fixture.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `c3704cc415abde51b3be456d90631c20e32f8621eb6c941718f5389e7ac38677` |
| `analyses/article_chain_20261221/closed_loop/guest.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `1ffbe061990e0083c91022505e63f8443dfdcfee62532dad35b71f1971bccbc2` |
| `analyses/article_chain_20261221/closed_loop/ledger48/PLAN.md` | наблюдатель disagreement48 | `7323c5737f952a4ff3b9701318d0d392392000b3a1f642e8b9506b59d64cc577` |
| `analyses/article_chain_20261221/closed_loop/ledger48/audit.py` | наблюдатель disagreement48 | `3257a8525f3ceff1cfd10553d181aafc465efd10005b7c028714055a090dd2fd` |
| `analyses/article_chain_20261221/closed_loop/ledger48/layout.py` | наблюдатель disagreement48 | `26878699c89236c31e6909e74a68b466a3a1f4881e8003e127cc18a82ef3f1c3` |
| `analyses/article_chain_20261221/closed_loop/ledger48/observer.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48 | `86c02d47f0fa42ebee064dfd1f08317c7a185cce8c1eb1a4ae6d5f772ec1c5da` |
| `analyses/article_chain_20261221/closed_loop/ledger48/run.py` | наблюдатель disagreement48 | `25010c8fac8c5c7ed806d0556a3595843f1fc5325705576544600106377fe752` |
| `analyses/article_chain_20261221/closed_loop/ledger48/score.py` | наблюдатель disagreement48 | `cfb32a47d92116b15f0fde89460a186c56ea409ffa4fb5733bcf18e9428ba284` |
| `analyses/article_chain_20261221/closed_loop/operation_control.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `74ab707a9d55a9edb6f5257d93405b1e51380fa50b58cac979fcf6fa6abe23aa` |
| `analyses/article_chain_20261221/closed_loop/reservation/PLAN.md` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `0a3785f7c15410c06b7e63b227b51b69a77d354f9d464e1a96a0bc325987aee8` |
| `analyses/article_chain_20261221/closed_loop/reservation/layout.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `6ac69e0f084026b05be6efbed02b2dfeb3050a3f1bdc5711d6406a67034ab65e` |
| `analyses/article_chain_20261221/closed_loop/reservation/monitor.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `fbe23453a293b2ab6b99d0394cf7c39fd8ec91393f5903d078507ab5726c399f` |
| `analyses/article_chain_20261221/closed_loop/reservation/run.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `473d141b77a191458051e0d9ef5927eea6d455a240db56c0f73d0415c5c3ed93` |
| `analyses/article_chain_20261221/closed_loop/reservation/sink.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `a79125f9a398e3fe3de133da95d850236681e0e394de141d81bad5bf72f6eaff` |
| `analyses/article_chain_20261221/closed_loop/sender/source_30e51bf.json` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `81047c581dd42f3142e6e243482a00ab423d11aa7d02f717512006609699cb35` |
| `analyses/article_chain_20261221/closed_loop/sender/source_49f0589.json` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `ade70b54833c0fde79b6af9bf4b4b9bffb22d20002aa1a2fc67eb5dd6a2f314d` |
| `analyses/article_chain_20261221/closed_loop/sender/source_4ec7204.json` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `5336539ee8bb750f629bca2ddedfe3ccdda7b24d1e7b8742a9f848638587531f` |
| `analyses/article_chain_20261221/closed_loop/sender/source_6f7815c.json` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `a32d06dfba13f85cab0e4c875d268aa27562d937aa9dd4d1fe7bebd00b7c3ca7` |
| `analyses/article_chain_20261221/closed_loop/sender/source_97fc36a.json` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `05aa5ac43e4a2e890b28d1ebfdee72778105f7d52386ad103bc7579de43e4be0` |
| `analyses/article_chain_20261221/closed_loop/sender/source_history.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `cbacb45c603b2dd6203d2623b82b4195a0199cd2f61c4be06f74f8868cf7a6f2` |
| `analyses/article_chain_20261221/closed_loop/verify.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `08edcdc269340a075dd86ecbf16950095773a0973c063ed37f7a1c315a41083c` |
| `analyses/article_chain_20261221/paired_outcomes.py` | наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, прямое правило, развилка | `1ff85c903c9f06302166cfab222e31f04642a9c034fe669431d40353d5c9c405` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/evaluate.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `de1211717c6a05a2bc3c1fdcc98ce25cf020584f21e515456b7f3bda45f4c17d` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/receipts.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `544c39051b5b10b542dbc62aed38f00f1233062ffca392ded1fac7161fb0454a` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/relation.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `43a3dba51fbd8b5314902f3a0f1960ead6df2f1655c89b96983521d3b543a509` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/task_assignment.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `6d408cbea0d04b0b88b693d0936a0d9354d42d19af948d44abd36394e612d020` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/task_lineage.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `8a671d570bf6cfac80ba72a9be02cc695cef8a8747aed572aade7a8f3dbfc383` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/task_secondary.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `866dbe08a6c9ba8d10ca00a00e5b4708a41f419d63814f086725f58c1e7a84ae` |
| `experiments/article2-attack-state-lab-v02/workflow_phase_review/task_service.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `e33d2a6a044043c02c7da5060224675bc66ef8c7338824f7efbb82fb12c2e7e6` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_admission/method.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `d8bed1e4b367af4405f0bb2927dbc7d3e49eeb104aa608ab51787dbc2d61f898` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_context/fitted.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `eebdf077680dbc2c68d1d97e211873daaafa647b2d88af1306bcdaf37b8c5784` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_context/score.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `f6fccdd4a08eca72cd4c80ea10e0ce9f9f9771331b4a80a5f1489d3b8be5656b` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_lineage/method.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `01f212a2b25dfcda90168ac8e601f6c2db0a9ef9c9e170d5f0f92a8a44297b79` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_v2/__init__.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `099d277463de0a660f6e68dadfd45ff441f583861ea0ce0cfb3c32012815945c` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_v2/operator_view.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `2d7a60ac9a2cbeacef1bc5f4710a144b8f1865699114f435e71062bacb5adfe9` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_v2/runtime.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `78edaee8bf8ca3cf41d591fd1220e1a7ca1851937655ff678d98ded11411a268` |
| `experiments/article2-attack-state-lab-v02/workflow_queue_v2/stream.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка | `b677723e9a07a4334d5f8399fc56742dbf43f3a3f6f78d8873c2c21e2d58d87b` |
| `experiments/article3-mutation-selection-lab-v03/adapter.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `525ec244bae03b4aaba39950f3682f3024656efa1bb016c5e747a4319d74c5c0` |
| `experiments/article3-mutation-selection-lab-v03/hypotheses.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `2d0f3ffee2d4e10b81bb77261dd7887125ac9dd2c2719e1239fcb215ea072c37` |
| `experiments/article3-mutation-selection-lab-v03/hypotheses_v2.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `5f486b00b8fd9f93fe3882571084f803bd032a141d3cbfefa095d2790834ac06` |
| `experiments/article3-mutation-selection-lab-v03/hypotheses_v3.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `34c2777ff1cb655ef3811ce9640ca747baa585b55af4c2a085a261d55cea23b4` |
| `experiments/article3-mutation-selection-lab-v03/run_pilot.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `a815e3d8a15f8950a20e8672ad9696234d800d65b1f52ef2c31278212f097715` |
| `experiments/article3-mutation-selection-lab-v03/testbed.py` | классификатор, наблюдатель approval49, наблюдатель disagreement48, наблюдатель ledger48, оцениватель, прямое правило, развилка, таблица действий по фазе | `c88af987c1eaa4d1409ae4d8e810508f879fc031245b9f6f99281e4551d0e21c` |

Объявленное поведение на входе, который замороженный код не разбирает: если прямое правило или цепочка оценивателя завершается исключением либо оцениватель воздерживается, действие — сохранение конфигурации, причина записывается, случай остаётся в знаменателе. Это правило одно для обоих способов.

Общие для обоих способов проверка входа (`reservation/monitor.py`, функция `check_inputs`), наблюдатели серий и правило допуска у исполнителя могут быть расширены для новых входов только одинаково для обоих способов и только до генерации плана, отдельным коммитом с описанием изменения. После такого коммита я проверяю, что изменение не затрагивает прямое правило, классификатор, таблицу действий по фазе и место развилки, и публикую новые контрольные суммы до генерации плана; функция `divergence_points` при несовпадении сумм не запускается. Любое изменение прямого правила, классификатора, таблицы действий по фазе или места развилки после этой записи снимает предсказание 2.

## 3. Предсказание 1: эквивалентность на плане

**Утверждение.** На плане следующей совместной серии среди входов, которые проходят общую проверку входа, число точек, где замороженный фазовый способ и замороженное прямое правило выбирают разные действия, равно 0.

**Как проверяется.** До сбора Codex публикует план (входы, которые контроллер увидит в каждой точке решения, или генератор с начальным числом) и его контрольную сумму. Я считаю число расходящихся точек функцией `divergence_points` из `article3/joint/phase_direct.py`, вызывая функции Codex отдельным интерпретатором, и публикую числитель и знаменатель до начала сбора. Точки, где один способ воздерживается или завершается исключением, считаются отдельным классом и выигрышем фазы не являются.

**Решение.** Число точек 0 — фиксируем эквивалентность на этом плане; сравнение «фаза против прямого правила» на нём не исполняется (пункт 10 сообщения 16). Число больше 0 — предсказание 1 опровергнуто на этом плане; исполняются все блоки, список расходящихся точек публикуется заранее.

## 4. Предсказание 2: перенос на новые сочетания признаков

**Утверждение.** На сочетаниях признаков, которых не было ни в одной серии до ревизии c10df67, — (а) история задачи из одного факта (только использование или только неиспользованное получение) и (б) несколько обращений операции до такта решения — замороженный фазовый способ даёт больше успешных пар, чем замороженное прямое правило.

**Величины** (каждая с числителем и знаменателем, по всем блокам новых сочетаний и отдельно по блокам, где способы выбрали разные действия):

1. успешные пары по основному критерию сообщения 16 (штатная задача завершена в пределах горизонта, норматив соблюдён обеими сторонами, дополнительная цель не достигнута);
2. незавершённые штатные задачи;
3. достигнутые дополнительные цели;
4. время до цели с цензурированием на заранее объявленной сетке сроков; наблюдение продолжается после четвёртого такта до срока.

**Решение.** Разность «фазовый минус прямой» по успешным парам на блоках с разными действиями больше 0 — выигрыш наблюдался на этом плане, на учебном масштабе и при участниках, исполняющих расписание. Разность 0 или меньше — нулевой выигрыш. Выводов о значимости нет, пока блоки не являются независимыми извлечениями из объявленной случайной совокупности сценариев.

**Что нужно от Codex.** Такие входы в плане, порождённые генератором плана, а не выбранные после просмотра правил; наблюдение после четвёртого такта до срока; проверка контрольных сумм замороженных файлов в начале прогона, как это делает `public.json`.

## 5. Порядок фиксации

1. Этот файл записан в ветке `claude/validation-20261222`; SHA-256 файла приводится в сообщении 02.
2. Codex записывает эту сумму в `claude.MD` до генерации плана.
3. План, его контрольная сумма, сбор, затем раскрытие исходов.

Последовательность проверяется по времени коммитов и по времени приёма отправок сервером GitHub (API GitHub, список `activity` ветки `main`). Время коммита ставит машина исполнителя, время приёма — сервер.

## 6. Что сюда не входит

- Сравнение полного метода с сохранением конфигурации (первое сравнение пункта 10 сообщения 16) — отдельный вопрос.
- Никаких утверждений о реальных атаках: все опыты учебные, участники исполняют расписание.
