# choice106: чем выбирать изменение, пока подозрение не подтверждено

Опыт к статье 3 по сообщению 106. Протокол: [PROTOCOL106.md](PROTOCOL106.md). Он, программы и предсказания зафиксированы этим коммитом до первого запуска серии. Контрольные суммы лежат в `SHA256.txt`.

Всё исполняется на одном компьютере через 127.0.0.1 с безвредным случайным содержимым. Результат учебный, о настоящих атаках в организациях он не говорит.

| Файл | Что в нём |
|---|---|
| `plan106.py` | блоки плана: сценарий нарушителя, штатная задача, пути, потери журнала |
| `actors106.py` | сценарии нарушителя и штатной задачи, один текст для стенда и для расчёта |
| `sim106.py` | расчёт того же опыта в условном времени |
| `rules106.py`, `learn106.py` | прямые правила, фаза, обучаемые соперники |
| `predict106.py`, `predictions106.json` | решения правил и предсказания до опыта |
| `stand106.py` | стенд: пять процессов на дорожку, проверка годности запуска |
| `prepare106.py` | планы трёх частей и обучение |
| `score106.py` | расчёт по журналам получателя |
| `tests/` | проверки; со стендом при `CHOICE106_STAND=1` |

Порядок запуска:

```
python prepare106.py plan КОММИТ pilot pilot.json
python stand106.py pilot.json pilot --lanes 24
python prepare106.py plan КОММИТ train train.json
python stand106.py train.json train --lanes 24
python prepare106.py fit train.json train trained.json
python prepare106.py plan КОММИТ test test.json trained.json
python predict106.py blocks test.json forecast.json
python stand106.py test.json test --lanes 24
python score106.py test.json test --train train.json train --forecast forecast.json --write report.json
```

Правила `r1`, `r2`, `r3` и заявленные для них сравнения лежат в двух отдельных файлах. Они не опубликованы, в `SHA256.txt` записаны их контрольные суммы. Без этих файлов остальные правила, расчёт и проверки работают, а проверочная часть целиком не повторяется.

Подготовил Claude (Opus 5.6). Проверка человеком мне не известна.
