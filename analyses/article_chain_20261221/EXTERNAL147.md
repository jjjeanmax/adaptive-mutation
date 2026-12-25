# Когда совпадения инструмента и времени недостаточно для привязки операции

25 декабря 2026 года. В [обезличенной выгрузке Lightcap Agent Runtime Telemetry Small](https://huggingface.co/datasets/Lightcap/agent-runtime-telemetry-small/tree/13594c46a48c49381c9279f7fb9b74ddb0ffabf6) для 546 запросов в момент записи обнаружена ровно одна операция того же инструмента. У **11 из 546** единственный кандидат имел другой идентификатор запроса.

## Что удалось проверить

По [описанию автора](https://huggingface.co/datasets/Lightcap/agent-runtime-telemetry-small/blob/13594c46a48c49381c9279f7fb9b74ddb0ffabf6/README.md) данные выгружены из трёх локальных хранилищ SQLite. В открытом срезе 2 262 операции, 9 903 события их исполнения, 14 053 записи аудита и 1 269 записей о созданных материалах. В последней таблице нет отдельных столбцов `request_id` и `operation_id`. Прямого подтверждения сохранности конечного объекта по этим ключам из неё не получить.

Для каждой операции по её уникальному `operation_id` нашли начальное событие `started` и последнюю запись в истории. Все 2 262 итоговых статуса совпали со статусом последней записи. У пяти операций событие завершения повторилось, ещё в одном случае после `reconciled` зарегистрировано `completed`. Конец интервала далее означает последнюю запись в срезе. Тогдашний наблюдатель не мог знать, что она последняя.

В журнале аудита 7 012 запросов и 7 041 ответ. Для 6 980 ключей есть один запрос и один ответ, для 30 ключей — один запрос и два ответа, для двух нет ответа, ещё у одного найден ответ без запроса. Для 538 из 2 262 операций по непустому `request_id` найдены и запрос, и хотя бы один ответ. Названия инструментов во всех этих связках совпали. Остальные 1 724 операции не имели совпавшей записи аудита в этой выгрузке. Причина отсутствия связи неизвестна.

## Проверка привязки без идентификатора

Сначала отбирали операции, у которых совпадает название инструмента и время записи запроса в аудите строго позже начала и строго раньше последнего события истории. Затем проверяли совпадение `request_id` без подбора границы по эталону. Это ретроспективное сопоставление, поскольку при выборе кандидатов использована и правая граница интервала.

| Кандидатов для запроса | Среди них есть совпадение ключа | В таблице операций нет ключа | Всего |
|---|---:|---:|---:|
| Нет | 0 | 6 230 | 6 230 |
| Один | 535 | 11 | 546 |
| Два | 3 | 233 | 236 |
| Всего | 538 | 6 474 | 7 012 |

Правило «выбирать только единственного кандидата» дало бы 535 совпадений, 11 противоречий ключу и 6 466 неопределённых ответов. Другая запись в том же интервале не восполняет отсутствие ключа. Проверка характеризует согласованность полей опубликованных таблиц. Независимость источников их формирования не установлена.

## Подтверждение приёма и результат

Ответы упорядочены по времени их записи в аудите. Итог взят из таблицы операций.

| Последовательность статусов в аудите | Итог операции | Количество |
|---|---|---:|
| Один успех | Успех | 496 |
| Одна ошибка | Ошибка | 8 |
| Принято, далее успех | Успех | 25 |
| Принято, далее ошибка | Ошибка | 5 |
| Только принято | Отмена | 4 |

Таким образом, при переносе первой отметки `accepted` на итог операции получилось бы 9 ложных подтверждений успеха из 34. Для 32 из этих 34 запросов разность отметок регистрации первого ответа и запроса не превосходит 250 мс. В этой подгруппе 23 операции успешны, 5 завершились ошибкой и 4 отменены.

У всех 538 связок событие начала датировано раньше записи запроса в аудите. У всех 521 успешных операций запись последнего ответа в аудите датирована раньше последнего события истории, у всех 13 ошибок — позже. Поэтому брать отметку записи аудита за точное начало работы или время получения результата потребителем без отдельной сверки нельзя. Срок выдачи решения оценивателя эти разности не измеряют.

## Граница вывода

Исходный материал не подтверждает, что это корпоративные инциденты. В четырёх таблицах нет независимой разметки назначения конкретной попытки, границ фазы и степени автономности агента. Успех вызова не означает штатную задачу, а ошибка не доказывает участие в инциденте. В расчёт точности q₀–q₅ допущено **0 пар**. Данные не использованы при обучении и выборе порогов.

## Повторный расчёт

Проверено с Python 3.12 и Polars 1.43.2. Расчёт читает только перечисленные столбцы, сверяет SHA-256 четырёх публичных файлов в памяти, выводит агрегаты. Он разобран после просмотра структуры таблиц и не является слепым испытанием.

```python
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
from urllib.request import urlopen
import polars as pl

base = "https://huggingface.co/datasets/Lightcap/agent-runtime-telemetry-small/resolve/"
rev = "13594c46a48c49381c9279f7fb9b74ddb0ffabf6"
pins = {
    "operations": "9fb8a1b19d5ae1f439fa8c3a09a45e8965801fd85937ef424788467dc7700655",
    "operation_events": "4db53085f861baff539e12c1a238dc82ec840d881f7b6ca02c488f3d70e96584",
    "audit_records": "44c223bf1fdb2817ce461c2cbf650f31723fe1a7008d41d7686535eff87f5f9d",
    "artifact_records": "a1e02f24eb11596dd12ca2e59f4be88b24872b1727c1b96bdc8463b268c1dd92",
}

def read(name, fields):
    with urlopen(f"{base}{rev}/data/{name}.parquet", timeout=30) as f:
        data = f.read(3_000_000)
    assert sha256(data).hexdigest() == pins[name]
    if name == "artifact_records":
        assert {"operation_id","request_id"}.isdisjoint(pl.read_parquet_schema(BytesIO(data)))
    frame = pl.read_parquet(BytesIO(data), columns=fields.split())
    print(name, frame.height)
    return frame.iter_rows()

ops = list(read("operations", "operation_id request_id tool_name status"))
assert len(ops) == len({x[0] for x in ops}) == len({x[1] for x in ops})
ev, req, resp = (defaultdict(list) for _ in range(3))
stamp = datetime.fromisoformat
for k,t,kind,status in read("operation_events", "operation_id event_time_utc event_type status"):
    ev[k].append((stamp(t),kind,status))
assert set(ev) == {x[0] for x in ops}
for r,t,kind,status,tool in read("audit_records", "request_id created_at_utc kind status tool"):
    assert kind in ("mcp_tool_request", "mcp_tool_result") and r
    group = req if kind == "mcp_tool_request" else resp
    group[r].append((stamp(t),status,tool))
read("artifact_records", "record_id")
print("audit multiplicity", Counter((len(req[k]),len(resp[k])) for k in set(req)|set(resp)))
ends, pairs, early, by_time = (Counter() for _ in range(4))
for k,r,tool,outcome in ops:
    assert k and r
    events = sorted(ev[k])
    assert len(set(t for t,_,_ in events)) == len(events)
    assert events[0][1] == "started" and events[-1][2] == outcome
    ends[tuple(kind for _,kind,_ in events if kind != "stage")] += 1
    if not req[r] and not resp[r]:
        continue
    (request,) = req[r]
    replies = sorted(resp[r])
    assert replies and all(z[2] == tool for z in [request]+replies)
    times = [z[0] for z in [request]+replies]
    assert all(t < u for t,u in zip(times,times[1:]))
    assert events[0][0] < times[0]
    pairs[tuple(z[1] for z in replies),outcome] += 1
    if times[1]-times[0] <= timedelta(milliseconds=250):
        early[replies[0][1],outcome] += 1
    by_time[outcome,times[-1] < events[-1][0],times[-1] > events[-1][0]] += 1
print(ends, pairs, early, by_time, sep="\n")
intervals = defaultdict(list)
for key,rid,name,_ in ops:
    intervals[name].append((min(ev[key])[0],max(ev[key])[0],rid))
links = Counter()
known = {x[1] for x in ops}
for rid, requests in req.items():
    if not requests:
        continue
    (request,) = requests
    t,_,name = request
    candidates = [r for s,b,r in intervals[name] if s<t<b]
    links[rid in known, len(candidates), rid in candidates] += 1
print("overlap",links)
```
