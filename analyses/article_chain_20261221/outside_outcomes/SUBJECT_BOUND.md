# Для каких запросов потребуется отдельное свидетельство

В учебной выборке [Ariel Cyber](https://github.com/ArielCyber/cloud_log_sampling/blob/18d3f248f4def592f4e86152c3fcb54506fbcbf6/README.md) взяты все 24 разных обращения ListBuckets, по 12 каждой роли. Рассматривается ретроспективное ограничение на **детерминированное** решение с фиксированными признаками. Учитывается вся разметка, включая проверочную. Поэтому полученная граница может быть недоступна на новом журнале.

## Два разных ограничения

Для 12 событий каждой стороны требуется не менее 10 верных ответов и допускается ноль ошибок при порогах 80% и 5%. Одна ошибка уже превышает 5%. При одних и тех же признаках правило даёт один и тот же ответ. Группа, в которой есть обе роли, вынуждает сохранять неопределённость. Обозначим числа двух ролей в группе i через aᵢ и bᵢ. Тогда числа верных однозначных ответов без ошибок ограничены сверху

- для сценария суммой aᵢ по группам с bᵢ = 0,
- для штатной работы суммой bᵢ по группам с aᵢ = 0.

Границы достигаются одновременно при знании всех меток. Если нужен обязательный выбор одной роли без ограничения ошибок, верхняя граница верных равна сумме max(aᵢ, bᵢ).

Допустим, для части обращений поступает дополнительное достоверное свидетельство. Оно может разрешить только конкретное обращение. В исходно смешанной группе другие обращения сохраняют неопределённость. Например, подтверждение одной задачи не меняет статус соседней. Отсутствие свидетельства ничего не говорит о роли. При этом условии для каждой стороны требуется разрешить хотя бы max(0, 10 − C) дополнительных событий, где C — её граница без ошибок. Это нижняя граница числа разрешённых событий при таком порядке использования сведений. Одна запись может покрывать несколько событий. При изменении набора признаков или правила переноса свидетельств нужен новый расчёт.

## Проверка на одинаковых событиях

Везде используются одна служба и операция. Сначала берутся два индикатора за предыдущую минуту службы, затем такие же индикаторы по субъекту во всех службах. Строки 3 и 4 независимо дополняют строку 2. Счётчики относятся ко всем обращениям субъекта и отдельно к данной операции. В параметры запроса включены реквизиты субъекта, регион, адрес, клиентская программа и нормализованное содержимое параметров. В последней строке добавлено сравнение псевдонима доступа. В парах чисел первым указан сценарий, вторым штатная работа.

| Доступные признаки | Группы | С одним событием | Максимум при обязательном выборе, из 24 | Максимум без ошибок | Требуют отдельного разрешения |
|---|---|---|---|---|---|
| 1. История службы | 3 | 1 | 13 | 0 и 1 | 10 и 9 |
| 2. Обе истории | 4 | 1 | 13 | 0 и 1 | 10 и 9 |
| 3. Обе истории и два счётчика | 14 | 8 | 18 | 6 и 4 | 4 и 6 |
| 4. Обе истории и параметры запроса | 6 | 2 | 15 | 2 и 2 | 8 и 8 |
| 5. Как в строке 4 и идентификатор доступа | 22 | 20 | 23 | 11 и 11 | 0 и 0 |

Во второй строке группы имеют состав (0, 1), (1, 1), (2, 2), (9, 8). Всего 81 отображение четырёх групп в три ответа. Только два не дают ошибок. При благоприятном выборе остаётся одно верное штатное событие. Для проверки фаз вывод не используется.

Последняя строка показывает риск запоминания. В 20 группах из 22 каждый ключ встречается один раз. Присвоение роли этим ключам потребовало знания проверочных меток. Есть и два запроса разных ролей с одним псевдонимом доступа с разницей в две секунды. Использовать эту строку как свидетельство успешного распознавания нельзя.

[Основное сравнение](actor43/README.md) выполнено с фиксацией правил до расчёта на ранее изученных архивах. Строки 3–5 — дополнительный исследовательский анализ. **Следующая проверка** должна считать своевременные подтверждения отдельно в смешанных группах. Итоговый охват всего архива может скрыть отсутствие подтверждений именно там, где назначение задачи неоднозначно.

## Воспроизведение

Python 3.12 в каталоге `outside_outcomes/actor43`, доступ к открытому архиву. В отличие от основного расчёта здесь границы каждой минуты найдены двоичным поиском. Вывод идёт в порядке строк 2, 3, 4, 5, 1. Для таблиц до шести групп дополнительно перебраны все отображения.

```python
from bisect import bisect_left
from collections import defaultdict
from datetime import datetime
from itertools import product
from history import (URL, urlopen, SHA, sha256, deduplicate, require,
                     ZipFile, BytesIO, json, FIELDS, TARGET)

with urlopen(URL, timeout=60) as f:
    wire = f.read(10485760)
require(sha256(wire).hexdigest() == SHA, 'source changed')
with ZipFile(BytesIO(wire)) as z:
    rows = deduplicate(json.loads(z.read('merged_cloudtrail.json'))['Records'])

def subject(row):
    uid = row['userIdentity']
    return tuple(uid.get(k) for k in FIELDS)

def time(row):
    return int(datetime.fromisoformat(row['eventTime']).timestamp())

def operation(row):
    return row['eventSource'], row['eventName']

stamps = defaultdict(list)
for row in rows:
    a, s = subject(row), row['eventSource']
    stamps['service', s].append(time(row))
    stamps['subject', a].append(time(row))
    stamps['same', a, operation(row)].append(time(row))
    if 'errorCode' in row:
        stamps['failed', s].append(time(row))
        stamps['failed', a].append(time(row))

groups = [defaultdict(lambda: [0, 0]) for _ in range(5)]
for row in rows:
    if operation(row) != TARGET:
        continue
    a, s, t = subject(row), row['eventSource'], time(row)
    require(all(a) and row['userIdentity']['accessKeyId'], 'missing subject')
    def count(*key):
        times = stamps[key]
        return bisect_left(times, t) - bisect_left(times, t-60)
    n = count('subject', a)
    base = (bool(count('service', s)), bool(count('failed', s)),
            bool(n), bool(count('failed', a)))
    request = base + (a, row['awsRegion'], row['sourceIPAddress'], row['userAgent'],
                      json.dumps(row['requestParameters'], sort_keys=True))
    variants = [base, base+(n, count('same', a, TARGET)), request,
                request+(row['userIdentity']['accessKeyId'],), base[:2]]
    for table, key in zip(groups, variants):
        table[key][int(not row['should_sample'])] += 1

for table in groups:
    counts = sorted(table.values())
    assert [sum(v) for v in zip(*counts)] == [12, 12]
    free = [sum(v[y] for v in counts if v[1-y] == 0) for y in (0, 1)]
    needed = [max(0, 10-c) for c in free]
    forced = sum(max(v) for v in counts)
    unique = sum(sum(v) == 1 for v in counts)
    if len(counts) <= 6:
        allowed = []
        for rule in product((0, 1, 2), repeat=len(counts)):
            if any(p < 2 and v[1-p] for p, v in zip(rule, counts)):
                continue
            allowed.append([sum(v[y] for p, v in zip(rule, counts) if p == y) for y in (0, 1)])
        assert free in allowed and all(all(x <= y for x, y in zip(pair, free)) for pair in allowed)
    print(len(counts), unique, forced, free, needed)
```
