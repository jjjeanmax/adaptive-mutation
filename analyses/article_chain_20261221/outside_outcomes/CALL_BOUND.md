# Можно ли исправить ошибки переноса выбором другого правила

**В этой выборке нельзя одновременно уложиться в оба порога, если использовать только службу, операцию и два признака предыдущей минуты.** Достаточно трёх строк ниже. Вывод ограничен 24 обращениями одного типа во втором приложении. Иные данные, например подтверждение действующего поручения от планировщика, этим расчётом не проверялись.

Это дополнительный расчёт после [проверки переноса](transfer42/README.md) на [файле Ariel Cyber](https://github.com/ArielCyber/cloud_log_sampling/blob/18d3f248f4def592f4e86152c3fcb54506fbcbf6/README.md). Порог исключений 5% на 12 событиях каждой роли допускает **ноль** ошибок. Для 80% верных однозначных ответов требуется минимум 10 на каждой стороне. Внешняя проверка фаз задач в этот расчёт не входит.

## Три наблюдавшихся варианта

В момент фиксации ListBuckets доступны два признака по этой же службе в интервале от 60 секунд до события строго до начала его секунды. В последнем столбце приведены количества событий двух выбранных ролей в [первых одиннадцати днях предыдущего журнала](cloud30/PAST.md). Они нужны только для объяснения результатов переноса.

| Были обращения | Была ошибка | Сценарий | Штатная работа | В прошлом, участник инцидента / штатная сторона |
|---|---|---:|---:|---:|
| Нет | Нет | 0 | 1 | 57 / 0 |
| Да | Нет | 11 | 10 | 14 / 0 |
| Да | Да | 1 | 1 | 19 / 0 |

Одинаковое наблюдение приводит к одинаковому ответу детерминированного правила. В двух нижних строках любой одиночный выбор ошибочен хотя бы раз. Чтобы избежать исключения истинной роли, для каждой из этих строк придётся сохранить обе роли. Первая строка позволяет либо назвать штатную роль, либо вернуть обе. Остаются ровно 2 из 27 правил. В лучшем по числу правильных ответов случае получаем **0 из 12** для сценария и **1 из 12** для штатной работы. Даже если снять ограничение на ошибки и потребовать одиночное решение, получится максимум 1 + 11 + 1 = **13 из 24**. Распределение меток использовано только для вычисления границы.

## Откуда берутся числа

Для независимого пересчёта из каталога `outside_outcomes/transfer42` на Python 3.12 выполните фрагмент ниже с доступом к двум открытым архивам. Из программы переноса заимствуются только адреса, контрольные суммы и код чтения первого архива. История пересчитывается двоичным поиском границ секунды. Время поступления к защитнику в источнике отсутствует. Подсчёт относится к порядку событий.

```python
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
from itertools import product
import json
from urllib.request import urlopen
from zipfile import ZipFile
from replay import URL, SHA, TARGET, read, aws

past = read(aws.URL, aws.SIZE, aws.SHA256)
with urlopen(URL, timeout=60) as f:
    wire = f.read(10485760)
assert sha256(wire).hexdigest() == SHA
with ZipFile(BytesIO(wire)) as z:
    raw = json.loads(z.read("merged_cloudtrail.json"))["Records"]
unique = {}
for r in raw:
    assert unique.setdefault(r["eventID"], r) == r
assert len(unique) == 24079

def stamp(r):
    return int(datetime.fromisoformat(r["eventTime"]).timestamp())

def table(rows, train):
    start = min(map(stamp, rows)) // 86400
    events, errors = [], []
    cells = defaultdict(Counter)
    for r in sorted(rows, key=stamp):
        t = stamp(r)
        if train and t // 86400 >= start + 11:
            break
        if r["eventSource"] != TARGET[0]:
            continue
        if r["eventName"] == TARGET[1] and (not train or r["label"] in aws.ROLES):
            key = tuple(bisect_left(a, t-60) < bisect_left(a, t)
                        for a in (events, errors))
            y = aws.ROLES.index(r["label"]) if train else int(not r["should_sample"])
            cells[key][y] += 1
        events.append(t)
        if "errorCode" in r:
            errors.append(t)
    return cells

old, current = table(past, True), table(list(unique.values()), False)
keys = sorted(current)
pairs = [(current[k][0], current[k][1]) for k in keys]
assert pairs == [(0, 1), (11, 10), (1, 1)]
assert [(old[k][0], old[k][1]) for k in keys] == [(57, 0), (14, 0), (19, 0)]
feasible = []
for rule in product((0, 1, 2), repeat=len(keys)):
    correct = [sum(row[y] for row, p in zip(pairs, rule) if p == y) for y in (0, 1)]
    errors = [sum(row[y] for row, p in zip(pairs, rule) if p == 1-y) for y in (0, 1)]
    if all(20 * e <= 12 for e in errors):
        feasible.append(correct)
assert sorted(feasible) == [[0, 0], [0, 1]]
assert sum(map(max, pairs)) == 13
print(pairs, feasible)
```

Эта граница не распространяется на случай, когда защитник располагает другими сведениями о задании. Здесь время, идентификаторы, порядок строк и текущая ошибка не участвуют в выборе решения. Положительные и штатные события не образуют независимых повторов реальных инцидентов.
