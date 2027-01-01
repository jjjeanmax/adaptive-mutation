# 460. Можно ли по первому закрытию заявки установить время устранения сбоя

1 января 2027 г. В журнале Rabobank Group ICT первая отметка **Closed** по 3 041 из 44 826 заявок (6,78 %) предшествовала времени устранения сбоя в итоговой карточке. По остальным 41 785 заявкам она появилась по меньшей мере на две секунды позже по часам источника. Ни в одном случае эти две отметки не совпали с точностью выгрузки.

## Откуда берутся две отметки

[Организаторы BPI Challenge 2014](https://ais.win.tue.nl/bpi/2014/challenge.html) опубликовали обезличенные данные службы ИТ банка. Взяты [карточки инцидентов](https://doi.org/10.4121/uuid:3cfa2260-f5c5-44be-afe1-b70d35288d6d) и [журнал действий](https://doi.org/10.4121/uuid:86977bac-f874-49cf-8337-80f26bf5d2ef). Оба извлечены из одной системы HP Service Manager. Это рабочие заявки на устранение сбоев. Данные не содержат независимой разметки автономных атак.

По [описанию владельца, с. 3, 5 и 7](https://ais.win.tue.nl/bpi/2014/quick_reference_bpi_challenge_2014.pdf) различаются три события. В карточке F обозначает устранение сбоя (Resolved Time), C — закрытие заявки (Close Time). В журнале D — начало действия с названием Closed по полю DateStamp. Запись об уведомлении клиента с подтверждением получения в расчёт не входит. Время дано с точностью до секунды.

После исключения строк без Incident ID остались 46 606 уникальных карточек. У всех нашёлся соответствующий идентификатор в журнале из 466 737 строк. У 1 780 карточек отсутствовало F, у всех остальных было хотя бы одно Closed. Для каждой из них взята первая по времени запись Closed независимо от числа повторений и дальнейших изменений.

Из 3 041 случая D < F в 2 038 повторное открытие отмечено в обоих источниках, в 105 только в карточке, в 898 нигде. Владелец допускает повторное открытие после неудачного устранения сбоя. Ранняя отметка может относиться к предыдущей попытке. По времени итоговой карточки нельзя восстановить, работала ли служба в промежутке между попытками. Поэтому 6,78 % нельзя считать долей ошибок оператора.

## Случаи с единственной записью о закрытии

Для проверки влияния повторов отдельно оставлены 41 655 карточек с заполненным F, одной записью Closed, без Reopen в журнале и без Reopen Time в карточке. Этот отбор возможен при последующем разборе. В момент первого закрытия будущие повторения неизвестны.

| Интервал | Минимум, с | Медиана, с | Максимум, с | Свыше 60 с |
|---|---:|---:|---:|---:|
| C − F, от устранения до закрытия карточки | 1 | 3 | 8 084 | 2 597 |
| D − C, расхождение отметок закрытия | 0 | 1 | 17 | 0 |
| D − F, от устранения до действия Closed | 2 | 5 | 8 085 | 2 640 |

Медианы посчитаны отдельно по интервалам каждой заявки. Из 41 655 отметок D с отметкой C совпали 2 274, ещё 33 576 отличаются на секунду в большую сторону. Расхождение с F больше минуты в 6,34 % случаев. В этом подмножестве даже идеально быстрая передача события Closed не могла бы сообщить об устранении сбоя в пределах 250 мс после F, если принимать опубликованные часы как общие. Это проверка выбора события для отсчёта времени. Задержка получения события на стороне защиты в выгрузке отсутствует.

Для Lab02 из этой проверки следует различать время завершения работы, административное закрытие поручения и поступление сообщения наблюдателю. Отдельно нужен номер попытки при повторном открытии. Эти записи нельзя использовать для подсчёта точности q₀–q₅ или как независимое подтверждение того, что клиент получил результат.

## Повторный расчёт

Использованы две ссылки из раздела Files на странице организаторов. Python 3 читает два небольших ZIP в оперативную память и проверяет содержимое по SHA-256. На диск записи не выводятся. Во втором блоке чисел указаны размер выборки с F, количество ранних и поздних отметок, минимум положительной разности. Далее выведены числа ранних случаев с двумя и с нулём отметок повторного открытия. Последние три строки соответствуют таблице, дополнительно перед последним столбцом показаны количества интервалов в ноль и одну секунду.

```python
from urllib.request import urlopen
import csv, io, zipfile, hashlib
from collections import defaultdict
base = "https://ais.win.tue.nl/bpi/2014/detail_"
def read(name, digest):
    with urlopen(base + name + ".zip",timeout=30) as f:
        data=f.read(4_600_000)
    assert hashlib.sha256(data).hexdigest()==digest
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        with z.open(z.namelist()[0]) as f:
            yield from csv.DictReader(io.TextIOWrapper(f, encoding="latin1"),delimiter=";")
inc="97575c7093736ebe22af6e2e4508dac5ad8925bd64b1894d5f5458a5e2943cf1"
act="c68501482902a9ad1a41416555c69b094bfff4cb73f9ea4992e1afa30115cd4f"

from datetime import datetime
from statistics import median
def dt(s):
    return datetime.strptime(s.replace("/", "-"),"%d-%m-%Y %H:%M:%S") if s else None
cases = {}
for r in read('incident',inc):
    key=r["Incident ID"]
    if key:
        assert key not in cases
        cases[key]=tuple(dt(r[k]) for k in ("Open Time","Reopen Time","Resolved Time","Close Time"))
actions = defaultdict(lambda: defaultdict(list))
total=0
for r in read("incident_activity",act):
    total += 1
    if r['IncidentActivity_Type'] in ("Open","Reopen","Closed","Resolved"):
        actions[r['Incident ID']][r["IncidentActivity_Type"]].append(dt(r["DateStamp"]))

def sec(t):
    return int(t.total_seconds())
single = [(F,C,actions[k]["Closed"][0]) for k,(O,R,F,C) in cases.items()
          if F and not R and not actions[k]["Reopen"] and len(actions[k]["Closed"]) == 1]
print(len(cases),total,len(actions),len(set(actions) & set(cases)))
marked = [(F, min(actions[k]["Closed"]), R, actions[k]["Reopen"])
          for k,(O,R,F,C) in cases.items() if F]
early = [(R,E) for F,D,R,E in marked if D < F]
late = [sec(D-F) for F,D,R,E in marked if D>F]
print(len(marked), len(early), len(late), min(late))
print(sum(bool(R) and bool(E) for R,E in early), sum(not (R or E) for R,E in early))
for d in ([sec(C-F) for F,C,D in single],
          [sec(D-C) for F,C,D in single],
          [sec(D-F) for F,C,D in single]):
    print(len(d),min(d),median(d),max(d),d.count(0),d.count(1),sum(v>60 for v in d))
```
