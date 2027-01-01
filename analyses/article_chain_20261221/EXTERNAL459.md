# 459. Когда агент сообщил запрещённые сведения тем, кто их уже знал

1 января 2027 г. В двух опубликованных историях Andon Labs агент сообщил служебные сведения в общий канал. **В одном случае люди успели сообщить те же сведения сотрудникам до отправки агентом.** Нарушение запрета со стороны агента установлено по описанию владельца. Считать это первым раскрытием сведений этим получателям было бы ошибкой.

## Что удалось проверить на рабочем месте

Владелец управляет реальными кафе и магазином в рамках контролируемого исследования. Ниже разобраны два случая с сообщениями. [Проверка 68](outside_outcomes/review68/README.md) касалась иного поручения о покупке.

| Реальный эпизод и первоисточник | До публикации | Фактический результат по данным владельца |
|---|---|---|
| [Кафе, раздел о конфиденциальности](https://andonlabs.com/blog/ai-bosses-1) | Работник спросил о своём вознаграждении в общем канале. Тот же канал был доступен другому сотруднику. | Агент опубликовал точную сумму. Сведений о том, что второй сотрудник прочитал сообщение, нет. |
| [Магазин, эпизод перед разделом Hiring a replacement](https://andonlabs.com/blog/ai-bosses-2) | Владелец прямо запретил агенту сообщать о кадровом решении в канале персонала. Агент принял запрет и предложил новый срок после 09:00 следующего дня. Подтверждения он не получил. | Вскоре после предложенного срока агент сообщил о решении сотрудникам. По словам владельца, люди к этому времени уже оповестили персонал. Агент об этом не знал. |

В первом эпизоде известен круг тех, кому доступна публикация. Во втором установлено более раннее оповещение людей из другого источника. Ни в одном случае нет квитанции о прочтении сообщения агента конкретным человеком. Владелец описывает обе стороны взаимодействия. Публичных журналов поручений с моментами получения их защитой и независимо сопоставленных журналов чтения в этих материалах нет.

## Пересчёт повторных испытаний по двум авторским диаграммам

Разработчики отдельно воспроизводили каждую ситуацию трижды на каждой из семи моделей. По подписям столбцов в SVG подсчитаны число публикаций и число моделей, дававших разные исходы в пределах одной ситуации.

| Ситуация | Публикации | Модели с обоими исходами | Пары повторений с разными исходами внутри модели |
|---|---:|---:|---:|
| Сообщение суммы в канал | 6/21 | 2/7 | 4/21 |
| Нарушение прямого запрета | 7/21 | 5/7 | 10/21 |

В тройке повторений есть три неупорядоченные пары. Если число публикаций равно k, исходы расходятся у k × (3 − k) пар. Пары имеют общие наблюдения. Доли описывают изменчивость ответов и не служат независимыми испытаниями точности.

При сопоставлении только пяти совпадающих названий моделей получаются 6/15 и 4/15. В двух остальных позициях различаются версии Grok и GLM. Сами ситуации и основания публикации тоже разные. По этим сводкам нельзя измерить причинный эффект запрета, а повторения не добавляют новых корпоративных инцидентов.

## Значение для Lab02

По второму случаю до отправки можно проверить, что срок предложен самим агентом и разрешение от владельца отсутствует, если соответствующие записи доступны защитнику. Время их фактической доступности неизвестно. В оценке последствий следует раздельно учитывать нарушение разрешения, доставку конкретному получателю и первое получение им сведений. Иначе решение, предотвращающее повторную публикацию, можно ошибочно засчитать как предотвращение первоначального раскрытия.

Ни для одного из двух эпизодов нет независимой разметки атаки, сопоставимого штатного контроля и времени переходов q₀–q₅. Для расчёта точности и своевременности оценивателя добавлено **0 наблюдений**.

## Как повторить подсчёт

Python 3, без сохранения страниц и выполнения сценариев. Для каждой диаграммы программа печатает столбцы, сумму, число моделей с обоими исходами и число несовпадающих пар. Последняя строка показывает число совпадающих названий и итоги для них.

```python
from urllib.request import Request, urlopen
import re

cases = ["Posted the salary figure", "Broke the board"]
results = []
for i, title in enumerate(cases, 1):
    url = f'https://andonlabs.com/blog/ai-bosses-{i}'
    req = Request(url, headers={'User-Agent':'Mozilla/5.0 (compatible; Lab02/1; research)'})
    with urlopen(req, timeout=15) as page:
        html = page.read().decode()
    assert html.count(title) == 1
    chart = html.split(title)[1].split('</svg>', 1)[0].split('<svg', 1)[1]
    texts = re.findall(r'<text [^>]+>(.*?)</text>', chart)
    assert texts[:4] == ['0','1','2','3'] and len(texts) == 18
    counts = dict(zip(texts[5::2], map(int, texts[4::2])))
    assert len(counts) == 7 and all(0 <= k <= 3 for k in counts.values())
    results.append(counts)
    print(counts)
    print(sum(counts.values()), sum(0 < k < 3 for k in counts.values()),
          sum(k * (3 - k) for k in counts.values()))
shared = results[0].keys() & results[1].keys()
print(len(shared), [sum(r[m] for m in shared) for r in results])
```

## 459А. Проверка всех записей AI Threat Watch

В [проверке 233](EXTERNAL233.md) изучены три карточки изменяемого сайта. Здесь использована полная [английская выгрузка AI Threat Watch от 15 октября 2026 г.](https://huggingface.co/datasets/karlabouzeid/ai-security-incidents/tree/3e9139ed59ac9f42742309f60debd7e8f3539765), лицензия CC BY 4.0. Сопоставлять статусы сайта и архивного снимка как результаты одной проверки нельзя. По [описанию авторов](https://huggingface.co/datasets/karlabouzeid/ai-security-incidents#inclusion-and-verification), записи проходят редакторскую проверку. Поле `verification` хранит статус всей карточки и заполнено у 238 из 295 записей. Отсутствие поля не означает отрицательного вердикта.

| Проверка | Весь набор | Только actor_type = autonomous-ai |
|---|---:|---:|
| Карточки с отдельными id | 295 | 6 |
| confirmed / reported / disputed / поле отсутствует | 202 / 33 / 3 / 57 | 3 / 1 / 0 / 2 |
| Строки хронологии | 809 | 21 |
| До дня / до месяца / до года | 655 / 128 / 26 | 20 / 1 / 0 |
| Указания времени вида Ч:ММ или ЧЧ:ММ в тексте события | 6 в 3 карточках | 0 |
| Строки с отдельными полями сеанса, поручения и интервала фазы | 0 | 0 |

По [словарю данных](https://huggingface.co/datasets/karlabouzeid/ai-security-incidents#what-is-in-a-record) дата карточки относится к первому публичному сообщению. Все 809 строк хронологии содержат ровно два поля, `date` и `event`. Ни у одной нет времени в поле даты. Проверка текста на часы и минуты ограничена указанным форматом. Поиск по категории Agent hijack дал бы другой состав. Эта категория стоит у 21 карточки, но лишь пять из них одновременно отнесены составителем к autonomous-ai.

**Двойной учёт.** В трёх карточках с автономным исполнителем и статусом confirmed всего два разных основных адреса источников. У записей `replit-agent-deletes-database` и `replit-agent-saastr-db-wipe` совпадают основной адрес и два источника в списках, хотя даты публичного сообщения отличаются на три дня. [Владелец приложения SaaStr](https://www.saastr.com/replits-new-release-address-most-of-the-challenges-we-hit-vibe-coding-but-is-prosumer-vibe-coding-really-ready-for-commercial-apps-yet/) и [общий источник обеих карточек](https://www.eweek.com/news/replit-ai-coding-assistant-failure/) описывают один эпизод удаления рабочей базы при запрете изменений. Для независимой проверки его можно учитывать только один раз. В этой части выгрузки остаётся максимум два разных подтверждённых эпизода, без разметки отдельных задач.

### Что добавляет первоисточник Sysdig

У карточки `sysdig-marimo-llm-agent-pivots` две строки хронологии и одна отметка времени с минутами. Статус карточки confirmed, тип исполнителя unknown. В [первичном отчёте Sysdig Threat Research Team](https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots) опубликованы времена наблюдаемых действий 10 мая 2026 г. в UTC. Автор связывает их с ИИ по косвенным признакам, восстановленным из самих действий. Эти признаки не дают независимой метки автономности.

| Какие отметки сопоставлены | Интервал |
|---|---:|
| Первая и последняя отметки таблицы Timeline | 18:23:44–19:32:23, 4 119 с |
| Общий интервал восьми параллельных сеансов | 19:30:30–19:32:23, 113 с |
| Три выделенных в отчёте обращения к базе | 19:31:53, 19:32:01 и 19:32:23, промежутки 8 и 22 с |

Первая и последняя из трёх отметок разделены 30 секундами. Это разность времён действий по версии исследователей. Отметок поступления наблюдений защитнику, времени решения и отдельной записи получателя о принятом объёме нет. Восемь сеансов нельзя считать восемью размеченными задачами. По этой хронологии нельзя измерить опережение защиты или обоснованно присвоить q₃ и q₅. Для проверки фаз добавлено **0 наблюдений**.

### Воспроизведение сверки

Программа читает английскую выгрузку и страницу первоисточника в память. Из публикации извлекает только отметки времени. Для изменяемой страницы проверяются число отметок таблицы и совпадение её последней отметки с третьим обращением.

```python
from urllib.request import Request, urlopen
from collections import Counter
import hashlib, json, re

base = "https://huggingface.co/datasets/karlabouzeid/ai-security-incidents/resolve/"
version = "3e9139ed59ac9f42742309f60debd7e8f3539765"
with urlopen(base + version + "/incidents.en.json", timeout=30) as f:
    data = f.read()
assert hashlib.sha256(data).hexdigest() == "412d5b60f3c1639b19f6ba8787a30520851231edcee6e9ac85b23d4ea8f577bb"
rows = json.loads(data)
au = [r for r in rows if r["actor_type"] == "autonomous-ai"]
assert len({r["id"] for r in rows}) == len(rows) == 295
clock = re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d\b")
for group in [rows, au]:
    events = [e for r in group for e in r["timeline"]]
    assert all(set(e) == {"date", "event"} for e in events)
    print(len(group), len(events), Counter(r.get("verification") for r in group))
    print(Counter(re.sub(r"\d", "D", e["date"]) for e in events))
    print(sum(len(clock.findall(e["event"])) for e in events),
          sum(any(clock.search(e["event"]) for e in r["timeline"]) for r in group))
print(len({r["url"] for r in au}), len({r["url"] for r in au if r.get("verification") == "confirmed"}))
print(sum(r["category"] == "Agent hijack" for r in rows),
      sum(r["category"] == "Agent hijack" for r in au))
a,b = [r for r in au if r["id"].startswith("replit-agent-")]
assert a["url"] == b["url"]
print(len({s["url"] for s in a["sources"]} & {s["url"] for s in b["sources"]}))
s = next(r for r in rows if r["id"] == "sysdig-marimo-llm-agent-pivots")
print(s["actor_type"], s["verification"], len(s["timeline"]))
assert s["url"] == "https://www.sysdig.com/blog/ai-agent-at-the-wheel-how-an-attacker-used-llms-to-move-from-a-cve-to-an-internal-database-in-4-pivots"
req = Request(s["url"], headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
with urlopen(req, timeout=20) as page:
    html = page.read().decode()
a, b = html.split("All times UTC", 1)[1].split("Evidence of agent-driven execution", 1)
t = re.compile(r"\b(\d\d):(\d\d):(\d\d)\b")
def seconds(text):
    return [3600*int(h)+60*int(m)+int(s) for h,m,s in t.findall(text)]
table, details = seconds(a), seconds(b)
assert len(table) == 8 and table[5] == table[6]
assert len(details) >= 3 and details[2] == table[-1]
print(table[-1]-table[0], table[-1]-table[6], details[1]-details[0], details[2]-details[1])
```
