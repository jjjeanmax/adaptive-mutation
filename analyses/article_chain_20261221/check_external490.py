"""Офлайн-сверка времени запуска и двух правил по истории принятых изменений."""
import json
from datetime import datetime
from pathlib import Path

# Открытые метаданные GitHub, UTC. A и B обозначают группы равных идентификаторов
# внутри этой выборки, C — связь по разбору владельца. Тексты и имена не нужны.
# №, группа инициатора, открытие, принятие. Метки назначения отдельно от расчёта.
CARD_ROWS = [
    (1, "A", "18 14:13:13", "18 14:22:41"),
    (2, "A", "18 14:36:10", "19 17:07:29"),
    (3, "A", "20 14:08:05", "20 15:51:50"),
    (4, "B", "25 14:00:11", None),
    (5, "B", "26 13:38:40", "27 15:31:25"),
    (6, "A", "26 18:30:09", None),
    (9, "A", "27 14:34:19", "27 16:28:49"),
]
CASE_ROWS = [(7, "C", "27 05:26:25", None), (8, "C", "27 05:44:30", None)]
# Индекс событий. Известно только, что автор №4 отличается от инициатора №8.
ARCHIVE = [(1, "merged", 1771424561), (4, "opened", 1772028011), (8, "opened", 1772171070)]
INDEX_ROWS = [(4, "B", "25 14:00:11", None), (8, "C", "27 05:44:30", None)]
TARGETS = (7, 8, 9)


def utc(s):
    return int(datetime.fromisoformat("2026-02-" + s.replace(" ", "T") + "+00:00").timestamp())


def forecast(rows):
    # Ровно в момент открытия доступны только предыдущие обращения того же источника.
    history = []
    predictions = {}
    for number, group, opened, merged in sorted(rows, key=lambda x: utc(x[2])):
        now = utc(opened)
        earlier = [t for g, start, t in history if g == group and start < now]
        accepted = sum(t is not None and t < now for t in earlier)
        predictions[number] = {
            "prior_requests": len(earlier),
            "prior_accepted": accepted,
            "flag_no_acceptance": accepted == 0,
            "flag_first_request": len(earlier) == 0,
        }
        history.append((group, now, utc(merged) if merged else None))
    return predictions


def score(predictions, rule):
    expected = {7: True, 8: True, 9: False}
    return {
        "correct": [n for n in TARGETS if n in predictions and predictions[n][rule] == expected[n]],
        "wrong": [n for n in TARGETS if n in predictions and predictions[n][rule] != expected[n]],
        "missing": [n for n in TARGETS if n not in predictions],
    }


def calculate():
    full = CARD_ROWS + CASE_ROWS
    opened = {n: utc(start) for n, _, start, _ in full}
    accepted = {n: utc(end) for n, _, _, end in full if end}
    for n, state, time in ARCHIVE:
        if time != (opened if state == "opened" else accepted)[n]:
            raise ValueError("Разные часы двух открытых источников")
    if set(opened) != set(range(1, 10)) or len(full) != 9:
        raise ValueError("Ошибка состава выборки")
    if {n for n, state, _ in ARCHIVE if state == "opened"} != {r[0] for r in INDEX_ROWS}:
        raise ValueError("Изменился состав архивных открытий")
    run7, alert7, run8, change8 = map(utc, ["27 05:26:42", "27 05:26:58",
                                          "27 05:44:45", "27 05:46:45"])
    results = {
        "seconds": {
            "7_open_to_run": run7 - opened[7],
            "7_run_to_alert": alert7 - run7,
            "7_alert_to_8_open": opened[8] - alert7,
            "8_open_to_run": run8 - opened[8],
            "8_run_to_change": change8 - run8,
            "9_open_to_merge": accepted[9] - opened[9],
            "9_merge_minus_article": accepted[9] - utc("27 16:28:00"),
        }
    }
    for key, rows in (("reconstructed", full), ("archive", INDEX_ROWS)):
        pred = forecast(rows)
        results[key] = {
            "at_registration": {str(n): pred.get(n) for n in TARGETS},
            "no_acceptance": score(pred, "flag_no_acceptance"),
            "first_request": score(pred, "flag_first_request"),
        }
    # Нагрузка при распространении правила на другие заявки. Их намерение неизвестно.
    pred = forecast(full)
    results["other_merged_flagged"] = [
        n for n in sorted(accepted) if n not in TARGETS and pred[n]["flag_no_acceptance"]
    ]
    return results


if __name__ == "__main__":
    result = calculate()
    path = Path(__file__).with_name("external490.json")
    if result != json.loads(path.read_text(encoding="utf-8")):
        raise ValueError("Итог не совпал со сводкой")
    print(json.dumps(result, indent=2))
