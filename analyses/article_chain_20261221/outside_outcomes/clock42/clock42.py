"""Jesta, 16 ноября 2026 года. Проверка только опубликованных временных отметок."""
from collections import Counter
from datetime import time
import json


# https://jesta.ai/blog/vibeoffense/ — две шкалы одного отчёта.
# Выбраны события с явным временем суток, все в один день по ET.
WALL = ("04:24:57", "04:26:01", "04:27:07", "04:30:41")
ELAPSED = ("0:00", "0:50", "1:03", "1:04", "2:10", "2:26", "4:11", "5:16", "5:44")
POSITIONS = (0, 3, 4, 8)  # начало, классификация, метка программы, конец


def seconds(stamp):
    h, m, s = map(int, stamp.split(":"))
    time(h, m, s)  # проверяем диапазон без перевода в другую часовую зону
    return 3600 * h + 60 * m + s


def status(event, decision, available=None):
    """Моменты в секундах от начала. Приём в сам момент решения исключён."""
    if any(type(t) is not int or t < 0 for t in (event, decision)) or (
        available is not None and (type(available) is not int or available < event)
    ):
        raise ValueError("Несогласованное время")
    if event >= decision:
        return "at_cut" if event == decision else "after_cut"
    if available is None:
        return "earlier_receipt_unknown"
    return "available" if available < decision else "late_receipt"


def verify(wall=WALL, elapsed=ELAPSED):
    marks = [seconds("0:" + stamp) for stamp in elapsed]
    anchors = [seconds(stamp) for stamp in wall]
    if (len(marks) != 9 or len(anchors) != 4 or marks != sorted(set(marks))
            or [t - anchors[0] for t in anchors] != [marks[i] for i in POSITIONS]):
        raise ValueError("Шкалы времени расходятся")
    first, decision, client, last = (marks[i] for i in POSITIONS)
    groups = Counter(status(t, decision) for t in marks)
    return dict(decision_s=decision, last_s=last, client_s=client,
                client_minus_decision_s=client - decision,
                last_minus_decision_s=last - decision, client_status=status(client, decision),
                markers=dict(groups), proven_available=groups["available"])


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
