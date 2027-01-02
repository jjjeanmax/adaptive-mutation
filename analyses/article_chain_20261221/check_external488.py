"""Проверка двух временных шкал публичных сообщений. По умолчанию без сети."""

import argparse
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from urllib.request import urlopen


SOURCE = "https://status.spinnable.ai/history/3"
SNAPSHOT = Path(__file__).with_name("external488.json")
NOTICES = {
    "cmpjoj12i009vnmnvxf3mjwxv": "tools",
    "cmpegyfpz0128qnweii4ysoyx": "messaging",
}
WINDOW = ["2026-05-21T08:05:00Z", "2026-05-21T16:15:00Z"]
MS = timedelta(milliseconds=1)
LIMIT = 250


def projection():
    """Один открытый документ. Берём часы и статусы, без имён и текста сообщений."""
    limit = 1_000_000
    with urlopen(SOURCE, timeout=15) as page:
        html = page.read(limit + 1)
    if len(html) > limit:
        raise ValueError("Страница превысила ограничение размера")
    # JSON в публичном HTML. JavaScript не исполняется.
    chunks = re.finditer(r'self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)', html.decode())
    data = "".join(json.loads(m.group(1)) for m in chunks)
    rows = {}
    for match in re.finditer(r'\{"id":"(\w+)","name":', data):
        key = NOTICES.get(match.group(1))
        if not key:
            continue
        notice = json.JSONDecoder().raw_decode(data, match.start())[0]
        updates = sorted(notice["updates"], key=lambda u: u["started"])
        if key == "tools":
            review = [u for u in updates if u["status"] == "POSTMORTEM"]
            if len(review) != 1 or "Composio security incident" not in html.decode():
                raise ValueError("Изменилась связь с отчётом поставщика")
        value = [[u["status"], u["started"], u["createdAt"]] for u in updates]
        if key in rows and value != rows[key]:
            raise ValueError("Разные копии одного сообщения")
        rows[key] = value
    if set(rows) != set(NOTICES.values()):
        raise ValueError("Не нашлись обе записи мая 2026 года. Возможна смена страницы архива.")
    return rows


def calculate(rows):
    # Точность записи не гарантирует синхронизацию часов.
    def time(s):
        return datetime.fromisoformat(s.replace("Z", "+00:00"))

    begin, end = map(time, WINDOW)
    summary = {}
    for name in NOTICES.values():
        events = rows[name]
        live = [u for u in events if u[0] != "POSTMORTEM"]
        if live[0][0] != "INVESTIGATING" or live[-1][0] != "RESOLVED":
            raise ValueError("Нет границ сообщения о сбое")
        start, stop = time(live[0][1]), time(live[-1][1])
        overlap = max(timedelta(), min(end, stop) - max(begin, start))
        gaps = [(time(c) - time(s)) // MS for _, s, c in live]
        summary[name] = {
            "overlap_min": overlap // timedelta(minutes=1),
            "created_minus_started_ms": gaps,
            "created_within_250ms": sum(0 <= gap <= LIMIT for gap in gaps),
            "postmortem_gap_ms": [(time(c) - time(s)) // MS
                                  for k, s, c in events if k == "POSTMORTEM"],
        }
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="сверить с открытой страницей")
    args = parser.parse_args()
    saved = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if args.online and projection() != saved["rows"]:
        raise ValueError("Времена или состав уведомлений изменились")
    result = calculate(saved["rows"])
    if result != saved["summary"]:
        raise ValueError("Расхождение с сохранённой сводкой")
    print(json.dumps(result, indent=2))
