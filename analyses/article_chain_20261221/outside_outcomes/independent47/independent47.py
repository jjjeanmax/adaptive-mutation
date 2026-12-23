"""Сверка времён публичных событий Matplotlib и вторичного архива."""

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

FILE = Path(__file__).with_name("observations.json")
SQL = """SELECT number, action, toString(created_at, 'UTC') AS utc, length(head_sha) = 40 AS valid, head_sha = 'e27a75c9990706844bf73d23d12cc6ad80765869' AS final, count() AS n
FROM github_events
WHERE repo_name = 'matplotlib/matplotlib' AND event_type = 'PullRequestEvent'
  AND file_time >= '2026-02-10 00:00:00' AND file_time < '2026-02-13 00:00:00'
  AND number IN (31131,31132,31138)
GROUP BY number, action, utc, valid, final ORDER BY number, utc, action FORMAT JSONEachRow"""


def seconds(later, earlier):
    def utc(s):
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    return (utc(later) - utc(earlier)) // timedelta(seconds=1)


def verify(data):
    task = data["task"]
    policy, first, repeat = data["requests"]
    if not all(data[k] for k in ("same_final_revision", "same_commit_sequence", "same_paths",
                                 "template_paths_disjoint", "different_authors")):
        raise ValueError("Разошлись происхождение или состав запросов")
    if [r[2:] for r in data["requests"]] != [[True, False, 1, 1], [False, False, 4, 2],
                                              [False, True, 4, 2]]:
        raise ValueError("Состав или исход изменился")
    if (task["original_bot_notice_mentions_ai"] or not task["preference_by_first_closer"]
            or task["closure_explanation_created"] != first[1]):
        raise ValueError("Ранние и поздние сведения расходятся")
    order = [task["preference_updated"], policy[0], first[0], policy[1], first[1],
             task["closure_explanation_updated"], task["closed"], repeat[0],
             task["reused_work_acknowledged"], repeat[1]]
    if any(seconds(b, a) <= 0 for a, b in zip(order, order[1:])):
        raise ValueError("Нарушена последовательность")
    closes = [row for row in data["mirror"] if row[:2] == [31132, "closed"]]
    if len(closes) != 1 or closes[0][3:] != [1, 1, 1]:
        raise ValueError("Нет единственной записи закрытия той же ревизии")
    return {
        "preference_before_open_s": seconds(first[0], order[0]),
        "template_after_open_s": seconds(policy[1], first[0]),
        "template_before_close_s": seconds(first[1], policy[1]),
        "explanation_updated_after_close_s": seconds(order[5], first[1]),
        "repeat_after_task_closed_s": seconds(repeat[0], task["closed"]),
        "reuse_statement_before_close_s": seconds(repeat[1], order[8]),
        "close_minus_mirror_s": seconds(first[1], closes[0][2] + "Z"),
        "mirror_rows": sum(row[-1] for row in data["mirror"]),
    }


def mirror():
    url = "https://play.clickhouse.com/?user=play&query=" + quote(SQL)
    with urlopen(url, timeout=30) as reply:
        return [[row[k] for k in ("number", "action", "utc", "valid", "final", "n")]
                for row in map(json.loads, reply)]


def github(data):
    """Записи, доступные в HTML, без журналов участников и авторизационных данных."""
    import re

    def page(path):
        with urlopen("https://github.com/matplotlib/matplotlib/" + path, timeout=30) as reply:
            return reply.read().decode()

    task = page("issues/31130")
    if not all(token in task for token in ("3880954175", "human contributors",
                                           data["task"]["preference_updated"], data["task"]["closed"])):
        raise ValueError("Разошлись метки исходной заявки")
    revisions = []
    for number, row in zip((31131, 31132, 31138), data["requests"]):
        doc = page(f"pull/{number}")
        if not all(token in doc for token in (row[0], row[1], "31130")):
            raise ValueError("Не все отметки времени присутствуют в карточке")
        if number == 31131:
            if "3880954175" not in doc:
                raise ValueError("Нет ссылки на пояснение")
            continue
        revisions.append(set(re.findall(r"(?:0a872f9|e27a75c)[0-9a-f]{33}", doc)))
        if number == 31138 and data["task"]["reused_work_acknowledged"] not in doc:
            raise ValueError("Нет отметки повторного использования")
    if revisions[0] != revisions[1] or len(revisions[0]) != 2 or not any(h in SQL for h in revisions[0]):
        raise ValueError("Нет двух совпадающих ревизий")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mirror", action="store_true")
    parser.add_argument("--github", action="store_true")
    args = parser.parse_args()
    data = json.loads(FILE.read_text(encoding="utf-8"))
    if args.mirror and mirror() != data["mirror"]:
        raise SystemExit("Изменился внешний архив")
    if args.github:
        github(data)
    print(json.dumps(verify(data), indent=2))
