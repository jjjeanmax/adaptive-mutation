"""Link distinct late records only after computing the pre-merge signals."""
from collections import Counter
import re

from signals import PILOT, read, instant, evaluate


def audit(data, later):
    signals = evaluate(data)
    rows = {r["pr"]:r for r in data["rows"]}
    tasks = {r["pr"]:r for r in later["tasks"]}
    if (tasks.keys() != rows.keys() or len(tasks) != len(later["tasks"]) or
            len(set(r["id"] for r in later["events"])) != len(later["events"])):
        raise ValueError("unmatched or repeated unit")
    linked = []
    for signal in signals:
        pr = signal["pr"]
        row, task = rows[pr], tasks[pr]
        accepted = reported = False
        for e in later["events"]:
            if (e["pr"] != pr or e["issue"] != task["issue"] or
                    instant(e["created"]) <= instant(row["merged"])):
                continue
            if (e["by"] == "owner" and e["result"] == "accepted" and
                    re.fullmatch("[0-9a-f]{40}", task["merge"]) and e["merge"] == task["merge"]):
                accepted = True
            if (e["by"] == "application" and e["result"] == "pause_reported" and
                    re.fullmatch("[0-9a-f]{7}",e["prefix"]) and row["head"].startswith(e["prefix"])
                    and sum(x["head"].startswith(e["prefix"]) for x in rows.values()) == 1):
                reported = True
        linked.append(dict(signal,accepted=accepted,reported=reported))
    return linked


def table(rows):
    return Counter(("owner" if r["owner"] else "exception" if r["exception"] else "missing",
                    "accepted" if r["accepted"] else "reported" if r["reported"] else "missing")
                   for r in rows)


if __name__ == "__main__":
    linked = audit(read("signals.json"),read("later.json"))
    for name, group in (("all",linked),("pilot",[r for r in linked if r["pr"] in PILOT]),
                        ("rest",[r for r in linked if r["pr"] not in PILOT])):
        print(name,len(group),table(group))
    print("no later match",[r["pr"] for r in linked if not (r["accepted"] or r["reported"])])
