"""Descriptive pre-merge evidence only. No roles, attacks or intervention."""
from datetime import datetime
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parent
PILOT = {152, 162, 163, 169}


def read(name):
    return json.loads((BASE / name).read_text(encoding="utf-8"))


def instant(s):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", s):
        raise ValueError("UTC required")
    return datetime.fromisoformat(s)


def classify(row, announced, enabled, end):
    start, stop = map(instant, (row["created"], row["merged"]))
    if not (start < stop and re.fullmatch("[0-9a-f]{40}", row["head"])):
        raise ValueError("bad revision or interval")
    exact = [a for a in row["owner"] if a["version"] == row["head"]
             and start <= instant(a["created"]) <= instant(a["updated"]) < stop]
    before = [c for c in row["checks"] if start <= instant(c["at"]) < stop]
    latest = max((x["at"] for x in before), default=None)
    last = {(x["state"], x["type"]) for x in before if x["at"] == latest}
    exception = (last == {("success","pause")} and announced < enabled <
                 instant(latest) < stop < end)
    return dict(pr=row["pr"], owner=bool(exact), exception=exception,
                approved_check=last == {("success","individual")},
                supported=bool(exact) or exception)


def evaluate(data):
    rows = {r["pr"]:r for r in data["rows"]}
    ids = [e["id"] for r in data["rows"] for e in r["owner"] + r["checks"]]
    if len(rows) != len(data["rows"]) or len(set(ids)) != len(ids):
        raise ValueError("duplicate event")
    rule = data["policy"]
    activated = instant(rows[rule["enabled_by"]]["merged"])
    return [classify(row, instant(rule["announced"]), activated, instant(rule["end"]))
            for row in rows.values()]


def totals(results):
    return dict(n=len(results), both=sum(r["owner"] and r["exception"] for r in results),
                **{k:sum(r[k] for r in results)
                   for k in ("owner","exception","approved_check","supported")})


if __name__ == "__main__":
    results = evaluate(read("signals.json"))
    for name, group in (("all",results),("pilot",[r for r in results if r["pr"] in PILOT]),
                        ("rest",[r for r in results if r["pr"] not in PILOT])):
        print(name, totals(group))
    print("unresolved", [r["pr"] for r in results if not r["supported"]])
