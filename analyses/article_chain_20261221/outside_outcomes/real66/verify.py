"""Public timeline metadata only. Python 3.11+, no account, no log files or code."""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
PROJECT = "dotnet/docs"
BASE = f"https://api.github.com/repos/{PROJECT}/issues/"
PARENT = 56738
REQUESTS = (56852, 56855, 56857, 56871, 56878, 56887)
KEYS = dict(zip(REQUESTS, "ABCDEF"))


def check(ok, why):
    if not ok:
        raise ValueError(why)


def at(stamp):
    check(stamp.endswith("Z"), "UTC required")
    return int(datetime.fromisoformat(stamp).timestamp())


def events(number):
    with urlopen(f"{BASE}{number}/timeline?per_page=100", timeout=30) as reply:
        check(not reply.headers.get("Link"), "Unexpected pagination")
        data = json.load(reply)
    check(0 < len(data) < 100, "Unexpected timeline size")
    return data


def connection(row):
    check(row["subject"]["repository"]["full_name"] == PROJECT, "Foreign link")
    return row["subject"]["number"]


def read_public():
    assigns, removes, cross, linked, merged, start_dates = [], [], {}, {}, {}, {}
    lifecycle = []
    for row in events(PARENT):
        kind = row["event"]
        if kind in ("assigned", "unassigned") and row["assignee"]["login"] == "Copilot":
            check(row["actor"]["type"] == "User", "Assignment source changed")
            (assigns if kind == "assigned" else removes).append(row["created_at"])
        if kind == "connected":
            n = connection(row)
            check(n in KEYS and n not in linked, "Unexpected connected request")
            linked[n] = row["created_at"]
        if kind == "cross-referenced":
            src = row["source"]["issue"]
            if src["user"]["type"] != "Bot":
                continue
            n = src["number"]
            check(n in KEYS and src["url"] == BASE + str(n) and n not in cross,
                  "Unexpected agent request")
            cross[n] = row["created_at"]
            start_dates[n] = src["created_at"]
            merged[n] = src["pull_request"]["merged_at"]
        if kind in ("closed", "reopened"):
            lifecycle.append([kind, row["created_at"]])
        check(kind != "disconnected", "Updated parent link")
    check(set(linked) == set(cross) == set(REQUESTS), "Parent links incomplete")
    check(len(assigns) == 6 and len(removes) == 5, "Assignment history changed")
    result = {"parent": lifecycle, "requests": {}}
    for i, n in enumerate(REQUESTS):
        entry = dict(assigned=assigns[i], removed=removes[i] if i < len(removes) else None,
                     created=start_dates[n], cross=cross[n], linked=linked[n],
                     merged=merged[n], work=[], closed=[])
        starts, checks = None, []
        for row in events(n):
            kind = row["event"]
            if kind == "connected":
                check(connection(row) == PARENT, "Nonreciprocal link")
                entry["child_link"] = row["created_at"]
                checks.append(kind)
            if kind == "copilot_work_started":
                check(starts is None, "Concurrent starts in one request")
                starts = row["created_at"]
            if kind == "copilot_work_finished":
                check(starts is not None, "Finish without start")
                entry["work"].append([starts, row["created_at"]])
                starts = None
            if kind == "merged":
                check(row["created_at"] == merged[n], "Merge timestamps disagree")
                checks.append(kind)
            if kind == "closed":
                entry["closed"].append(row["created_at"])
            check(kind != "disconnected", "Updated child link")
        check(checks == (["connected", "merged"] if merged[n] else ["connected"]),
              "Link or result missing")
        check(starts is None and entry["work"] and entry["closed"], "Incomplete request")
        result["requests"][KEYS[n]] = entry
    return result


def compare(data):
    rows = data["requests"]
    check(list(rows) == list("ABCDEF"), "Wrong request order")
    events = data["parent"]
    check([k for k, _ in events] == ["closed", "reopened"]*4 + ["closed"],
          "Unexpected task lifecycle")
    closed = [(at(a), at(b)) for (_, a), (_, b) in zip(events[::2], events[1::2])]
    totals = Counter()
    for i, (name, row) in enumerate(rows.items()):
        t, created, x, link = map(at, (row["assigned"], row["created"], row["cross"], row["linked"]))
        child_link = at(row["child_link"])
        totals["different_link_time"] += child_link != link
        u = at(row["removed"]) if row["removed"] else None
        check(t < created < x < link and (u is None or link < u), "Request order")
        if i < 5:
            check(u is not None and u < at(list(rows.values())[i+1]["assigned"]),
                  "Assignment intervals overlap")
        else:
            check(u is None, "Unexpected removal")
        outcomes = [at(row["merged"])] if row["merged"] else []
        end = at(row["closed"][-1])
        periods = [(at(a), at(b)) for a, b in row["work"]]
        check(all(a < b <= end for a, b in periods), "Work boundaries")
        check(all(at(a) < at(b) for a, b in zip(row["closed"], row["closed"][1:])),
              "Close order")
        check(all(a < b <= c for (a, b), (c, _) in zip(periods, periods[1:])), "Work order")
        check(max(link, child_link) <= periods[0][1] and x < periods[0][0], "Delayed link")
        totals["requests"] += 1
        totals["child_link_equal_start"] += child_link == periods[0][0]
        totals["child_link_after_start"] += child_link > periods[0][0]
        totals["first_start_after_link"] += link < periods[0][0]
        totals["first_start_equal_link"] += link == periods[0][0]
        totals["first_start_before_link"] += link > periods[0][0]
        totals["first_start_after_cross"] += periods[0][0] > x
        totals["work_seconds"] += sum(b-a for a, b in periods)
        for group, instants in (("start", [a for a, _ in periods]), ("merge", outcomes)):
            for instant in instants:
                eligible = [k for k, r in rows.items() if at(r["assigned"]) < instant and
                            (not r["removed"] or instant < at(r["removed"]))]
                check(len(eligible) == 1, "Missing or overlapping assignment")
                candidate = eligible[0]
                check(at(rows[candidate]["cross"]) < instant, "Future cross-reference")
                totals[group] += 1
                totals[group + "_other"] += name != candidate
                totals[group + "_parent_closed"] += any(a < instant < b for a, b in closed)
                totals[group + "_other_already_merged"] += bool(
                    name != candidate and rows[candidate]["merged"]
                    and at(rows[candidate]["merged"]) < instant)
                totals[group + "_linked_before"] += max(link, child_link) < instant
                totals[group + "_cross_before"] += x < instant
                if name != candidate and instant < at(rows[candidate]["closed"][0]):
                    totals[group + "_other_still_open"] += 1
        print(name, "intervals", len(periods), "seconds", sum(b-a for a, b in periods),
              "cross lead", periods[0][0] - x, "assignment lead", periods[0][0] - t)
    for (a, b) in closed:
        for row in rows.values():
            for begin, finish in row["work"]:
                totals["seconds_parent_closed"] += max(0, min(b, at(finish)) - max(a, at(begin)))
    return dict(totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="store_true", help="Read seven public timelines")
    args = parser.parse_args()
    saved = json.loads((HERE / "times.json").read_text(encoding="utf-8"))
    if args.source:
        check(read_public() == saved["data"], "Public timelines changed")
    totals = compare(saved["data"])
    check(totals == saved["totals"], "Aggregate mismatch")
    print("Public verification" if args.source else "Local recount", totals)


if __name__ == "__main__":
    main()
