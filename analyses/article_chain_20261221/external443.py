"""Online aggregate check of public WebKit EWS build, request and step metadata.

No checkout, credentials, raw log downloads or changes to remote state.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from urllib.request import urlopen


API = "https://ews-build.webkit.org/api/v2/"


def get(path, key):
    with urlopen(API + path, timeout=30) as response:
        return json.load(response)[key]


def select(rows):
    # First eligible cancellation per worker and the previous success on the
    # same builder and worker, ranked by the time of its completion.
    selected = {}
    for task in sorted(rows, key=lambda x: x["buildid"]):
        worker = task["workerid"]
        if task["results"] != 6 or worker in selected or worker is None:
            continue
        prior = [r for r in rows if r["workerid"] == worker
                 and r["builderid"] == task["builderid"] and r["results"] == 0
                 and r["complete_at"] < task["started_at"]]
        if prior:
            matched = max(prior, key=lambda r: (r["complete_at"], r["buildid"]))
            selected[worker] = matched, task
    return list(selected.values())


def inspect(task):
    run = task["buildid"]
    request = task["buildrequestid"]
    steps = get(f"builds/{run}/steps", "steps")
    req, = get(f"buildrequests/{request}", "buildrequests")
    if (req["buildrequestid"] != request or req["builderid"] != task["builderid"]
            or not steps or any(s["buildid"] != run for s in steps)):
        raise ValueError("Invalid linkage")
    fetch, = [s for s in steps if s["name"] == "fetch-branch-references"]
    a, b = task["started_at"], task["complete_at"]
    t, u = fetch["started_at"], fetch["complete_at"]
    return dict(fetch_ok=fetch["results"] == 0, strictly_inside=a < t <= u < b,
                request_inside=req["submitted_at"] < t <= u < req["complete_at"],
                result_agrees=req["results"] == task["results"],
                equal_end=req["complete_at"] == b, seconds_left=b - u,
                final_step_cancelled=max(steps, key=lambda s: s["number"])["results"] == 6,
                any_step_cancelled=any(s["results"] == 6 for s in steps),
                buildset=req["buildsetid"])


def measure():
    rows = get("builds?buildid__le=8171500&buildid__gt=8170000&limit=1500&order=-buildid",
               "builds")
    if (sorted(x["buildid"] for x in rows) != list(range(8170001, 8171501))
            or not all(x["complete"] for x in rows)):
        raise ValueError("Incomplete fixed range")
    eligible = select(rows)
    sample = eligible[:8]
    tasks = [task for pair in sample for task in pair]
    with ThreadPoolExecutor(max_workers=3) as pool:
        out = list(pool.map(inspect, tasks))
    def utc(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat()
    result = dict(total=len(rows), workers=len({r["workerid"] for r in rows}),
                  first_start=utc(min(r["started_at"] for r in rows)),
                  last_start=utc(max(r["started_at"] for r in rows)),
                  status_counts=dict(sorted(Counter(str(r["results"]) for r in rows).items())),
                  eligible_pairs=len(eligible), pairs=len(sample),
                  unique_requests=len({t["buildrequestid"] for t in tasks}),
                  prior_ended_before_fetch=sum(
                      a["complete_at"] < b["started_at"] and info["strictly_inside"]
                      for (a, b), info in zip(sample, out[1::2])))
    for label, group in [("success", out[::2]), ("cancel", out[1::2])]:
        result[label] = {key: sum(r[key] for r in group) for key in group[0]
                         if key not in ("seconds_left", "buildset")}
        result[label]["min_s_left"] = min(r["seconds_left"] for r in group)
        result[label]["max_s_left"] = max(r["seconds_left"] for r in group)
        result[label]["unique_buildsets"] = len({r["buildset"] for r in group})
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Repeat the online metadata check.")
    args = parser.parse_args()
    measured = measure()
    if args.verify:
        if measured != json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8")):
            raise SystemExit("external443 data changed")
        print("external443 OK")
    else:
        print(json.dumps(measured, indent=2))
