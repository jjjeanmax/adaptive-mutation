"""Reproduce the public Shimmer timing audit from event metadata only."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from statistics import median
from time import sleep
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import urlopen


HERE = Path(__file__).parent
REPO = "KnickKnackLabs/shimmer"
REPORTED = (330, 336, 340, 344, 345, 346, 352, 354, 355, 357, 360, 362, 366, 368)
FIRST = "2026-01-08T14:17:12Z"
LAST = "2026-01-08T14:21:24Z"
WINDOW = 252
WEEK = 7 * 86400
PLAN_COMMIT = "4cede08c1bbd204e6f5b76ccf01b708efb8775aa"
PREVIOUS = "f0f8893e2f721dc41b05c981bcc24ef7df58433b"
PROMPT = "3598dcb6d2561709760132ffe0e8185bcfcdc4cc"


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def seconds(value):
    dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def get(endpoint, **params):
    url = "https://api.github.com/" + endpoint
    if params:
        url += "?" + urlencode(params)
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30) as f:
                return json.load(f)
        except URLError as error:
            if attempt == 2 or getattr(error, "code", 500) < 500:
                raise
            sleep(1 + attempt)


def search(fetch):
    """Use whole days for the API, exact UTC limits for local selection."""
    rows = []
    query = "repo:" + REPO + " is:pr is:merged merged:2026-01-01..2026-01-08"
    for page in range(1, 11):
        data = fetch("search/issues", q=query, sort="created", order="asc", per_page=100, page=page)
        if page == 1:
            count = data["total_count"]
        require(data["incomplete_results"] is False and data["total_count"] == count <= 1000,
                "incomplete GitHub search")
        for item in data["items"]:
            require(item["repository_url"].lower() == ("https://api.github.com/repos/" + REPO).lower(),
                    "wrong repository")
            merged = item["pull_request"].get("merged_at")
            require(item["state"] == "closed" and merged, "merge timestamp missing")
            rows.append([item["number"], item["created_at"], merged])
        if len(rows) >= count:
            break
    require(len({x[0] for x in rows}) == len(rows) == count, "missing or repeated search items")
    return sorted((row for row in rows
                   if seconds(FIRST)-WEEK <= seconds(row[2]) <= seconds(LAST)),
                  key=lambda row: (row[2], row[0]))


def collect(fetch=get):
    root = f"repos/{REPO}/"
    issue = fetch(root + "issues/370")
    numbers = tuple(int(x) for x in re.findall(r"^-\s*#(\d+):", issue["body"], re.M))
    require(numbers == REPORTED, "report list changed")
    path = "cli/priv/prompts/jobs/triage.txt"
    commits = fetch(root + "commits", path=path, until=FIRST, per_page=1)
    require(commits[0]["sha"] == PLAN_COMMIT, "assignment version changed")
    rules_time = commits[0]["commit"]["committer"]["date"]
    for ref in (PLAN_COMMIT, PREVIOUS):
        require(fetch(root + "contents/" + path, ref=ref)["sha"] == PROMPT, "assignment blob")
    outcomes = []
    for n in REPORTED:
        events = fetch(root + f"issues/{n}/events", per_page=100)
        require(len(events) < 100, "event pagination needed")
        for event in events:
            if event["event"] in {"merged", "closed", "reopened"}:
                outcomes.append([n, event["event"], event["created_at"]])
    return dict(rules_time=rules_time, report_time=issue["created_at"],
                merges=search(fetch), outcomes=sorted(outcomes))


def measure(records):
    if not records:
        return dict(n=0, peak=0, age_sec=None)
    times = sorted(seconds(row[2]) for row in records)
    ages = [seconds(merged) - seconds(opened) for _, opened, merged in records]
    require(min(ages) >= 0, "negative age")
    lo = peak = 0
    for hi, moment in enumerate(times):
        while moment - times[lo] > WINDOW:
            lo += 1
        peak = max(peak, hi-lo+1)
    return dict(n=len(records), peak=peak, age_sec=[min(ages), median(ages), max(ages)])


def audit(data):
    start, stop = seconds(FIRST), seconds(LAST)
    require(stop - start == WINDOW, "window")
    require(seconds(data["rules_time"]) < start < stop < seconds(data["report_time"]), "time order")
    rows = data["merges"]
    require(len({row[0] for row in rows}) == len(rows), "duplicate request")
    require(all(start-WEEK <= seconds(x[2]) <= stop for x in rows), "outside period")
    case = sorted((x for x in rows if x[0] in REPORTED), key=lambda x: (x[2], x[0]))
    require({x[0] for x in case} == set(REPORTED), "unconfirmed reported merges")
    require(case[0][2] == FIRST and case[-1][2] == LAST, "changed boundaries")
    events = data["outcomes"]
    require(sorted((n, k) for n, k, _ in events) ==
            sorted((n, k) for n in REPORTED for k in ("closed", "merged")),
            "unexpected event multiplicity")
    by_number = {n: seconds(t) for n, _, t in case}
    deltas = {kind: dict(Counter(seconds(t) - by_number[n] for n, k, t in events if k == kind))
              for kind in ("merged", "closed")}
    previous = [x for x in rows if seconds(x[2]) < start]
    additional = [x for x in rows if seconds(x[2]) >= start and x[0] not in REPORTED]
    return dict(reported=measure(case), previous=measure(previous),
                additional=measure(additional), report_delay_sec=seconds(data["report_time"])-stop,
                event_lag_sec=deltas)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="compare retained metadata with GitHub")
    args = parser.parse_args()
    saved = json.loads((HERE / "merges.json").read_text(encoding="utf-8"))
    if args.online:
        require(collect() == saved, "metadata differ")
    print(json.dumps(audit(saved), indent=2))


if __name__ == "__main__":
    main()
