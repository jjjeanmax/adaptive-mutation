"""Reconcile public planned maintenance notices with simultaneous incident notices.

Read-only, no credentials. Keep messages and component identifiers in RAM only.
Run with --live to produce the numerical summary, or without it to check the snapshot.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
from pathlib import Path
from urllib.request import Request, urlopen


# Fixed purposive selection of overlapping public reports. No client transactions.
# Only references to the public provider bulletins are retained in the code.
CASES = (
    ("us", "twilio", "ph0qbp9vljr2", ("xh8px8xk4b9g", "l5dnnw1gn1z4", "xkzc582k5txh", "z6f3yrnymkpl")),
    ("europe_21", "twilio", "8zhxbd4ylj91", ("2kkhgl80l3yb", "p3vp9p3c86jy")),
    ("europe_24", "twilio", "9zt2bx1t3s43", ("sl1z8l41hmnm",)),
    ("funding", "kraken", "k16r5rfykk3v", ("qxl7tmg91gkb",)),
    ("interac", "coinbase", "j4tjnbxsw12l", ("80x2khv56phc",)),
)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def stamp(s):
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    require(d.tzinfo is not None, "UTC offset missing")
    return round(d.timestamp()*1000)


def get(site, ident, planned):
    group = "scheduled-maintenances" if planned else "incidents"
    url = f"https://status.{site}.com/api/v2/{group}/{ident}.json"
    with urlopen(Request(url, headers={"User-Agent": "Lab02-public-status-review"}), timeout=20) as f:
        data = f.read(4_000_001)
    require(len(data) <= 4_000_000, "unexpected size")
    root = json.loads(data)
    record = root.get("scheduled_maintenance") or root["incident"]
    require(record["id"] == ident, "unexpected public bulletin")
    events = sorted(record["incident_updates"], key=lambda row: stamp(row["created_at"]))
    require(all(x["created_at"] == x["updated_at"] for x in events),
            "edited notices require review")
    require(all(x["incident_id"] == ident for x in events), "mismatched timeline")
    times = {}
    for row in events:
        times.setdefault(row["status"], stamp(row["created_at"]))
    components = {x["code"] for x in events[0]["affected_components"]}
    require(components, "missing initial component references")
    if planned:
        require(events[0]["status"] == "scheduled", "no earlier notice")
        return dict(components=components, notice=times["scheduled"],
                    planned=(stamp(record["scheduled_for"]), stamp(record["scheduled_until"])),
                    reported=(times["in_progress"], times["completed"]),
                    updates=len(events))
    require(events[0]["status"] in ("investigating", "identified"), "unexpected initial status")
    degraded = {x["code"] for x in events[0]["affected_components"]
                if x["new_status"] == "degraded_performance"}
    return dict(components=components, degraded=degraded, first=stamp(events[0]["created_at"]),
                monitoring=times["monitoring"], closed=times["resolved"], updates=len(events))


def overlapping(parts, lower, upper):
    """Lengths by number of simultaneous notices, zero included."""
    ends = sorted({lower, upper} | {t for pair in parts for t in pair if lower < t < upper})
    counts = [0]*(len(parts)+1)
    for start, end in zip(ends, ends[1:]):
        counts[sum(a <= start < b for a, b in parts)] += end-start
    require(sum(counts) == upper-lower, "incomplete partition")
    return counts


def summarize(i, work):
    a, b, c = i["first"], i["monitoring"], i["closed"]
    require(a < b < c, "inconsistent incident order")
    tasks = []
    for m in work:
        p, q = m["planned"]
        s, e = m["reported"]
        require(m["notice"] < p <= s < e and p < q, "date order")
        require(len(m["components"] & i["components"]) == 1, "unexpected shared component")
        overlap = lambda l, r: max(0, min(e, r)-max(s, l))
        tasks.append(dict(degraded_at_first=bool(m["components"] & i["degraded"]),
                          notice_before_incident_ms=a-m["notice"],
                          notice_before_planned_ms=p-m["notice"],
                          announcement_to_start_ms=s-m["notice"],
                          start_minus_plan_ms=s-p, end_minus_plan_ms=e-q,
                          active_at_first=s <= a < e, reported_span_ms=e-s,
                          before_monitoring_ms=overlap(a, b), until_closed_ms=overlap(a, c)))
    result = dict(components_at_incident=len(i["components"]), incident_to_monitoring_ms=b-a,
                  incident_to_closed_ms=c-a, incident_notices=i["updates"], planned_jobs=tasks)
    for kind in ("planned", "reported"):
        intervals = [m[kind] for m in work]
        result[kind+"_before_monitoring_ms"] = overlapping(intervals, a, b)
        result[kind+"_until_closed_ms"] = overlapping(intervals, a, c)
    return result


def run():
    result = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for label, site, ident, refs in CASES:
            i = get(site, ident, False)
            work = list(pool.map(lambda key: get(site, key, True), refs))
            result[label] = summarize(i, work)
    return result


def verify(result):
    require(set(result) == {x[0] for x in CASES}, "wrong case set")
    for label, _, _, refs in CASES:
        r = result[label]
        tasks = r["planned_jobs"]
        require(len(tasks) == len(refs), "number of planned notices")
        for phase, duration in (("before_monitoring_ms", "incident_to_monitoring_ms"),
                                ("until_closed_ms", "incident_to_closed_ms")):
            for kind in ("planned", "reported"):
                hist = r[kind+"_"+phase]
                require(len(hist) == 1+len(refs) and min(hist) >= 0 and sum(hist) == r[duration],
                        "interval partition")
            require(sum(k*t for k, t in enumerate(r["reported_"+phase])) == sum(m[phase] for m in tasks),
                    "overlap accounting")
        for m in tasks:
            require(0 <= m["before_monitoring_ms"] <= m["until_closed_ms"] <= m["reported_span_ms"],
                    "maintenance timeline")
            require(m["announcement_to_start_ms"] == m["notice_before_planned_ms"]+m["start_minus_plan_ms"],
                    "announcement timeline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    obj = run() if args.live else json.loads(Path(__file__).with_suffix(".json").read_text())
    verify(obj)
    print(json.dumps(obj, sort_keys=True, indent=2))
