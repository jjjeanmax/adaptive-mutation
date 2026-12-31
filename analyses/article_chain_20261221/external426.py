"""Metadata-only replay of deletion counts and later restoration records on Meta-Wiki.

Run with --live for production of the aggregate JSON. Default verifies local aggregates.
No titles, account identifiers, revisions, files or page contents are requested.
"""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ROOT = "https://meta.wikimedia.org/w/api.php"
DAY = 86400
START = datetime(2026, 3, 5, tzinfo=timezone.utc)
OFFSETS = (-28, -21, -14, -7, 0, 7, 14, 21, 28)
WINDOWS = ((1, 0), (60, 0), (60, 5), (300, 0))
HOUR = 15 * 3600


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def request(params):
    query = Request(ROOT + "?" + urlencode(params),
                    headers={"User-Agent": "Lab02-public-metadata-study/1.0 (Wikimedia research)"})
    for attempt in range(4):
        time.sleep(2.2)
        try:
            with urlopen(query, timeout=35) as f:
                body = f.read(3_000_001)
        except HTTPError as exc:
            if exc.code not in (429, 503):
                raise
            delay = exc.headers.get("Retry-After", "20")
            time.sleep(max(15, int(delay) if delay.isdigit() else 20))
            continue
        require(len(body) <= 3_000_000, "response too large")
        data = json.loads(body)
        if data.get("error", {}).get("code") == "maxlag":
            time.sleep(6)
            continue
        require("query" in data and "warnings" not in data, "unexpected response")
        return data
    raise RuntimeError("API busy, retry later")


def query(day, action):
    # Strictly historical event identifiers. Never request content or account fields.
    # Only for subsequent restorations, inspect the incident marker in RAM.
    after = action == "restore"
    fields = "ids|timestamp|type" + ("|comment" if after else "")
    lower = day if after else day - timedelta(seconds=300)
    upper = day + timedelta(days=2 if after else 1)
    params = dict(action="query", list="logevents", format="json", formatversion=2,
                  leaction="delete/" + action, leprop=fields, lelimit=500,
                  lestart=iso(lower), leend=iso(upper), ledir="newer", maxlag=5)
    rows = []
    seen = set()
    while True:
        payload = request(params)
        for item in payload["query"]["logevents"]:
            require(item["action"] == action and item["logid"] not in seen, "wrong or duplicate action")
            seen.add(item["logid"])
            t = datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
            if t >= upper:
                continue
            sec = int((t-day).total_seconds())
            page = item.get("logpage", 0)
            marked = bool(after and re.search(r"\bincident\b", item.get("comment", ""), re.I))
            rows.append((sec, page, marked))
        if "continue" not in payload:
            break
        params.update(payload["continue"])
    require(rows == sorted(rows, key=lambda x: x[0]), "non-monotone times")
    return rows


def scores(times, width, delay):
    # No current-second events. Times are only precise to a whole second.
    return [bisect_left(times, t-delay) - bisect_left(times, t-delay-width)
            for t in times if t >= 0]


def labels(events, restorations):
    by_page = defaultdict(list)
    for t, page, flag in restorations:
        if page:
            by_page[page].append((t, flag))
    out = []
    for t, page, _ in events:
        matches = [(s-t, flag) for s, flag in by_page.get(page, ()) if 0 < s-t <= DAY]
        out.append((matches[0][0] if matches else None, any(flag for _, flag in matches),
                    len(matches), any(s == t for s, _ in by_page.get(page, ()))))
    return out


def summarize(events, reference, predictions, subset):
    keys = [events[i][1] for i in subset if events[i][1]]
    targets = [i for i in subset if reference[i][0] is not None]
    spans = sorted(reference[i][0] for i in targets)
    counts = Counter(events[i][0] for i in subset)
    peak = max(counts.values(), default=0)
    results = dict(deleted=len(subset), distinct_pages=len(set(keys)),
                   no_object_key=len(subset)-len(keys), repeated_keys=len(keys)-len(set(keys)),
                   restored_in_24h=len(targets),
                   explicitly_marked=sum(reference[i][1] for i in targets),
                   multiple_restorations=sum(reference[i][2] > 1 for i in targets),
                   tied_restoration=sum(reference[i][3] for i in subset),
                   first_restore_lag_s=[spans[0], spans[-1]] if spans else [],
                   distinct_seconds=len(counts), peak_same_second=peak,
                   rows_in_tied_seconds=sum(v for v in counts.values() if v > 1),
                   span_s=max(counts)-min(counts) if counts else None, rules={})
    for rule, decisions in predictions.items():
        picks = [i for i in subset if decisions[i]]
        first = min((events[i][0] for i in picks), default=None)
        results["rules"][rule] = dict(
            flagged=len(picks), flagged_restored=sum(reference[i][0] is not None for i in picks),
            flagged_marked=sum(reference[i][1] for i in picks),
            first_flag_after_s=first-min(counts) if picks else None,
            deleted_strictly_before_first_flag=sum(t < first for t, _, _ in
                                                  (events[i] for i in subset)) if picks else None)
    return results


def sensitivity(reference, comparison):
    """Best possible threshold on these groups only. Uses outcomes retrospectively."""
    result = {}
    for k in reference:
        yes, other = sorted(reference[k]), sorted(comparison[k])
        # A miss means there is no alarm. No link to q0 or q5 is assumed.
        n, m = len(yes), len(other)
        need, allowed = (4*n+4)//5, m//20
        # Include the degenerate always-positive rule (-1).
        lo = other[m-allowed-1]
        hi = yes[n-need]-1
        result[k] = dict(
            restored_incident_hour=n, unlinked_comparison=m,
            required_80pct=need, permissible_5pct=allowed,
            smallest_limit_for_5pct=lo, largest_limit_for_80pct=hi,
            actual_at_5pct=m-bisect_left(other, lo+1),
            max_hits_at_5pct=n-bisect_left(yes, lo+1),
            actual_at_80pct=n-bisect_left(yes, hi+1),
            min_other_at_80pct=m-bisect_left(other, hi+1),
            any_joint_limit=lo <= hi)
    return result


def threshold_clocks(times, baseline, bounds):
    """First *recorded deletion* with the previous minute above each limit."""
    earlier = [t for t in times if HOUR-60 <= t < HOUR+3600]
    current = [t for t in earlier if HOUR <= t < HOUR+3600]
    minute = [bisect_left(earlier, t)-bisect_left(earlier, t-60) for t in current]
    out = {}
    for label, limit in (("earlier_days", baseline),
                         ("required_80pct", bounds["largest_limit_for_80pct"]),
                         ("permissible_5pct", bounds["smallest_limit_for_5pct"])):
        hit = next((t for t, n in zip(current, minute) if n > limit), None)
        out[label] = dict(limit=limit,
                          first_utc=iso(START+timedelta(seconds=hit)) if hit is not None else None,
                          strictly_before=bisect_left(current, hit) if hit is not None else len(current))
    return out


def collect():
    thresholds = {}
    batches = {}
    positive = {}
    other = defaultdict(list)
    for offset in OFFSETS:
        day = START + timedelta(days=offset)
        name = day.date().isoformat()
        history = query(day, "delete")
        times = [r[0] for r in history]
        events = [r for r in history if r[0] >= 0]
        features = {f"{w}s_lag{d}": scores(times, w, d) for w, d in WINDOWS}
        batch = dict(n=len(events), peak_previous={k: max(x, default=0) for k, x in features.items()})
        if offset < 0:
            for key, peak in batch["peak_previous"].items():
                thresholds[key] = max(thresholds.get(key, 0), peak)
            batch["role"] = "fit"
        else:
            batch["role"] = "incident_day" if offset == 0 else "comparison"
            # Freeze every answer before accessing even one restoration for this cohort.
            picks = {k: [n > thresholds[k] for n in values] for k, values in features.items()}
            refs = labels(events, query(day, "restore"))
            batch["all"] = summarize(events, refs, picks, list(range(len(events))))
            if offset == 0:
                deletion_times = times
                chosen = [i for i, row in enumerate(events) if HOUR <= row[0] < HOUR+3600]
                batch["incident_hour"] = summarize(events, refs, picks, chosen)
                batch["first_last_utc"] = [iso(day + timedelta(seconds=events[i][0]))
                                           for i in (chosen[0], chosen[-1])]
                positive = {k: [v[i] for i in chosen if refs[i][0] is not None]
                            for k, v in features.items()}
            else:
                for k, v in features.items():
                    other[k].extend(n for n, outcome in zip(v, refs) if outcome[0] is None)
        batches[name] = batch
    bounds = sensitivity(positive, other)
    clocks = threshold_clocks(deletion_times, thresholds["60s_lag0"], bounds["60s_lag0"])
    return dict(preceding_max=thresholds, days=batches,
                retrospective_threshold_bounds=bounds, minute_clocks=clocks)


def verify(result):
    days = result["days"]
    bounds = result["retrospective_threshold_bounds"]
    threshold = result["minute_clocks"]["earlier_days"]
    fixed = days["2026-03-05"]["incident_hour"]["rules"]["60s_lag0"]
    require(threshold["strictly_before"] == fixed["deleted_strictly_before_first_flag"],
            "first crossing count")
    first = datetime.fromisoformat(days["2026-03-05"]["first_last_utc"][0].replace("Z","+00:00"))
    require(iso(first+timedelta(seconds=fixed["first_flag_after_s"])) == threshold["first_utc"],
            "first crossing time")
    require(set(days) == {(START+timedelta(days=i)).date().isoformat() for i in OFFSETS},
            "incomplete days")
    for key, limit in result["preceding_max"].items():
        b = bounds[key]
        yes = days["2026-03-05"]["incident_hour"]["restored_in_24h"]
        other = sum(x["n"]-x["all"]["restored_in_24h"] for x in days.values()
                    if x["role"] == "comparison")
        require(yes == b["restored_incident_hour"] and other == b["unlinked_comparison"],
                "threshold selection")
        require(5*b["actual_at_80pct"] >= 4*yes and 20*b["actual_at_5pct"] <= other,
                "threshold crossing")
        require(b["any_joint_limit"] == (5*b["max_hits_at_5pct"] >= 4*yes)
                == (20*b["min_other_at_80pct"] <= other), "different threshold conclusions")
        require(limit == max(x["peak_previous"][key] for x in days.values() if x["role"] == "fit"),
                "training limit")
    for x in days.values():
        if x["role"] == "fit":
            continue
        require(x["n"] == x["all"]["deleted"], "missing observations")
        for group in ("all", "incident_hour"):
            if group not in x:
                continue
            block = x[group]
            n = block["deleted"]
            require(n == block["no_object_key"]+block["repeated_keys"]+block["distinct_pages"],
                    "page counts")
            require(block["explicitly_marked"] <= block["restored_in_24h"] <= n, "outcome counts")
            for key, q in block["rules"].items():
                require(0 <= q["flagged_marked"] <= q["flagged_restored"] <= q["flagged"] <= n,
                        "flag counts")
                require(q["flagged"]-q["flagged_restored"] <= n-block["restored_in_24h"],
                        "unmatched counts")
                if group == "all":
                    require(bool(q["flagged"]) == (x["peak_previous"][key] > result["preceding_max"][key]),
                            "threshold decision")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="read only public metadata")
    args = parser.parse_args()
    output = collect() if args.live else json.loads(Path(__file__).with_suffix(".json").read_text())
    verify(output)
    print(json.dumps(output, sort_keys=True, indent=2))
