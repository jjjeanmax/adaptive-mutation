"""Passive CAM-LDS v2 timing audit. Inputs and individual times stay in memory."""
from bisect import bisect_left
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[2] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_external import cam_primary as cam
from workflow_phase_external.audit import CAM_COMMIT, CAM_LABELS, CAM_SHA, check, fetch_pinned

UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
LIMIT = 250_000
SOURCE_SHA = "3bbf8329c5022f4a8f4dcd76536ac3ac8a7abc0177f805d495efad1ecabb407e"
SENSOR_SHA = ("aae57842712f4698c817f63c310d883952dbabf1a77321548c44a6a680b68c9a",
              "d80ad9e2288729c663e781d5d0034e33e042b17e6f492df9b17e8c99dfd4b12b")


def micros(value, sensor=False):
    observed = datetime.fromisoformat(value)
    if observed.tzinfo is None:
        check(not sensor, "sensor time zone missing")
        observed = observed.replace(tzinfo=UTC)  # same convention as CAM_PRIMARY
    delta = observed - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def read_starts(catalog, source):
    rows = [r for r in catalog.values() if r["scenario_variant"] == "7"]
    late = [r for r in rows if int(r["event_id"]) > 2]
    check(len(rows) == len(late) + 2, "unexpected earlier step count")
    times = [r["attackmate"].get("start-datetime") for r in late]
    logged = Counter(json.loads(line).get("start-datetime") for line in source.splitlines())
    catalog_counts = Counter(r["attackmate"].get("start-datetime") for r in rows)
    starts = sorted(micros(t) for t in times if t and logged[t] == catalog_counts[t] == 1)
    check(starts and len(starts) == len(set(starts)), "empty or ambiguous clock match")
    return starts, {"scenario": len(rows), "selected": len(late), "unconfirmed": len(late)-len(starts),
                    "confirmed": len(starts), "overlap_250ms": sum(b-a <= LIMIT for a,b in zip(starts, starts[1:]))}


def masks(starts, events, low, high):
    """Closed intervals, integer microseconds. Cross-check binary search by monotone scan."""
    answer, pos = [], 0
    for t in starts:
        left = bisect_left(events, t+low)
        hit = left < len(events) and events[left] <= t+high
        while pos < len(events) and events[pos] < t+low:
            pos += 1
        check(pos == left and hit == (pos < len(events) and events[pos]-t <= high), "timing mismatch")
        answer.append(hit)
    return answer


def summarize(starts, events):
    before = masks(starts, events, -LIMIT, -1)
    after = masks(starts, events, 0, LIMIT)
    second = masks(starts, events, 0, 1_000_000)
    paired = Counter(zip(before, after))
    absent = len(starts)-sum(after)
    outside = sum(t < events[0] or t+LIMIT > events[-1] for t in starts)
    return {"events": len(events), "outside_observed_span": outside, "before": sum(before),
            "after": sum(after), "no_250ms": absent, "only_after": paired[False, True],
            "only_before": paired[True, False], "after_1s": sum(second),
            "shift_minus_100ms": sum(masks(starts, events, 100_000, 350_000)),
            "shift_plus_100ms": sum(masks(starts, events, -100_000, 150_000))}


def run():
    catalog = json.loads(fetch_pinned(CAM_LABELS, 800000, CAM_SHA))
    files = cam.entries()  # pinned directory, strict HTTP ranges, size limits and CRC
    source = cam.member(files["scenario_7/attacker/logs/attackmate.json"])
    check(sha256(source).hexdigest() == SOURCE_SHA, "start source changed")
    starts, counts = read_starts(catalog, source)
    selected = sorted(p for p, item in files.items() if p.endswith("/logs/log/suricata/eve.json")
                      and 0 < item.compress_size < 2_000_000 and item.file_size < 15_000_000)[:3]
    check(len(selected) == 2, "unexpected sensor count")
    results = {"catalog_revision": CAM_COMMIT, "catalog_sha256": CAM_SHA, "start_sha256": SOURCE_SHA,
               "directory_sha256": cam.DIRECTORY, "starts": counts}
    union = []
    for index, name in enumerate(selected, 1):
        blob = cam.member(files[name])
        digest = sha256(blob).hexdigest()
        check(digest == SENSOR_SHA[index-1], "sensor stream changed")
        stamps = sorted(micros(json.loads(line)["timestamp"], sensor=True) for line in blob.splitlines())
        results[f"sensor{index}"] = {"sha256": digest, **summarize(starts, stamps)}
        union.extend(stamps)
    results["union"] = summarize(starts, sorted(union))
    # Independent check of the headline counts. Evaluate every time delta without sorting.
    for label, delays in (("after", (0, LIMIT)), ("after_1s", (0, 1_000_000)),
                          ("before", (-LIMIT, -1))):
        hits = sum(any(delays[0] <= event-t <= delays[1] for event in union) for t in starts)
        check(results["union"][label] == hits, "independent count differs")
    return results


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2))
