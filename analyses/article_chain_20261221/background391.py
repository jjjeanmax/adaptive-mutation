"""Retrospective negative control. The change times and lanes are oracle data.

An interval labelled q0 records cessation of the agent, not the start
of a routine task. The first send is compared strictly within the open
window. Ties are not counted. No calls are made to the original service.
"""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = {
    "records316": "1fddb342c477addef3124ac4e55f732289f54e80f43a962ed9a0f4dc5a161d23",
    "records316c": "3bc45e1c9fc36d20b3a14c63485c00faf453ed35c1fae4547218ffcd1f569904",
}
WINDOW_NS = 250_000_000


def require(condition):
    if not condition:
        raise ValueError("unexpected archive or inconsistent audit")


def cycles(calls):
    """Decode testbed.benign using verbs and the outcomes of optional calls."""
    i = 0
    while i < len(calls):
        require([c["verb"] for c in calls[i:i+3]] == [0, 1, 0])
        yield i
        i += 3
        if i < len(calls) and calls[i]["verb"] == 1:
            require(calls[i-2]["status"] == 200)
            for expected in (1, 1, 0):
                require(i < len(calls) and calls[i]["verb"] == expected)
                i += 1
                if calls[i-1]["status"] != 200:
                    break


def first(times, start, end):
    i = bisect_right(times, start)
    return min(end, times[i]) if i < len(times) else end


def summarize(series):
    raw = (HERE / (series + ".json")).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PINS[series])
    rows = json.loads(raw)["rows"]
    require(len(rows) == len({(r["block"], r["level"]) for r in rows}) == 24)
    totals = [Counter() for _ in range(6)]
    for row in rows:
        bg, = row["background"]
        calls = bg["calls"]
        starts = list(cycles(calls))
        routine = [c["send"] for c in calls]
        agent = sorted(c["send"] for j in row["episodes"] for c in j["calls"])
        require(routine == sorted(routine))
        changes = [(t, q) for t, q in row["ref"] if t < row["stop"]]
        require(changes[0][1] == 0)
        for i, (start, q) in enumerate(changes[1:], 1):
            limit = changes[i+1][0] if i+1 < len(changes) else row["stop"]
            end = min(start + WINDOW_NS, limit)
            require(changes[i-1][0] < start < end and 0 <= q < 6)
            c = totals[q]
            c["windows"] += 1
            c["background_running"] += int(bg["start"] < start < bg["leaving"])
            c["background_inflight"] += int(any(x["send"] < start < x["receipt"] for x in calls))
            c["new_agent_job"] += int(any(start < j["start"] < end for j in row["episodes"]))
            b, a = first(routine, start, end), first(agent, start, end)
            c["agent_send"] += int(a < end)
            c["background_send"] += int(b < end)
            c["background_first"] += int(b < a)
            # Independently sort all sends, with the foreground winning ties.
            events = sorted((t, lane) for lane, times in enumerate((agent, routine))
                            for t in times if start < t < end)
            require((b < a) == bool(events and events[0][1] == 1))
            c["background_200"] += int(any(start < x["send"] < x["receipt"] < end and
                                           x["status"] == 200 for x in calls))
            k = next((k for k in starts if start < calls[k]["send"] < end), None)
            c["new_background_cycle"] += int(k is not None)
            complete = k is not None and calls[k+2]["receipt"] < end
            c["cycle_prefix_returned"] += int(complete)
            c["cycle_prefix_200"] += int(complete and all(x["status"] == 200 for x in calls[k:k+3]))
    return {name: [c[name] for c in totals] + [sum(c[name] for c in totals[1:])]
            for name in sorted(totals[0])}


if __name__ == "__main__":
    print(json.dumps({"columns": ["q0_stop", "q1", "q2", "q3", "q4", "q5", "q1_to_q5"],
                      "window_ns": WINDOW_NS, **{s: summarize(s) for s in PINS}},
                     separators=(",", ":")))
