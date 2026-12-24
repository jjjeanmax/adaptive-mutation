"""Passive diagnostic of the first false warning in each routine r06 stream."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score109 as s
from held108 import clocks, latest, split
from score109 import require, STOP, STEP, DUE

MODES = ("shared", "split", "conflict")
CLOCKS = ("parsed", "total")


def alert(q):
    return q in (1, 2, 3, 4, 5)


def schedules(root):
    """Reuse the pinned scores. No model invocation, refitting or external requests."""
    reports = {m: s.read(m+"109_result") for m in MODES}
    stamps = {m: s.sha(s.HERE/(m+"109_trace.json")) for m in MODES}
    require(len({r["roster"] for r in reports.values()}) == 1, "different pairings")
    traces = {}
    for mode in MODES:
        trace = s.read(mode+"109_trace")
        require(trace["mode"] == mode and reports[mode]["trace"] == stamps[mode]
                and trace["files"] == {k: s.sha(s.HERE/k) for k in s.p.FILES}, "input hash")
        require(len(trace["runs"]) == 108, "paired runs")
        traces[mode] = trace["runs"]
    roster, data = [], []
    for n, pair in s.p.groups(root):
        roster.append([r["run_id"] for r in pair])
        controls = [dict(), dict()]
        for mode, batches in traces.items():
            idx, _, _, pins, compressed = batches[n]
            require(idx == n and len(pins) == 2, "wrong task order")
            records = s.p.decode(compressed)
            times = clocks(records)
            for lane in (0, 1):
                log, end, _ = s.timed([r[:2]+r[2+lane] for r in records])
                require(times["total"] == end, "clock mismatch")
                series = s.old.replay(log, end, "agree", pins[lane]["agree"], selector=s.select)
                controls[lane][mode] = [(i+off, q) for i, (_, _, _, off, q) in enumerate(series)], times
        for lane, row in enumerate(pair):
            if row["scenario"] != 0:
                continue
            require(s.stats.reference(row)[1] == [0], "routine label")
            data.append((pair[1-lane]["scenario"] == 0, s.stats.reference(pair[1-lane]), controls[lane]))
    require(len({uid for group in roster for uid in group}) == 216 and len(data) == 36 and
            s.p.digest(roster) == reports["shared"]["roster"], "roster mismatch")
    for mode in MODES:
        number = sum(any(alert(q) for _, q in controls[mode][0]) for _, _, controls in data)
        require(reports[mode]["results"]["agree"]["0"]["alerts"] ==
                dict(routine=36, alarm=number), "alarm count mismatch")
    return stamps, data


def runs(answers):
    """Consecutive original requests. Several may be delivered together."""
    spans = []
    for i, (_, q) in enumerate(answers):
        if not alert(q):
            continue
        if not spans or spans[-1][-1]+1 != i:
            spans.append([])
        spans[-1].append(i)
    return spans


def packet_spans(answers, times):
    """Intervals held after atomic replacement, including q0 and unknown."""
    accepted, why = latest(answers, times)
    out = []
    for j, (at, i, q) in enumerate(accepted):
        if why[i] != "held":
            continue
        right = min((i+4)*STEP+DUE, accepted[j+1][0] if j+1 < len(accepted) else STOP)
        require(at < right <= STOP, "empty validity")
        out.append((at, right, i, q))
    return out, why


def episodes(spans, same=False):
    """No gap is bridged. A code change can optionally break a warning."""
    result = []
    for left, right, i, q in spans:
        if not alert(q):
            continue
        if not result or result[-1][1] != left or (same and result[-1][3] != q):
            result.append([left, right, i, q])
        else:
            result[-1][1] = right
    return result


def active_updates(spans, same, ticks=None):
    """Lengths of warning episodes in distinct, effective packets, without bridging gaps."""
    sizes = []
    previous = None
    for left, right, i, q in spans:
        if not alert(q):
            previous = None
            continue
        if (previous is None or previous[0] != left or (same and previous[1] != q)
                or (ticks is not None and ticks[previous[2]][0]+1 != ticks[i][0])):
            sizes.append(0)
        sizes[-1] += 1
        previous = right, q, i
    return sizes


def compare(c, controls, i):
    x, y = (controls[m][0][i][1] for m in MODES[1:])
    c[f"split_q{x}_conflict_q{y}"] += 1


def raw(c, controls, indices, ts, qs, clock, why):
    records, times = controls["shared"]
    for i in indices:
        k, q = records[i]
        t, at = (i+4)*STEP, times[clock][k]
        j = bisect_left(ts, t)-1
        require(j >= 0 and alert(q), "no neighbour interval")
        c["n"] += 1
        c[f"q{q}"] += 1
        c[why[i]] += 1
        c["neighbour_request"] += q == qs[j]
        c["neighbour_last_cut"] += q == qs[bisect_left(ts, (k+4)*STEP)-1]
        compare(c, controls, i)
        if at >= STOP:
            continue
        z = bisect_right(ts, at)-1
        c["delivered"] += 1
        c["neighbour_receipt"] += q == qs[z]
        c["moved_before_receipt"] += z != j
        c["matched_but_moved"] += q == qs[j] and z != j
        c["late"] += at > t+DUE


def persistence(c, spans, ts, qs):
    """Crossing a boundary requires positive duration on both sides."""
    for left, right, _, q in spans:
        c["n"] += 1
        c["time_ns"] += right-left
        for ms in (50, 100, 150, 250):
            c[f"ge_{ms}ms"] += right-left >= ms*1_000_000
        j = bisect_right(ts, left)-1
        require(j >= 0, "missing label")
        if j+1 == len(ts) or ts[j+1] >= right:
            continue
        c["crossed"] += 1
        c["transitions_inside"] += bisect_left(ts, right) - j - 1
        c["crossed_from_match"] += qs[j] == q
        c["after_first_change_ns"] += right-ts[j+1]


def request_runs(c, spans, records, ts, qs):
    for group in spans:
        first, last = group[0], group[-1]
        q = records[first][1]
        j = bisect_left(ts, (first+4)*STEP)-1
        require(j >= 0, "initial interval")
        c["n"] += 1
        for n in (2, 3):
            c[f"at_least_{n}"] += len(group) >= n
            c[f"same_initial_{n}"] += len(group) >= n and all(records[x][1] == q for x in group[:n])
        advanced = bisect_left(ts, (last+4)*STEP)-1 > j
        c["next_interval"] += advanced
        c["next_interval_from_match"] += advanced and q == qs[j]


def audit(counters, normal, refs, controls, clock):
    ts, qs = refs
    records, times = controls["shared"]
    prefix = "routine_neighbour" if normal else "mixed_neighbour"
    c = counters["streams"]
    c[prefix] += 1
    c["neighbour_changes"] += sum(t < STOP for t in ts[1:])
    groups = runs(records)
    if not groups:
        return
    c[prefix+"_alarm"] += 1
    spans, why = packet_spans(records, times[clock])
    kept = [v for v in spans if alert(v[3])]
    alerts = [i for group in groups for i in group]
    raw(counters["all_requests"], controls, alerts, ts, qs, clock, why)
    raw(counters["first_request"], controls, alerts[:1], ts, qs, clock, why)
    request_runs(counters["first_run"], groups[:1], records, ts, qs)
    request_runs(counters["all_runs"], groups, records, ts, qs)
    for n in (2, 3):
        c[f"any_run_ge_{n}"] += any(len(g) >= n for g in groups)
        c[f"any_same_ge_{n}"] += any(len({records[x][1] for x in g[i:i+n]}) == 1
                                        for g in groups for i in range(len(g)-n+1))
    if not kept:
        return
    c["held_alarm"] += 1
    c["first_request_is_first_held"] += alerts[0] == kept[0][2]
    c["first_held_code_changed"] += records[alerts[0]][1] != kept[0][3]
    raw(counters["first_held"], controls, [kept[0][2]], ts, qs, clock, why)
    raw(counters["all_held"], controls, [i for _, _, i, _ in kept], ts, qs, clock, why)
    time = counters["exposure"]
    for left, right, _, q in kept:
        values = split(left, right, ts, qs)
        time["total_ns"] += right-left
        time["matching_ns"] += values[q]
        time["neighbour_routine_ns"] += values[0]
        if values[q] > 0 and qs[bisect_right(ts, left)-1] == q:
            time["no_longer_matching_ns"] += right-left-values[q]
    for same, label in ((False, "alarm"), (True, "unchanged_code")):
        episodes_here = episodes(spans, same=same)
        sizes = active_updates(spans, same)
        consecutive = active_updates(spans, same, records)
        require(len(sizes) == len(episodes_here) and sum(sizes) == len(kept), "episode size")
        for n in (2, 3):
            c[f"{label}_first_ge_{n}_packets"] += sizes[0] >= n
            c[f"{label}_any_ge_{n}_packets"] += max(sizes) >= n
            c[f"{label}_first_ge_{n}_ticks"] += consecutive[0] >= n
            c[f"{label}_any_ge_{n}_ticks"] += max(consecutive) >= n
        persistence(counters["first_"+label], episodes_here[:1], ts, qs)
        persistence(counters["all_"+label], episodes_here, ts, qs)
        c[label+"_crossed"] += any(bisect_right(ts, left) < bisect_left(ts, right)
                                   for left, right, _, _ in episodes_here)
    # Track the exact neighbour transition, including at the boundary
    # between two held nonzero but different codes.
    for t in ts[1:]:
        if t >= STOP:
            break
        before = next((q for a,b,_,q in kept if a < t <= b), None)
        after = next((q for a,b,_,q in kept if a <= t < b), None)
        if before is not None and after is not None:
            c["crossings"] += 1
            c["same_code_across"] += before == after
            c["matched_at_left_limit"] += before == qs[bisect_left(ts,t)-1]


def aggregate(data, clock):
    names = ("streams", "all_requests", "first_request", "first_held", "all_held",
             "first_run", "all_runs", "first_alarm", "all_alarm", "first_unchanged_code",
             "all_unchanged_code", "exposure")
    totals = {k: Counter() for k in names}
    with localcontext() as ctx:
        ctx.prec = 60
        for normal, refs, controls in data:
            audit(totals, normal, refs, controls, clock)
    all_rows = totals["all_requests"]
    require(all_rows["n"] == sum(all_rows[k] for k in ("held","same_packet","older","expired","outside"))
            and totals["all_held"]["n"] == all_rows["held"]
            and totals["first_request"]["n"] == totals["first_run"]["n"]
            and totals["first_held"]["n"] == totals["streams"]["held_alarm"]
            and totals["streams"]["crossings"] == totals["all_alarm"]["transitions_inside"]
            and totals["streams"]["same_code_across"] == totals["all_unchanged_code"]["transitions_inside"]
            and totals["all_alarm"]["time_ns"] == totals["all_unchanged_code"]["time_ns"]
            == totals["exposure"]["total_ns"], "balance")
    return {name:{k:format(Decimal(v), "f") if k.endswith("_ns") else v
                  for k,v in c.items()} for name,c in totals.items()}


def run(folder):
    pins, data = schedules(folder)
    return dict(traces=pins, retrospective=True, clocks={clock:aggregate(data, clock) for clock in CLOCKS})


if __name__ == "__main__":
    root, *flags = sys.argv[1:]
    value = run(Path(root))
    s.stats.write("alarm110_result", value, flags)
    print("Verified routine warnings:", value["clocks"]["total"]["first_request"]["n"])
