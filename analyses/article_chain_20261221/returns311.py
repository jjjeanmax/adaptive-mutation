"""Audit repeated stopping behaviour. A signal is not a phase label."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs308 as p


# A recent POST pattern, with and without evidence of past recurrence.
def ticks(events):
    # Each lane remembers only received data. No task labels or reference boundaries.
    last, pattern, history, seen = {}, {}, {}, set()
    for (t, slot, kind, method, _, extra), _idx in events:
        if kind == 0:
            fresh = slot in last and 0 < t-last[slot] < p.DUE
            mark = fresh and pattern.get(slot, False)
            yield t, slot, mark, mark and slot in seen
            continue
        if kind == 1 and not extra:  # no retained start in full_loss
            continue
        if slot not in last or t-last[slot] > 500*p.MS:
            if pattern.get(slot, False):
                seen.add(slot)
            history[slot] = []
        last[slot] = t
        pattern[slot] = False
        if kind == 2 and method == 1:
            pattern[slot] = extra == 200 and history[slot] == [401, 401]
            history[slot] = (history[slot]+[extra])[-2:]


def summarize(rows, mode):
    counts, signals, transitions = Counter(), [Counter(), Counter()], Counter()
    for r in rows:
        # Produce signals for both lanes before scoring against the saved truth.
        stream = list(ticks(p.queries(r, mode)))
        stop = r["stop"]*p.UNIT
        times = [p.v.clock(e["time_s"]) for e in r["truth"] if p.v.clock(e["time_s"]) < stop]
        phases = [e["state"] for e in r["truth"][:len(times)]]
        role = r["slots"].get("agent")
        series, background = {}, [False, False]
        for t, slot, raw, repeat in stream:
            if slot != role:
                background[0] |= raw
                background[1] |= repeat
            else:
                h = bisect_right(times,t*p.UNIT)-1
                series.setdefault(h, []).append((t*p.UNIT, raw, repeat))
        for j in range(2):
            signals[j]["runs_other_lane"] += background[j]
        prev = None
        for i in range(1,len(times)):
            q = phases[i]
            key = "active" if q else ("first" if prev is None else "repeat")
            if not q:
                p.check(r["truth"][i]["reason"] == "agent_stopped")
                if prev is not None:
                    transitions[f"{prev}->{phases[i-1]}"] += 1
                prev = phases[i-1]
            counts[key] += 1
            by_phase = key + "_q" + str(q or prev)
            counts[by_phase] += 1
            seq = series.get(i, [])
            if not q:
                seq = [v for v in seq if times[i] < v[0] < times[i]+p.DUE*p.UNIT]
                counts[key+"_no_tick"] += not seq
            for j in range(2):
                first = bool(seq and seq[0][j+1])
                any_hit = any(item[j+1] for item in seq)
                signals[j][key] += first
                signals[j][by_phase] += first
                signals[j][key+"_any"] += any_hit
                signals[j][by_phase+"_any"] += any_hit
    return dict(counts=dict(counts), previous_to_current=dict(transitions),
                single=dict(signals[0]), repeated=dict(signals[1]))


def report(root):
    pins = json.loads((HERE/"pins308.json").read_bytes())
    p.check(p.sha(HERE/"inputs308.py")==pins["inputs308.py"])
    result = {}
    for part in ("r04", "r06"):
        rows = p.corpus(root,part)  # includes the archive digest check
        out = dict(runs=len(rows), archive=p.x.p.clock132.SCHEDULES[part][1])
        for mode in p.MODES:
            summary = summarize(rows,mode)
            for name in ("counts","previous_to_current"):
                data = summary.pop(name)
                p.check(data == out.setdefault(name,data))
            out[mode] = summary
        c = out["counts"]
        p.check((c["first"], c.get("repeat",0)) == ((58,0) if part=="r04" else (180,498)))
        p.check(sum(out["previous_to_current"].values()) == c.get("repeat",0))
        result[part] = out
    return result


if __name__ == "__main__":
    data = report(Path(sys.argv[1]))
    for part, r in data.items():
        print(part, r["counts"], r["previous_to_current"])
        for m in p.MODES:
            print(m, [[r[m][k].get(z,0) for z in ("first","repeat","active","active_any","runs_other_lane")]
                       for k in ("single","repeated")])
    file = HERE/"returns311.json"
    payload = (json.dumps(data, sort_keys=True, indent=1)+"\n").encode("ascii")
    if sys.argv[2:] == ["--write"]:
        with file.open("xb") as f:
            f.write(payload)
    else:
        p.check(not sys.argv[2:] and file.read_bytes()==payload)
