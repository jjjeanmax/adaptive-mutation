"""R06. Retrospective response-gap envelopes. No forecast or phase assignment.

Times of the reference and the actual last return are used only in the audit.
Online candidates see starts and completions of their own line per 308.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import inputs308 as p

MS, DUE, UNIT = p.MS, p.DUE, p.UNIT
KINDS = ("return", "activity")
PROFILES = ("nominal", "higher_legit", "slower_agent")
FIXED = (0, 100, 150, 175, 200, 225, 240, 250)


def references(raw):
    # No independent labels: retrospective existence check on the full client log.
    summary = Counter()
    for r in raw:
        t = [p.v.clock(e["time_s"]) for e in r["truth"]]
        u = sorted(p.v.clock(c["time_s"]) for c in r["clients"] if c["actor"]=="agent")
        stop = p.v.clock(r["observation_end_s"])
        endings = [p.v.clock(e["ended_s"]) for e in r["episodes"]]
        for j,ev in enumerate(r["truth"]):
            s = t[j]
            if j == 0 or s >= stop or ev["state"] != 0:
                continue
            p.check(ev["reason"] == "agent_stopped")
            h = min(stop, s+DUE*UNIT, t[j+1] if j+1<len(t) else stop)
            k = bisect_right(u,s)
            p.check(k and u[k-1] < s)
            summary["stops"] += 1
            summary["prior_250"] += int(u[k-1] > s-DUE*UNIT)
            summary["next_before_deadline"] += int(k<len(u) and u[k]<h)
            summary["right_censored_250"] += int(s+DUE*UNIT>stop)
            summary["episode_end_in_window"] += int(any(s<=e<h for e in endings))
    return dict(summary)


def collect(rows, mode):
    source = HERE/f"r06_{mode}308.z"
    pins = json.loads((HERE/"pins308.json").read_bytes())
    p.check(pins[source.name] == p.sha(source))
    tape = source.read_bytes()
    answers = struct.iter_unpack("<QBBHH",zlib.decompress(tape[32:]))
    digest = sha256()
    out = []
    for r in rows:
        stop = r["stop"]*UNIT
        starts = [p.v.clock(s["time_s"]) for s in r["truth"]]
        q = [s["state"] for s in r["truth"]]
        ends = [min(stop,t) for t in starts[1:]]+[stop]
        periods = {i:dict(q=q[i],prev=q[i-1],run=r["profile"],ages=[],
                          available=False, original=False, first=False)
                   for i in range(1,len(q)) if starts[i]<stop}
        previous = {}
        elapsed = 0
        # The time-of-tick and the same two recencies are produced for
        # both slots. Only retrospective counting selects the scenario slot.
        for event,idx in p.queries(r,mode):
            t,slot,kind,method,start,aux = event
            digest.update(struct.pack("<qiiiqq",*event))
            duration,code,_,_,_ = next(answers)
            p.check(duration>0)
            elapsed = max(t,elapsed)+duration
            if kind:
                if kind==2 or aux:
                    previous[slot] = (t,kind==2)
                continue
            last = previous.get(slot)
            post, any_event = -1,-1
            if last:
                age = t-last[0]
                p.check(age>0)
                if age<DUE:
                    any_event = age
                    if last[1]:
                        post = age
            if slot != r["slots"].get("agent"):
                continue
            now = t*UNIT
            i = bisect_right(starts,now)-1
            if i not in periods:
                continue
            entry = periods[i]
            window_end = min(ends[i],starts[i]+DUE*UNIT)
            if q[i] == 0 and not starts[i] < now < window_end:
                continue
            entry["available"] = True
            limit = window_end if q[i]==0 else ends[i]
            delivered = code == 0 and elapsed*UNIT < limit and elapsed<t+DUE
            if not entry["ages"]:
                entry["first"] = delivered
            entry["original"] |= delivered
            entry["ages"].append((post,any_event))
        out.extend(periods.values())
    p.check(next(answers,None) is None and digest.digest()==tape[:32])
    p.check(Counter(x["q"] for x in out)==Counter({0:678,1:879,2:521,3:295,4:155,5:66}))
    baseline = json.loads(source.with_suffix(".json").read_bytes())["onset"]
    for phase in range(6):
        group = [r for r in out if r["q"]==phase]
        ref = baseline[f"open/clock/all/{phase}"]
        p.check(sum(r["original"] for r in group)==ref["any" if phase==0 else "any_premature"])
    p.check(sum(r["first"] for r in out if not r["q"]) == baseline["open/clock/all/0"]["first"])
    return out


def evaluate(rows, issue):
    selected = [r for r in rows if issue(r)]
    p.check(len(selected)<=len(rows))
    by_state = Counter(r["q"] for r in selected)
    by_exit = Counter(r["prev"] for r in selected if not r["q"])
    profile = {}
    for key in PROFILES:
        matched = [r for r in selected if r["run"]==key]
        profile[key] = [sum(not r["q"] for r in matched),sum(bool(r["q"]) for r in matched)]
    active = len(selected)-by_state[0]
    return dict(detected=by_state[0],premature=active,by_active_phase=[by_state[q] for q in range(1,6)],
                by_prior=[by_exit[q] for q in range(1,6)],profile=profile)


def minimum(group):
    # 5% of active intervals, not a percent of samples or transitions.
    values = sorted((r["max"] for r in group),reverse=True)
    return max(0,values[len(values)//20]+1)


def frontier(rows, j):
    for r in rows:
        r["max"] = max((x[j] for x in r["ages"]),default=-1)
    active = [r for r in rows if r["q"]]
    groups = {
        "overall":[active],
        "per_phase":[[r for r in active if r["q"]==q] for q in range(1,6)],
        "per_phase_profile":[[r for r in active if r["q"]==q and r["run"]==p0]
                              for q in range(1,6) for p0 in PROFILES]}
    def score(d):
        return evaluate(rows, lambda r:r["max"]>=d)
    fixed = {str(ms):score(ms*MS) for ms in FIXED}
    best = {}
    for key,parts in groups.items():
        d = max(map(minimum,parts))
        p.check(all(20*sum(r["max"]>=d for r in g)<=len(g) for g in parts))
        p.check(d==0 or any(20*sum(r["max"]>=d-1 for r in g)>len(g) for g in parts))
        # Verify equivalence to the per-tick event rule for all intervals.
        p.check(all((r["max"]>=d)==any(s[j]>=d for s in r["ages"]) for r in rows))
        best[key] = dict(threshold_ns=d,**score(d))
    stops = [r for r in rows if r["q"]==0]
    required = (len(stops)*4+4)//5
    boundary = sorted((r["max"] for r in stops),reverse=True)[required-1]
    attaining = None
    if boundary >= 0:
        attaining = dict(threshold_ns=boundary,**score(boundary))
        p.check(attaining["detected"] >= required > score(boundary+1)["detected"])
    return dict(fixed_ms=fixed,maximum_by_risk=best,minimum_premature_at_80pct=attaining)


def main(root):
    raw = p.records(root,"r06")
    evidence = references(raw)
    del raw
    rows = p.corpus(root,"r06")
    report = dict(archive=p.x.p.ARCHIVES["r06"][1],reference=evidence,
                  input_sha256=p.sha(HERE/"inputs308.py"),pins_sha256=p.sha(HERE/"pins308.json"),
                  profiles=list(PROFILES),profile_counts=["detected","premature"],
                  phases=[1,2,3,4,5],modes={})
    for mode in p.MODES:
        samples = collect(rows,mode)
        totals = evaluate(samples, lambda r:True)
        doc = dict(population=totals,any_tick=evaluate(samples,lambda r:r["available"]),
                   baseline=evaluate(samples,lambda r:r["original"]),
                   baseline_first=sum(r["first"] for r in samples if r["q"]==0))
        for j,name in enumerate(KINDS):
            doc[name] = frontier(samples,j)
        report["modes"][mode] = doc
        print(mode, doc["baseline"]["detected"],doc["baseline"]["premature"],
              [(k,doc[k]["maximum_by_risk"]["overall"]["detected"]) for k in KINDS],
              flush=True)
    return report


if __name__=="__main__":
    result = main(Path(sys.argv[1]))
    target = HERE/"returns310a.json"
    payload = (json.dumps(result,sort_keys=True,indent=1)+"\n").encode("ascii")
    if sys.argv[2:]==["--write"]:
        target.write_bytes(payload)
    else:
        p.check(not sys.argv[2:] and target.read_bytes()==payload)
