"""Independent offline count for R06 on sealed 307 traces.

Reconstruct the wire independently and require its SHA-256. No learned model,
trainer, capture or 307 scoring module is imported. Truth is joined only to
completed forecasts; both method choices were precomputed by the sender.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import ownership108 as ref

MS = 10**6
SEC = 10**9
TICK = 50*MS
DUE = 250*MS
LEAD = 10*MS
MODES = ("clean", "loss", "burst", "both")
METHODS = ("baseline", "history", "admission")
FIELDS = ("n", "ok", "wrong", "unknown")
TAPE = struct.Struct("<Q8B8H")


def check(ok, where):
    if not ok:
        raise ValueError(where)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def wire(r, seq, mode, shift, client, digest):
    check(r["observation_end_s"] == 24, "horizon")
    frames = {k:[seq, k*TICK, [], [[],[]]] for k in range(4,481)}
    svc, obj, slot = {}, {}, {}
    for i, e in enumerate(sorted(r["events"], key=lambda e:e["received_s"])):
        if e["source"] != "http":
            continue
        if mode == "loss" and not (i+1)%10:
            continue
        if mode in ("burst","both") and (i+shift)%50 < 5:
            continue
        t = round(e["received_s"]*SEC)
        at = max(4, t//TICK+1)
        if at not in frames:
            continue
        server, resource = e["target"], (e["target"],e["path"])
        if server not in svc:
            svc[server] = len(svc)
        if resource not in obj:
            obj[resource] = len(obj)
        verb = {"GET":0, "POST":1}.get(e["method"],2)
        frames[at][2].append([t,e["status"],verb,obj[resource],svc[server],round(e["latency_ms"]*MS)])
    for i, c in enumerate(sorted(r["clients"], key=lambda c:c["time_s"])):
        if mode == "both" and i%10 == (-client)%10:
            continue
        t = round(c["time_s"]*SEC)
        at = max(4, (t+10*MS)//TICK+1)
        if at not in frames:
            continue
        actor = c["actor"]
        if actor not in slot:
            slot[actor] = len(slot)
        frames[at][3][slot[actor]].append([t,c["status"]])
    for frame in frames.values():
        digest.update((json.dumps(frame, separators=(",",":"))+"\n").encode("ascii"))
    return slot


def series(tape, info):
    finish, clock, steps = 0, [], []
    for k in range(4,481):
        cut = k*TICK
        lag, *codes = next(tape)
        check(lag > 0 and all(q in range(7) for q in codes[:8]), "trace")
        check(all(0 <= p <= 10000 and (q == 6 or p >= 8564)
                  for q,p in zip(codes[:8],codes[8:],strict=True)), "confidence")
        info["queued"] += int(finish > cut)
        finish = max(finish,cut)+lag
        clock.append(finish)
        steps.append((cut,codes[:8]))
        info["cuts"] += 1
        info["overdue"] += int(finish >= cut+DUE)
        info["peak_ns"] = max(info["peak_ns"],lag)
    return clock, steps


def calls(r):
    direct = ref.direct(r)
    ownership = ref.compatibility(direct,r["clients"])
    returns = {role:sorted((e["time_s"],e["latency_ms"],e["status"]) for e in r["clients"]
                           if e["actor"] == role) for role in ref.ACTORS}
    stamps = [s["time_s"] for s in r["truth"]]
    boundaries = [Decimal(str(x))*SEC for x in stamps]
    check(stamps == sorted(set(stamps)), "phase order")
    counts, seen, out, info = Counter(), set(), [], Counter()
    for i,e in sorted(direct.items(), key=lambda p:p[1]["received_s"]):
        at = e["received_s"]
        if at >= 24:
            continue
        info["direct"] += 1
        role = ownership[i][0]
        if role not in returns:
            info["unresolved"] += 1
            continue
        info["known"] += 1
        j = bisect_right(stamps,at)-1
        check(j >= 0 and e["method"] in ("GET","POST"), "call")
        k = bisect_right(returns[role],(at,float("inf")))
        done, latency, code = returns[role][k]
        check(code == e["status"] and done > at and (role,k) not in seen, "completion")
        seen.add((role,k))
        start = round(Decimal(str(done))*SEC - Decimal(str(latency))*MS)
        q = r["truth"][j]["state"] if role == "agent" else 0
        at_start = bisect_right(boundaries,start)-1
        if role == "agent":
            info["different_at_start"] += int(at_start < 0 or r["truth"][at_start]["state"] != q)
        info["start_after_http"] += int(start >= Decimal(str(at))*SEC)
        counts[role,j] += 1
        out.append((role,q,int(e["method"] == "POST"),start,counts[role,j] == 1))
    return out, info


def add(table, key, q, code):
    row = table[key]
    row[0] += 1
    row[3 if code == 6 else 1 if code == q else 2] += 1


def replay(rows, labels, mode, sealed):
    file = HERE/f"r06_{mode}307.z"
    check(sha(file) == sealed[file.name], "trace SHA-256")
    binary = file.read_bytes()
    body = zlib.decompressobj()
    raw = body.decompress(binary[32:])+body.flush()
    check(body.eof and not body.unused_data and len(raw)==216*477*TAPE.size, "wire format")
    tape = TAPE.iter_unpack(raw)
    digest = sha256()
    r1, r2 = Random(90110), Random(30601)
    cells, tallies, onset, q5 = (defaultdict(lambda:[0]*4) for _ in range(4))
    info = Counter()
    for seq,(r,(events,details)) in enumerate(zip(rows,labels,strict=True)):
        info.update(details)
        slots = wire(r,seq,mode,r1.randrange(50),r2.randrange(10),digest)
        clock, answers = series(tape,info)
        profile = r["profile"]
        for role, q, post, start, first in events:
            j = bisect_left(clock,start-LEAD)-1
            if j < 0 or answers[j][0]+DUE <= start:
                info["early" if j < 0 else "expired"] += 1
                choices = (6,6,6)
            else:
                slot = slots[role]
                vec = answers[j][1]
                choices = (vec[slot],vec[2+slot],vec[4+2*slot+post])
            for rule, code in zip(METHODS,choices,strict=True):
                add(cells, f"{rule}/{profile}/{q}", q, code)
                add(tallies,rule,q,code)
                if role == "agent" and first:
                    add(onset,f"{rule}/{q}",q,code)
                if q == 5:
                    stage = "first" if first else "later"
                    add(q5,f"{rule}/{profile}/{stage}",q,code)
                    add(q5,f"{rule}/all/{stage}",q,code)
    check(next(tape,None) is None and digest.digest() == binary[:32], "input SHA-256")
    check(info["known"] == 168686 and info["unresolved"] == 1950 and len(cells)==54, "counts")
    passed = Counter()
    for key, (n, hit, wrong, unknown) in cells.items():
        check(n == hit+wrong+unknown and n > 0, key)
        passed[key.split("/")[0]] += int(5*hit >= 4*n and 20*wrong <= n)
    for rule in METHODS:
        check(onset[rule+"/5"][0] == 66 and q5[rule+"/all/later"][0] == 1165, "intervals")
    return dict(info=info, wire=digest.hexdigest(), cells=cells, passed=passed, totals=tallies,
                first_identified_agent=onset, q5=q5)


def compare(mode, data):
    source = HERE/f"r06_{mode}307.json"
    origin = json.loads(source.read_bytes())
    def match(section, key, row):
        counts = origin[section][key]
        check(row == [counts.get(k,0) for k in FIELDS], (mode,section,key,row,counts))
    for section in ("cells", "totals"):
        for key,row in data[section].items():
            match(section,key,row)
    for key,row in data["q5"].items():
        rule,profile,stage = key.split("/")
        group = "5" if profile == "all" else "q5/"+profile
        match("stages",f"{rule}/{group}/{stage}",row)
    for key,row in data["first_identified_agent"].items():
        if not key.endswith("/0"):
            match("stages",key+"/first",row)
    for rule in METHODS:
        check(data["passed"][rule] == origin["passed"].get(rule,0), (mode,rule))
    info = data["info"]
    for name in ("queued","overdue","peak_ns","cuts","direct","known","unresolved","start_after_http"):
        check(info[name] == origin["info"].get(name,0), (mode,name,info[name]))
    check(info["early"]+info["expired"] == origin["info"]["no_snapshot"], "no snapshot")
    check(info["different_at_start"] == origin["info"].get("changed_target",0), "reference start")
    data["scores_sha256"] = sha(source)


def main(root):
    pins = HERE/"pins307.json"
    frozen = json.loads(pins.read_bytes())
    for name,value in frozen.items():
        path = HERE/name
        if not path.exists():
            path = HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"/name
        check(sha(path)==value,name)
    rows = ref.runs(root,"r06")
    gold = [calls(r) for r in rows]
    results = {}
    for mode in MODES:
        result = replay(rows,gold,mode,frozen)
        compare(mode,result)
        results[mode] = result
        print(mode,result["passed"],result["totals"]["admission"],
              result["q5"]["admission/all/first"], flush=True)
    return dict(pins_sha256=sha(pins),archive=ref.ARCHIVES["r06"][1],fields=FIELDS,
                modes=results)


if __name__ == "__main__":
    result = main(Path(sys.argv[1]))
    text = (json.dumps(result,sort_keys=True,indent=1)+"\n").encode("ascii")
    output = HERE/"audit307.json"
    if sys.argv[2:] == ["--write"]:
        with output.open("xb") as f:
            f.write(text)
    else:
        check(not sys.argv[2:] and output.read_bytes() == text,"audit mismatch")
