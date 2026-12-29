"""Reconstruct five published outputs from historical head codes and archive times.

No learner or scoring module is imported. Raw current/interval codes are available
in trace 95, not in 305. Compare their observable projections, not latent logits.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import iter_unpack
import sys
import tarfile
from zlib import decompress

HERE = Path(__file__).resolve().parent
ARCH = "article2_final_20261101T182938Z.tar.gz"
HASH = "3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9"
RULES = ["issued", "drop", "current", "agree", "fresh"]
FIELDS = "n hit wrong unknown gained lost new_error fixed".split()
END = 24_000_000_000
TICK = 50_000_000
U = (6,)*5


def check(ok, where):
    if not ok:
        raise ValueError(where)


def archive(root):
    filename = root/ARCH
    check(sha256(filename.read_bytes()).hexdigest() == HASH, "archive")
    runs = {}
    with tarfile.open(filename) as reader:
        for member in reader:
            if member.isfile() and "/runs/" in member.name and member.name.endswith(".json"):
                item = json.load(reader.extractfile(member))
                times, states = [], []
                for event in item["truth"]:
                    if not states or states[-1] != event["state"]:
                        times.append(Decimal(str(event["time_s"]))*10**9)
                        states.append(event["state"])
                uid = item["run_id"]
                check(uid not in runs and times == sorted(set(times)) and times[0] < 4*TICK, uid)
                events = sorted(((e["received_s"], e["occurred_s"]) for e in item["events"]),
                                key=lambda x:x[0])
                runs[uid] = (item["profile"], times, states, events)
    check(len(runs) == 216, "population")
    return runs


def projected(mode, rng, events, old):
    # For each cut, only the maximum occurrence time in its new batch matters.
    offset = rng.randrange(50) if mode == "burst" else 0
    cuts = [i/20 for i in range(4,481)]
    latest = [-1.]*478
    for i, (recv, origin) in enumerate(events):
        if (mode == "loss" and i%10 == 9) or (mode == "burst" and (i+offset)%50 < 5):
            continue
        j = bisect_right(cuts, recv)
        latest[j] = max(latest[j], origin)
    current = [r[1] for r in old]
    consensus = [r[1] if r[1] == r[3] else 6 for r in old]
    for first in range(0,477,4):
        ready = first + int(consensus[first] == 6)
        for k in range(first,min(first+4,477)):
            if k < ready:
                yield U
                continue
            given = current[ready]
            updates = [j for j in range(ready+1,k+1) if latest[j] >= 0]
            qualifying = [j for j in updates if latest[j] >= cuts[ready]]
            yield (given, 6 if updates else given,
                   current[updates[-1]] if updates else given,
                   consensus[updates[-1]] if updates else given,
                   consensus[qualifying[-1]] if qualifying else given)


def tally(hist, phase, j):
    result = [0]*8
    for codes, n in hist.items():
        base, here = codes[0], codes[j]
        right, before = here == phase, base == phase
        wrong, prior = here not in (phase,6), base not in (phase,6)
        for i, cond in enumerate((True, right, wrong, here == 6, right and not before,
                                  before and not right, wrong and not prior, prior and not wrong)):
            if cond:
                result[i] += n
    return result


def audit(mode, truth, seal, scored):
    path = HERE/("trace305_"+mode+".z")
    raw = path.read_bytes()
    check(seal["rules"] == RULES and seal["traces"][path.name] == sha256(raw).hexdigest(), mode)
    data = iter_unpack("<Q5B", decompress(raw))
    old_raw = (HERE/(mode+"95_trace.json")).read_bytes()
    old = json.loads(old_raw)
    check(old["mode"] == mode and old["methods"] == ["recurrence","joint50","onset"]
          and [k for k,_ in old["runs"][36:]] == sorted(truth), mode)
    masks = Random(90110)
    hist = defaultdict(Counter)
    counts = Counter()
    differences = Counter()
    for uid, log in old["runs"][36:]:
        profile, times, states, observations = truth[uid]
        check(len(log) == 477, uid)
        lag_sum = 0
        for i, pred in enumerate(projected(mode,masks,observations,log)):
            lag, *codes = next(data)
            check(lag > 0 and all(0 <= v <= 6 for v in codes), uid)
            for name, a, b in zip(RULES,pred,codes,strict=True):
                if a != b:
                    differences[name] += 1
            counts["observations"] += 1
            counts["max_lag_ns"] = max(lag,counts["max_lag_ns"])
            # Lindley recurrence in lag relative to each 50 ms tick.
            lag_sum = max(0,lag_sum-TICK)+lag
            use = (4+i)*TICK+lag_sum
            ask = (1+i//4)*4*TICK
            expired = use-ask >= 5*TICK
            counts["expired"] += expired
            options = U if expired else tuple(codes)
            req = bisect_left(times,ask)-1
            when = bisect_right(times,use)-1
            changed = req != when
            hist["request",states[req]][U if changed or use >= END else options] += 1
            if use >= END:
                counts["after_end"] += 1
                continue
            for group in ("use",profile,"changed" if changed else "stable","offset"+str(i%4*50)):
                hist[group,states[when]][options] += 1
    check(next(data,None) is None and counts == Counter(scored["info"]), mode+" timing")
    expected = {(r["group"],r["phase"],r["rule"]):[r[k] for k in FIELDS] for r in scored["rows"]}
    totals = {}
    for (group, phase), table in hist.items():
        for i, rule in enumerate(RULES):
            row = tally(table,phase,i)
            key = group,phase,rule
            check(expected.pop(key) == row,key)
            dest = totals.setdefault(group,{}).setdefault(rule,[0]*8)
            for j,n in enumerate(row):
                dest[j] += n
    check(not expected and len(scored["rows"]) == len(hist)*5, "incomplete table")
    return dict(info=counts, prior_sha256=sha256(old_raw).hexdigest(),
                rows_checked=len(hist)*5, differing_output_codes=dict(differences), totals=totals)


if __name__ == "__main__":
    records = archive(Path(sys.argv[1]))
    sealed = json.loads((HERE/"forecasts305.json").read_bytes())
    scores = (HERE/"scores305.json").read_bytes()
    results = json.loads(scores)
    summary = dict(archive_sha256=HASH, scores_sha256=sha256(scores).hexdigest(),
                   traces=sealed["traces"], fields=FIELDS, checks={})
    for channel in ("clean","loss","burst"):
        result = audit(channel, records, sealed, results[channel])
        summary["checks"][channel] = result
        print(channel, result["differing_output_codes"], result["rows_checked"], flush=True)
    check(not any(r["differing_output_codes"] for r in summary["checks"].values()), "trace mismatch")
    target = HERE/"audit305.json"
    output = json.dumps(summary,indent=1,sort_keys=True)+"\n"
    if "--write" in sys.argv[2:]:
        target.write_text(output,encoding="utf-8",newline="\n")
    else:
        check(target.read_text("utf-8") == output, "audit differs")
