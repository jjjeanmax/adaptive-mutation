"""Historical RIPE RIS snapshots, aggregate only. See PLAN381.md.

Selector is the historical incident and dates identified by the operator.
No paths or observer IDs on disk.
"""
from collections import Counter
import datetime as dt
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from urllib.request import urlopen
from urllib.error import URLError

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from phase_context_history381 import ContextHistory, Evidence, reduce_snapshot, SAME, NEW, UNKNOWN

BASE = "https://stat.ripe.net/data/bgp-state/data.json"
REFERENCE = "162.55.0.0/16"
TARGET = "162.55.80.0/24"
TRAIN = ("210000", "220000", "230000", "240000")
BEFORE = ("250000", "260000", "270000")
PAIRS = (("290000", "291200"), ("300000", "300800"))
CHECKPOINTS = ("282050", "282100", "290800", "290900", "292100", "300550", "300610")
LABELS = (NEW, SAME, UNKNOWN)


def check(valid, msg):
    if not valid:
        raise ValueError(msg)


def sha(s):
    return sha256(s.encode("utf8")).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False))


def read_state(tag):
    target = REFERENCE if tag in TRAIN + BEFORE else TARGET
    moment = dt.datetime.strptime("202608"+tag, "%Y%m%d%H%M").replace(tzinfo=dt.timezone.utc)
    named = moment.strftime("%Y-%m-%dT%H:%M")
    url = f"{BASE}?resource={target}&timestamp={named}"
    for i in range(3):
        try:
            with urlopen(url, timeout=25) as fp:
                doc = json.load(fp)
            break
        except (URLError, TimeoutError, ValueError):
            if i == 2:
                raise
            time.sleep(2**i)
    body = doc["data"]
    check(doc["status"] == "ok" and body["resource"] == target
          and body["timestamp"] == named+":00"
          and len(body["bgp_state"]) == body["nr_routes"], "wrong resource, time or size")
    paths = [(row["source_id"], row.get("path")) for row in body["bgp_state"]
             if row.get("target_prefix") == target]
    meta = dict(returned=body["nr_routes"], exact=len(paths),
                observers=len(reduce_snapshot(paths)), sha=digest(sorted(paths, key=repr)))
    return (int(moment.timestamp()), paths), meta


def fit(history, variant):
    if variant == "first_day":
        return ContextHistory([history[TRAIN[0]]])
    if variant == "full":
        return ContextHistory(history[t] for t in TRAIN)
    residue = int(variant)
    check(residue in range(8), "loss group")
    return ContextHistory((stamp, [(k,v) for k,v in rows if int(sha(k),16)%8 != residue])
                          for stamp,rows in (history[t] for t in TRAIN))


def counts(output, field):
    c = Counter(getattr(x,field) for x in output.values())
    return [c[tag] for tag in LABELS]


def paired(a,b,x,y):
    # All observations are kept in the union. Compare at identical points.
    shared = a.keys() & b.keys()
    equal = {k for k in shared if x[k] and y[k] and x[k][-1] == y[k][-1]}
    result = dict(union=len(a.keys() | b.keys()), both=len(shared), equal=len(equal))
    for f in Evidence._fields:
        ct = Counter((getattr(a[k], f), getattr(b[k], f)) for k in equal)
        result[f] = [[ct[i,j] for j in LABELS] for i in LABELS]
    return result


def estimate(data, variant):
    model = fit(data, variant)
    output = {}
    paths = {}
    result = {}
    for key in data:
        if key in TRAIN:
            continue
        output[key] = model.evaluate(*data[key])
        paths[key] = reduce_snapshot(data[key][1])
        result[key] = {f:counts(output[key], f) for f in Evidence._fields}
    cohort = [paired(output[a],output[b],paths[a],paths[b]) for a,b in PAIRS]
    full = set.intersection(*(set(output[t]) for pair in PAIRS for t in pair))
    same = {k for k in full if all(paths[t][k] for pair in PAIRS for t in pair)
            and len({paths[t][k][-1] for pair in PAIRS for t in pair}) == 1}
    changes = {f:sum(all((getattr(output[a][k],f),getattr(output[b][k],f)) == (NEW,SAME)
                         for a,b in PAIRS) for k in same) for f in Evidence._fields}
    return dict(pairs=cohort, cases=result, common=len(full), common_equal=len(same),
                both_changes=changes, seal=digest(output))


def capture():
    data, hashes = {}, {}
    for tag in TRAIN + BEFORE + sum(PAIRS, ()) + CHECKPOINTS:
        data[tag], hashes[tag] = read_state(tag)
        print(tag, hashes[tag]["observers"], flush=True)
    return dict(metadata=hashes, order=LABELS,
                variants={v:estimate(data,v) for v in ("full","first_day",*map(str,range(8)))})


if __name__ == "__main__":
    path = HERE / "results381.json"
    if sys.argv[1:] == ["--capture"]:
        check(not path.exists(), "preserve first aggregate")
        batch = capture()
        with path.open("x", encoding="utf8", newline="\n") as f:
            json.dump(batch, f, sort_keys=True, indent=1)
            f.write("\n")
    else:
        check(sys.argv[1:] == ["--verify"], "require --verify or --capture")
        check(digest(capture()) == digest(json.loads(path.read_bytes())), "changed aggregates")
