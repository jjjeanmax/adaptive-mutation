"""External alert categories only. No raw fields or per-event labels on disk."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
URL = ("https://raw.githubusercontent.com/Dxsssu/SecAlertBench/"
       "42a84889fda912ca432c994924a1ccd4b9df6274/"
       "0x02.%20Processed%20SecAlertBench%20Dataset/secalertbench.json")
BLOB = "84caff4f558f74dbe7e3b8b383543c041d9426e5"
FIELDS = ("proto","method","dport","rsp_status","attack_type","rule_name")
FEATURES = dict(prior=(), M=(0,1,2), R=(0,1,2,3), no_method=(0,2,3),
                no_port=(0,1,3), no_method_port=(0,3))
LABELS = {"Attack":1,"Non-Attack":0}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=True,allow_nan=False,
                                    separators=(",",":"),sort_keys=True).encode()).hexdigest()


def normalize(value):
    check(value is None or type(value) in (str,int,float,bool), "non-scalar field")
    return "" if value is None else str(value).strip().casefold()


def fetch():
    with urlopen(URL,timeout=60) as r:
        raw = r.read(30_000_001)
    check(len(raw)<=30_000_000 and hashlib.sha1(
        ("blob %d\0"%len(raw)).encode()+raw).hexdigest()==BLOB, "wrong upstream object")
    records = json.loads(raw)
    check(type(records) is list and len(records)==8322, "record count")
    rows, labels = [], []
    missing = Counter()
    for rec in records:
        check(type(rec) is dict and rec.get("Label") in LABELS, "unexpected format")
        missing.update(f for f in FIELDS if f not in rec)
        rows.append(tuple(normalize(rec.get(f)) for f in FIELDS))
        labels.append(LABELS[rec["Label"]])
    check(sum(labels)==2496,"label count")
    details = dict(source=BLOB,sha256=hashlib.sha256(raw).hexdigest(),absent_keys=missing,
                   empty={f:sum(r[j]=="" for r in rows) for j,f in enumerate(FIELDS)},
                   distinct={f:len({r[j] for r in rows}) for j,f in enumerate(FIELDS)})
    return rows,labels,details


def key(row,cols):
    return tuple(row[i] for i in cols)


def crossfit(rows,labels):
    # A test type excludes the union of ALL its rules, including other types.
    all_stats = Counter()
    by_rule = defaultdict(Counter)
    typed = defaultdict(list)
    for i,(r,y) in enumerate(zip(rows,labels,strict=True)):
        typed[r[4]].append(i)
        for cols in FEATURES.values():
            k = (cols,key(r,cols),y)
            all_stats[k] += 1
            by_rule[r[5]][k] += 1
    predictions = [None]*len(rows)
    sizes = []
    for ids in typed.values():
        excluded = {rows[i][5] for i in ids}
        held = Counter()
        for rule in excluded:
            held.update(by_rule[rule])
        def sufficient(cols,features,y):
            k = (cols,features,y)
            return all_stats[k]-held[k]
        yes = sufficient((),(),1)
        size = yes+sufficient((),(),0)
        sizes.append((len(ids),len(rows)-len(ids)-size,size))
        for i in ids:
            p = {"prior":(yes+1,size+2)}
            for name,cols in FEATURES.items():
                if not cols:
                    continue
                x = key(rows[i],cols)
                a = sufficient(cols,x,1)
                n = a+sufficient(cols,x,0)
                p[name] = (a*(size+2)+10*(yes+1), (n+10)*(size+2))
            predictions[i] = p
    check(all(predictions) and sum(x[0] for x in sizes)==len(rows),"coverage")
    return predictions,sorted(sizes)


def collect():
    x,y,meta = fetch()
    pred,sizes = crossfit(x,y)
    return x,y,meta,pred,sizes


def git(*args):
    return subprocess.check_output(["git",*args],cwd=HERE).strip()


def stamp(data,program):
    x,y,meta,pred,sizes = data
    return dict(program=program, source=meta["source"], archive=meta["sha256"],
                observations=digest(x), predictions=digest(pred), labels=digest(y),
                split=digest(sizes), rows=len(x),groups=len(sizes))


if __name__=="__main__":
    check(len(sys.argv)==1,"no arguments")
    print(json.dumps(stamp(collect(),git("rev-parse","HEAD").decode())))
