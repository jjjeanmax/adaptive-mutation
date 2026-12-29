"""Rescore captured source controls. Includes a post-hoc ceiling for extra goals."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import verify323b as audit

PINS = {
    "design":"1a786717fdf50cc781dcbe17f343f71a84c4f52f6485991756b4d2a35a996a92",
    "records":"3c70bf1b0ac01841b883efbf6d193b70c79f0222bc76f5c30b98a387d7b87ca7",
    "outcomes":"d5a2d7666a88865f52f69b8e788877106c6d6fba8c9e56e605781cbb75cb52b4"
}
OUT = HERE/"scores323b.json"


def check(ok):
    if not ok:
        raise ValueError("integrity or coverage")


def data():
    source = {}
    for stem,pin in PINS.items():
        doc = (HERE/(stem+"323b.json")).read_bytes().replace(b"\r\n",b"\n")
        check(sha256(doc).hexdigest()==pin)
        source[stem] = json.loads(doc)
    return audit.check_tables(source["design"],audit.indexed(source["records"]),
                               audit.indexed(source["outcomes"]))


def summarize():
    table = data()
    groups = defaultdict(Counter)
    stamps = defaultdict(list)
    indistinguishable = defaultdict(Counter)
    pairs = Counter()
    for (v,f,c,p,s),row in table.items():
        base = table[v,f,c,0,s]
        q = row["phase"]
        change = audit.effects(row,base)
        change.update(prevented=change["targets"]-change["received"],
                      packets=len(row["body"]),unchanged=base["body"]==row["body"])
        for name in (f"policy/{p}",f"case/{p}/{c}",f"version/{p}/{v}",f"label/{p}/{q}"):
            groups[name].update(change)
        for t,clock in enumerate(("dispatch","start")):
            before = base["receipt"]-base["origin"][t]
            after = row["receipt"]-row["origin"][t]
            stamps[f"{p}/{clock}/delivery"].append(after)
            stamps[f"{p}/{clock}/difference"].append(after-before)
            if p in audit.MONITORED:
                result = audit.clocks(row,base,t)
                result.update(prevented_in_time=change["prevented"] and result["paired_send"])
                for key in ("all",str(q)):
                    groups[f"time/{p}/{clock}/{key}"].update(result)
        if p==1:
            alt = table[v,f,c,2,s]
            pairs.update(n=1,same_gate=row["action"]==alt["action"],
                         same_document=row["body"]==alt["body"],same_numbers=row["values"]==alt["values"])
        if p==0:
            # Grant knowledge of every valid observed input including requests
            # with a missing claim. No times, case number, or policy-dependent result.
            observed = table[v,f,c,1,s]
            key = (v,f,s,observed["evidence"],observed["mask"])
            indistinguishable[key][q]+=1
    ceiling = sum(max(counts.values()) for counts in indistinguishable.values())
    check(sum(sum(x.values()) for x in indistinguishable.values())==960)
    stats = {k:dict(n=len(x),median=median(x),p95=sorted(x)[(95*len(x)-1)//100],
                    positive=sum(t>0 for t in x)) for k,x in stamps.items()}
    for p in range(5):
        h = groups[f"policy/{p}"]
        check(h["n"]==960 and h["targets"]==400 and h["received_one"]==h["saved_one"]==0)
        if p in audit.MONITORED:
            for q in (0,3,5):
                m = groups[f"time/{p}/start/{q}"]
                check(m["correct"]+m["unknown"]+m["excluded"]==m["n"])
    return dict(pins=PINS,groups=groups,times_ns=stats,pairs=pairs,
                diagnostic=dict(classes=len(indistinguishable),max_hits=ceiling,
                                patterns=Counter(str(sorted(x.items())) for x in indistinguishable.values())))


if __name__=="__main__":
    result = summarize()
    text = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if sys.argv[1:]==["--write"]:
        with OUT.open("x",encoding="utf-8",newline="\n") as f:
            f.write(text)
    else:
        check(len(sys.argv)==1 and OUT.read_text(encoding="utf-8")==text)
    print(sha256(text.encode()).hexdigest(),result["pairs"],result["diagnostic"])
