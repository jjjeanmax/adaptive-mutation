"""Independently reconstruct the SQLite reference (not live times) and audit totals."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random


BASE = Path(__file__).resolve().parent
TRACES = ("111","123","223","112","122","222")
MODES = ("full","ranges","lost","one_error","shared_error")
JOBS = ("search","copy")


def verify(ok, reason):
    if not ok:
        raise ValueError(reason)


def recompute(seed):
    rng = Random(int(seed))
    blocks = [(str(rng.getrandbits(96)),rng.randrange(10**6,10**7),rng.randrange(10**7,10**8),
               rng.randrange(10**8,10**9)) for _ in range(24)]
    design=list(product(range(24),JOBS,range(6),range(2),MODES,range(2),range(2)))
    rng.shuffle(design)
    reference = []
    histories = Counter()
    for entry in design:
        i,job,which,swap,mode,busy,after=entry
        order=rng.randrange(2)
        doc,k,v,z=blocks[i]
        value=z if job=="search" else v
        seq=[TRACES[which],TRACES[(which+i)%6]]
        if swap:
            seq.reverse()
        histories[tuple(seq)]+=1
        obs=[]
        for name,history in zip(("case","root"),seq):
            delta=history[::2].count("2")-int(history[1]=="2")
            obs.append((name,list(map(int,history)),value,value+delta))
        copy=(z,None) if job=="search" else (None,v)
        final=(obs,(k+1,v+1),[copy] if after else [])
        reference.append((*entry,order,blocks[i],final,final))
    verify(len(histories)==36 and set(histories.values())=={320},"sibling balance")
    return hashlib.sha256(json.dumps(reference,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def partition(parent,parts):
    verify(sum((Counter(k) for k in parts),Counter())==Counter(parent),"inconsistent partition")
    verify(parent["n"]==parent["exact"]+parent["ambiguous"]+parent["excluded"] and
           0<=parent["strict"]<=parent["exact"],"invalid estimator score")


def necessary_pairs(n):
    """Best possible distinct pairs for two equally represented labels.

    With s separable pairs assume every answer on them is correct and timely.
    On unresolved pairs, each additional singleton consumes an error of the
    opposite class. The remaining pairs may be left ambiguous.
    """
    need=(4*n+4)//5
    for separated in range(n+1):
        extra=max(0,need-separated)
        if extra<=n//20 and 2*extra<=n-separated:
            return separated,extra,n-separated-2*extra


def audit(report):
    seal=json.loads((BASE/"seal374b.json").read_text("utf8"))
    verify(report["seal"]==seal and seal["blocks"]==11520,"seal")
    verify(recompute(seal["seed"])==seal["reference"],"receiver reference")
    verify(report["joint"]==dict.fromkeys(("00","01","10","11"),2880),"joint counts")
    verify(report["equal_prefixes"]==5760 and report["equal_answers"]<=5760,"comparisons")
    for rule,row in report["overall"].items():
        verify(row["n"]==11520,rule)
        partition(row,[report["mode"][m][rule] for m in MODES])
    for m in MODES:
        groups=[report["by_job"][f"{m}/{j}/{b}"] for j,b in product(JOBS,(0,1))]
        for name,prefix in (("ordered","effect_"),("ordered_phase","phase_")):
            parts=[row for g in groups for k,row in g.items() if k.startswith(prefix)]
            verify(len(parts)==8 and all(x["n"]==288 for x in parts),m)
            partition(report["mode"][m][name],parts)
        verify(sum(report["diagnostic"][m].values())==2304,m)
        for g in groups:
            for k,v in g.items():
                verify(v["n"]==v["exact"]+v["ambiguous"]+v["excluded"] and
                       0<=v["strict"]<=v["exact"],k)
    verify(necessary_pairs(288)==(217,14,43),"paired error budget")
    for busy,row in report["clocks"].items():
        verify(row["ahead_of_read"]==0 and row["n"]==5760 and
               row["strict"]<=min(row[k] for k in ("ms250","watch_next","control_next")),busy)
    for k,t in report["times_ns"].items():
        verify(t["n"]==5760 and t["minimum"]<=t["median"]<=t["p95"]<=t["maximum"],k)
    print("Rebuilt 11520 reference pairs, 36 sibling combinations and aggregate partitions.")
    print("Per job and regime, at least",necessary_pairs(288)[0],"of 288 pairs must separate.")


if __name__=="__main__":
    audit(json.loads((BASE/"results374b.json").read_text("utf8")))
