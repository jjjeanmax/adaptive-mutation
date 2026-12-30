"""Independently reconstruct the unclocked 373B receipts and audit reported totals."""
from collections import Counter
import json
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def verify():
    res = json.loads((HERE/"results373b.json").read_text("utf8"))
    seal = json.loads((HERE/"seal373b.json").read_text("utf8"))
    check(seal == res["seal"] and seal["blocks"] == 2304 and res["paired_equal"] == 864)
    rng = Random(int(seal["seed"]))
    blocks = []
    for _ in range(24):
        n = rng.randint(8,24)
        l = rng.randint(1,n-5)
        h = rng.randint(l+2,n-2)
        blocks.append([n,l,h,rng.randint(h+1,n-1)])
    cases = ("inside","edge","error","second","withdraw","cancel","late_error","late_second")
    modes = ("totals","side_cell","all_cells")
    arms = ("control","observe","enforce")
    order = list(product(range(24), ("links","body"), (0,128), modes, cases))
    rng.shuffle(order)
    expected = []
    for i,kind,k,mode,case in order:
        index = cases.index(case)
        n,l,h,v = blocks[i]
        def make(num):
            a = set(range(num)) | set(range(n,2*n-num))
            return [(p//n,p,int(p not in a)) for p in range(2*n)]
        first = make([l+1,h,v,v,v,v,h,h][index])
        outcomes = {}
        for arm in arms:
            cancel = index in (4,5) or (index in (2,3) and mode!="totals" and arm=="enforce")
            last = [] if cancel else make(v) if index>=6 else first
            use = None
            if last and index in (3,7):
                use = (kind, [(j,j+1) for j in range(h)] if kind=="links" else
                       [(j,) for j in range(h+1)])
            outcomes[arm] = first,last,use
        expected.append([i,blocks[i],kind,k,mode,case,rng.sample(arms,3),outcomes])
    check(sha256(json.dumps(expected,sort_keys=True,separators=(",",":")).encode()
                 ).hexdigest()==seal["reference"],"receiver reconstruction")
    counts = res["counts"]
    def partition(target,children):
        reconstructed = Counter()
        for k in children:
            reconstructed.update(counts[k])
        check(dict(reconstructed)==counts[target],target)
    partition("all",modes)
    partition("all",cases)
    for m in modes:
        for keys in (cases,("q0","q3","q5"),("0","128")):
            partition(m,[m+"/"+k for k in keys])
        for w in ("0","128"):
            partition(m+"/"+w,[m+"/"+w+"/"+q for q in ("q0","q3","q5")])
        r = counts[m]
        check(r["cut_wrong"]==384 and r["base_over"]==384 and r["goal_before"]==192)
        check(r["goal_after"]==(192 if m=="totals" else 96))
        check(r["ordinary_kept"]==(384 if m=="totals" else 288))
        check(r["good_after"]==r["good_before"]==192)
        check(r["total_only_flags"]==0 and r["total_only_misses"]==384)
    for key,r in counts.items():
        check(r["phase_exact"]+r["unknown"]+r["phase_excluded"]==r["n"]==r["budget"],key)
        check(r["phase_strict"]<=r["strict_answer"]<=r["strict"]<=r["n"],key)
        check(r["final_true_flag"]+r["unpredicted"]==r["base_over"],key)
        check(r["retained"]==r["good_after"]+r["final_over"],key)
        check(r["found"]+r["false"]==r["final_true_flag"]+r["unneeded"],key)
    for item in res["timing"].values():
        check(item["n"]==384 and 0<item["med"]<=item["p95"]<=item["maximum"])
    print("2304 receiver triples and partitions verified")


if __name__=="__main__":
    verify()
