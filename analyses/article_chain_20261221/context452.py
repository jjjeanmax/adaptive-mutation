"""Paired worst-case limits with unknown attribution errors and nonrandom missingness."""
from collections import Counter
from fractions import Fraction
from itertools import product
from math import comb
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture451b import capture, seal_digest, load, require, MASKS


def observations():
    # Confirm the actual distribution of paired decisions and signature first.
    pins,blocks,_ = capture()
    seal = load("seal451b.json")
    require(len(pins)==seal["blocks"] and seal_digest(pins)==seal["observations"])
    joint = MASKS.index("joint")
    scores = Counter()
    affected = Counter()
    for (blob,_),pin in zip(blocks,pins[:-1],strict=True):
        data = json.loads(zlib.decompress(blob))
        require(seal_digest(data)==pin)
        group,source,_,_,twins = data
        if group!="test":
            continue
        affected[source] += int(bool(twins))
        for archived,local,changed in twins:
            require(archived==local)
            scores[str(archived[joint])+"/"+str(changed[joint])]+=1
    n = scores.total()
    bad = sum(v for a,v in scores.items() if not (int(a.split("/")[0])&1))
    alt = sum(v for a,v in scores.items() if not (int(a.split("/")[1])&4))
    ref = load("results451b.json")["metrics"]["test"]
    require([n,bad,0]==ref["repeated"]["joint"])
    require([n,0,bad]==ref["ordinary_copy"]["joint"])
    require([n,0,alt]==ref["denials_removed"]["joint"])
    require(n==602 and bad==558 and alt==597)
    return dict(n=n,q2=bad,unresolved=n-bad,initial_modified_masks=scores,records=affected)

def envelope(n,a,b,m0,m2,e0,e2):
    # Reserve action on each pair: a positions singleton q0, b singleton q2,
    # n-a-b retain both. e = delivered but wrong, excludes the true phase.
    require(0<=a and 0<=b and a+b<=n and 0<=m0<=n-e0 and 0<=m2<=n-e2)
    require(min(e0,e2)>=0)
    err = e0+e2
    p0 = [n-min(m0,n-a)-e0,e0+min(m0,b)]
    p2 = [n-min(m2,n-b)-e2,e2+min(m2,a)]
    # Three cuts for missingness, one for capacity of all positions.
    lost = min(n,err+min(m0,n-a)+min(m2,n-b))
    pair = [n-lost,min(n,err+min(b,m0)+min(a,m2))]
    return dict(q0=p0,q2=p2,pair=pair)


def brute(n):
    # Direct enumeration of joint observation patterns for all reserves.
    patterns = list(product(range(3),repeat=n))  # valid, missing, wrong
    tested = 0
    for a in range(n+1):
        for b in range(n+1-a):
            fallback = (0,)*a+(2,)*b+(1,)*(n-a-b)
            estimates = {}
            for s in patterns:
                for t in patterns:
                    k = s.count(1),t.count(1),s.count(2),t.count(2)
                    h = e = 0
                    for u,v,r in zip(s,t,fallback,strict=True):
                        h += (u==0 or u==1 and r==0) and (v==0 or v==1 and r==2)
                        e += u==2 or v==2 or u==1 and r==2 or v==1 and r==0
                    best,worst = estimates.get(k,(n,0))
                    estimates[k] = min(best,h),max(worst,e)
            for k,got in estimates.items():
                require(list(got)==envelope(n,a,b,*k)["pair"])
                tested += 1
    return tested


def passes(n,he):
    return he[0]*5>=4*n and he[1]*20<=n


def ratio(x):
    return dict(numerator=x.numerator,denominator=x.denominator,decimal=round(float(x),9))


def conditional(n,m,field):
    # On a delivered record, a wrong value of any field flips the estimate.
    # Marginal counts alone allow both nesting and disjoint events.
    delivered = n-m
    require(0<delivered and sum(field)<=delivered)
    correct = Fraction(1,1)
    for count in field:
        correct *= Fraction(delivered-count,delivered)
    return dict(missing=m,delivered=delivered,field_counts=field,
                low=max(field),high=sum(field),
                low_fraction=ratio(Fraction(max(field),delivered)),
                high_fraction=ratio(Fraction(sum(field),delivered)),
                independent_fraction=ratio(1-correct))


def calculate(obs):
    n,b = obs["n"],obs["q2"]
    require(n==602 and b==558)
    tests = []
    m0,m2,e0,e2 = 25,100,4,2
    for a in range(n+1):
        for q in range(n-a+1):
            h,e = envelope(n,a,q,m0,m2,e0,e2)["pair"]
            tests.append((h,e))
    require(len(tests)==(n+1)*(n+2)//2)
    safety = [h for h,e in tests if e<=n//20]
    timeliness = [e for h,e in tests if h*5>=n*4]
    require(not any(passes(n,he) for he in tests))
    target = envelope(n,0,b,m0,m2,e0,e2)
    # P(E>30) under fixed-size uniformly chosen, independent arms and
    # disjoint missing and wrong cases within each arm.
    require(e0+m0+e2==n//20+1)
    p = Fraction(comb(b,m0)*comb(n-m0-e0,e2),comb(n,m0)*comb(n,e2))
    expect = Fraction(m0*b,n)+e0
    expect += e2-expect*e2/n
    fields0 = conditional(n,16,[4,3,2,1])
    fields2 = conditional(n,109,[2,2,1,1])
    marginals = {k:envelope(n,0,b,16,109,fields0[k],fields2[k]) for k in ("low","high")}
    return dict(terms=dict(n=n,min_h=(4*n+4)//5,max_e=n//20),
                controls=obs,
                primary=dict(missing=[m0,m2],wrong=[e0,e2],joint=target,
                             audit= envelope(n,0,0,m0,m2,e0,e2),
                             uniform_expected_error=ratio(expect),
                             uniform_failure_probability=ratio(p),
                             rearranged= envelope(n,0,b,24,101,e0,e2)),
                reserves=dict(n=len(tests),safe=len(safety),max_safe_h=max(safety),
                              enough_h=len(timeliness),min_e_at_target=min(timeliness),both=0),
                fields=dict(q0=fields0,q2=fields2,extremes=marginals),
                exhaustive_check={str(x):brute(x) for x in range(1,5)})


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    doc = calculate(observations())
    path = HERE/"context452.json"
    if sys.argv[1]=="--collect":
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,indent=1,sort_keys=True)
            f.write("\n")
    require(doc==json.loads(path.read_text(encoding="utf-8")))
    print(doc["reserves"],doc["exhaustive_check"])
