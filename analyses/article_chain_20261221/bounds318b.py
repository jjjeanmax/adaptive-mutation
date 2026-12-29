"""Audit matched transfers and per-condition error budgets without fitting."""
import base64
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import zlib

ROOT = Path(__file__).resolve().parent


def need(test):
    if not test:
        raise ValueError("unmatched evidence")


def unpack(name):
    raw = (ROOT/name).read_bytes()
    need(sha256(raw).hexdigest()==json.loads((ROOT/"scores318b.json").read_text("utf8"))["sha256"][name])
    return json.loads(zlib.decompress(base64.b64decode(raw)))


def proof(n, rows):
    # The key includes the actual persisted payload digests, in addition to
    # every feature used by the estimator except ephemeral scope identifiers.
    # We even allow the oracle to see the recipient's final output here.
    cases = ("regular","error","authorized")
    overlap = defaultdict(dict)
    for row in rows:
        s,v,c,size,b,p,col,share,allow,*rest = row
        if size!=n or c not in cases:
            continue
        key = b,p,col,share,allow,*rest[-2:]
        need(c not in overlap[key])
        kind = (3,5)[col]
        overlap[key][c] = (kind if share and (c=="authorized" or
                                      (c=="regular" and not allow)) else 0)
    need(len(overlap)==288 and all(set(g)==set(cases) for g in overlap.values()))
    ambiguous = [g for g in overlap.values() if len(set(g.values()))>1]
    need(len(ambiguous)==144)
    regular = Counter(g["regular"] for g in overlap.values())
    error = Counter(g["error"] for g in overlap.values())
    allowed = Counter(g["authorized"] for g in overlap.values())
    # Every singleton issued on an affected regular q3/q5 record is
    # a q0 exclusion for the same key in the error condition.
    bad = [g for g in overlap.values() if g["regular"]!=0]
    need(all(g["error"]==0 and g["regular"]==g["authorized"] for g in bad))
    need(all(g["error"]==0 for g in ambiguous))
    targets = {c:{q:(4*counts[q]+4)//5 for q in (3,5)}
               for c,counts in [("regular",regular),("authorized",allowed)]}
    budget = error[0]//20
    # Feasible maximum of the smaller timely singleton count for the two
    # regular classes, granting oracle timing and a choice per document.
    best = max(min(i,j) for i in range(regular[3]+1) for j in range(regular[5]+1) if i+j<=budget)
    need(best==7 and targets["regular"]=={3:29,5:29})
    # Coarsening further, to the estimator's actual semantic key, each
    # singleton costs 12 errors, so at most one class can gain any.
    return dict(rows_per_case=len(overlap), ambiguous=len(ambiguous),
                affected_regular=len(bad), normal=regular, error=error, authorized=allowed,
                minimum_correct=targets, budget=budget, max_min_correct=best,
                required_disambiguated={c:sum(t.values())-budget for c,t in targets.items()})


def pairs(rows, forecasts):
    table = {(s,v):t for s,v,*t in forecasts}
    result = {}
    groups = defaultdict(dict)
    for row in rows:
        s,v,c,n,b,p,col,share,allow,pre0,start0,use0,end0,main,extra = row
        if c!="regular" or allow:
            continue
        pre,start,use,end,sent,got,reg,masks,flag = table[s,v]
        need(bool(extra)==share and flag==int(share) and (not share or main==extra))
        role = (3,5)[col] if share else 0
        correct = masks[2]==1<<role
        timely = correct and sent<got<=reg<min(start+250000000,use)
        strict = timely and reg-start<use0-start0
        whole = strict and reg-pre<min(250000000,use0-pre0)
        groups[n,b,p,col,main][share] = (correct,timely,strict,whole)
    for n in (40,2000):
        pairs = [g for key,g in groups.items() if key[0]==n]
        need(len(pairs)==72 and all(len(g)==2 for g in pairs))
        result[n] = [sum(a[i] and b[i] for a,b in (g.values() for g in pairs)) for i in range(4)]
    return result


if __name__=="__main__":
    rows = unpack("outcomes318b.zb64")["rows"]
    reports = unpack("records318b.zb64")["rows"]
    print(json.dumps({n:proof(n,rows) for n in (40,2000)}, sort_keys=True))
    print("Both sides, correct, timely, strict, whole:",pairs(rows,reports))
