"""Second count of the three preselected horizons using saved r06 replies only."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit91 import DUE, HORIZON, PROFILES, check, read, runs
from horizon94 import MODES

RULES = ('instant','later','survival')
FIELDS = ('n','hit','wrong','unknown','use_n','use_wrong','fixed','lost')


def table():
    return {m:[dict.fromkeys(FIELDS,0) for _ in range(6)] for m in RULES}


def count(cells,log,ts,qs):
    """Sweep truth independently at the opening (left limit) and delivery (inclusive)."""
    check(len(log)==477 and len(ts)==len(qs) and ts[0]<200_000_000)
    end = 0
    opened = received = 0
    # Carry every exchange cost forward, including rows not scored directly.
    for i,entry in enumerate(log):
        lag,base,model = entry[:3]
        check(type(lag) is int and lag>0)
        check(all(type(c) is int and 0<=c<=6 for c in (base,model)))
        cut = (4+i)*50_000_000
        end = max(end,cut)+lag
        if i%4==0:
            anchor = cut
            while opened+1<len(ts) and ts[opened+1]<anchor:
                opened += 1
            q = qs[opened]
            replies = [('instant',base)]
            if i==476:
                # The last delayed requests have no response or phase at use.
                replies.extend([('later',6),('survival',6)])
        elif i%4==3:
            replies = [('later',base),('survival',model)]
        else:
            continue
        while received+1<len(ts) and ts[received+1]<=end:
            received += 1
        # Compare *intervals*, not just labels. A change and return is still late.
        timely = end<HORIZON and end<=anchor+DUE and opened==received
        for method,code in replies:
            c = cells[method][q]
            hit = timely and code==q
            wrong = code not in (q,6)
            if method=='instant':
                original_hit,original_wrong = hit,wrong
            c['n'] += 1
            c['hit'] += hit
            c['wrong'] += wrong
            c['unknown'] += code==6
            c['fixed'] += original_wrong and hit
            c['lost'] += original_hit and not hit
            if end<HORIZON:
                actual = qs[received]
                use = cells[method][actual]
                use['use_n'] += 1
                use['use_wrong'] += code not in (actual,6)


def audit(mode,records):
    d = read(mode+'94_trace')
    check(d.get('mode',mode)==mode and len(d['runs'])==252)
    logs = dict(d['runs'][36:])
    check(set(logs)==set(records) and len(records)==216)
    out = {p:table() for p in PROFILES}
    for uid,(p,ts,qs) in records.items():
        count(out[p],logs[uid],ts,qs)
    return out


def verify(mode,tables,saved):
    totals = {m:dict.fromkeys(FIELDS,0) for m in RULES}
    for p in PROFILES:
        for m in RULES:
            expected = saved['profiles'][p][m]
            check(len(expected)==6)
            for q,row in enumerate(tables[p][m]):
                for key in FIELDS:
                    value = expected[q][key]
                    if type(value) is not int or row[key]!=value:
                        raise ValueError((mode,p,m,q,key,'recount',row[key],'saved',value))
                    totals[m][key] += row[key]
    check(all(c['n']==25920 for c in totals.values()))
    return totals


if __name__=='__main__':
    root, = sys.argv[1:]
    records = runs(Path(root))
    print(*FIELDS)
    for mode in MODES:
        sums = verify(mode,audit(mode,records),read(mode+'94_result'))
        for m in RULES:
            print(mode,m,'OK',*sums[m].values(),flush=True)
