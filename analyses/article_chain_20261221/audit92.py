"""Count outcomes from raw r06 and paired calls without estimator imports."""
from audit91 import (Counter, HORIZON, DUE, PROFILES, check, rows, read, anchors, runs,
                     Path, bisect_left, sys)

METHODS = ['transition','support','weighted']


def audit(mode,records):
    log = rows(mode,92,METHODS,records)
    counters = {m:{p:[Counter() for q in range(6)] for p in PROFILES} for m in METHODS}
    transitions = {m:Counter() for m in METHODS}
    for uid,(p,ts,qs) in records.items():
        for q,at,ontime,calls in anchors(log[uid],ts,qs):
            for m,call in zip(METHODS,calls,strict=True):
                cell = counters[m][p][q]
                cell['n'] += 1
                cell['timely'] += int(ontime and call==q)
                cell['excluded'] += int(call not in (q,6))
                cell['ambiguous'] += int(call==6)
                cell['false_routine'] += int(call==0 and q!=0)
                if at is not None:
                    use = counters[m][p][at]
                    use['use_n'] += 1
                    use['use_correct'] += int(call==at)
                    use['use_excluded'] += int(call not in (at,6))
        # Last eligible decision within each new interval. Never extend the
        # measurement beyond 24 s or skip short intervals.
        finish = 0
        latest = {}
        for i,(lag,*calls) in enumerate(log[uid]):
            t = 200000000+50000000*i
            finish = max(finish,t)+lag
            j = bisect_left(ts,t)-1
            if j>0 and finish<=ts[j]+DUE and finish<HORIZON and (j+1==len(ts) or finish<ts[j+1]):
                latest[j] = calls
        for j,q in enumerate(qs):
            if not j or ts[j]>=HORIZON:
                continue
            for m,c in zip(METHODS,latest.get(j,[None]*3),strict=True):
                transitions[m]['n'] += 1
                transitions[m]['latest'] += int(q==c)
                transitions[m]['return'] += int(q==0 and c==0)
    return counters,transitions


def summary(data):
    a,b = data
    out = {}
    for m in METHODS:
        c = Counter()
        for p in PROFILES:
            for v in a[m][p]:
                c.update(v)
                c['passed'] += int(v['timely']*5>=v['n']*4 and v['excluded']*20<=v['n'])
        out[m] = [c[k] for k in ('passed','timely','excluded','ambiguous','false_routine')]
        out[m] += [b[m]['latest'],b[m]['return']]
    return out


def verify(mode,data):
    tables,edges = data
    d = read(mode+'92_result')
    for m in METHODS:
        r = d['r06'][m]
        check(edges[m]['n']==2594 and edges[m]['latest']==r['transitions']['all']['latest']
              and edges[m]['return']==r['transitions']['back']['latest'])
        for p in PROFILES:
            v = d['profiles'][p][m]
            for q,row in enumerate(tables[m][p]):
                check(row['n']==v['cut']['denominators'][q])
                check(all(row[k]==v['cut'][k][q] for k in ('timely','excluded','ambiguous')))
                check(all(row['use_'+k]==v['at_use']['classes'][q][k] for k in ('n','excluded','correct')))
        check(summary(data)[m][0]==r['cut_passes'])
        check(summary(data)[m][4]==r['cut']['false_routine'])


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--preview']))
    records = runs(Path(root))
    for mode in ('clean','loss','delay','jitter','joint','burst'):
        data = audit(mode,records)
        print(mode,summary(data),flush=True)
        if not flags:
            verify(mode,data)
