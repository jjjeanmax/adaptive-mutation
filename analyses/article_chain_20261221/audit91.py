"""Second count from archived truth and saved calls. No imports from the predictors."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
from pathlib import Path
import hashlib
import json
import sys
import tarfile

HERE = Path(__file__).resolve().parent
FILE = 'article2_final_20261101T182938Z.tar.gz'
DIGEST = '3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9'
PROFILES = ('nominal','higher_legit','slower_agent')
METHODS = ['robust','snapshot','transition']
DUE = 250000000
HORIZON = 24000000000


def check(ok):
    if not ok:
        raise ValueError('inconsistent replay')


def runs(folder):
    source = folder/FILE
    check(hashlib.sha256(source.read_bytes()).hexdigest()==DIGEST)
    out = {}
    with tarfile.open(source) as arc:
        for member in arc:
            if not (member.isfile() and '/runs/' in member.name and member.name.endswith('.json')):
                continue
            r = json.load(arc.extractfile(member))
            uid = r['run_id']
            check(uid not in out and r['profile'] in PROFILES)
            ts,qs = [],[]
            for ref in r['truth']:
                if not qs or qs[-1]!=ref['state']:
                    ts.append(Decimal(str(ref['time_s']))*1000000000)
                    qs.append(ref['state'])
            check(ts==sorted(set(ts)) and ts[0]<200000000)
            out[uid] = (r['profile'],ts,qs)
    check(len(out)==216)
    return out


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def rows(mode, num, names, records):
    d = read(mode+str(num)+'_trace')
    check(d['methods']==names and d['mode']==mode and len(d['runs'])==252)
    part = dict(d['runs'][36:])
    check(set(part)==set(records))
    return part


def anchors(log, ts, qs):
    check(len(log)==477)
    arrival = 0
    for i,entry in enumerate(log):
        t = 200000000+50000000*i
        arrival = max(t,arrival)+entry[0]
        if i%4:
            continue
        j = bisect_left(ts,t)-1
        stop = min(ts[j+1],HORIZON) if j+1<len(ts) else HORIZON
        at = qs[bisect_right(ts,arrival)-1] if arrival<HORIZON else None
        yield qs[j],at,arrival<stop and arrival<=t+DUE,entry[1:]


def historical(mode,records):
    before = rows(mode,89,['relative','instant','history'],records)
    after = rows(mode,90,['control','robust'],records)
    v = Counter()
    for k,(_,ts,qs) in records.items():
        old = anchors(before[k],ts,qs)
        new = anchors(after[k],ts,qs)
        for (q,_,_,a),(q2,_,timely,b) in zip(old,new,strict=True):
            check(q==q2)
            if q>0 and a[-1]==0:
                v['old'] += 1
                outcome = ('unchanged' if b[-1]==0 else 'unknown' if b[-1]==6 else
                           'wrong_phase' if b[-1]!=q else 'correct' if timely else 'late')
                v[outcome] += 1
            if q>0 and b[-1]==0 and a[-1]!=0:
                v['new'] += 1
    return dict(v)


def audit(mode,records):
    log = rows(mode,91,METHODS,records)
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
    d = read(mode+'91_result')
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
        if mode in ('clean','loss','delay'):
            print('previous',historical(mode,records),flush=True)
        if not flags:
            verify(mode,data)
