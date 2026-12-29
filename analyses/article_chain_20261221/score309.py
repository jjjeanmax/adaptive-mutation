"""Verify the frozen first-read forecasts against separately recorded future events."""
from bisect import bisect_right
from collections import defaultdict, Counter
import json
import math
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture309 as c
from match309 import matched
from metadata302 import project

LIMITS = [0.0001,0.0005,0.001,0.002,0.005,0.01,0.05,0.1,0.5]


def pairing(rows,content):
    by_key = defaultdict(lambda: ([],[]))
    for ix,r in enumerate(rows):
        (sid,a,p),arg,t,h,_,y = r[:6]
        by_key[(a,p,arg,h if content else None)][y].append((t,sid,ix))
    indices = [(x[2],y[2]) for neg,pos in by_key.values()
               for x,y in zip(sorted(neg),sorted(pos))]
    c.must(len({i for ij in indices for i in ij})==2*len(indices))
    return indices


def pairs(pred,idx):
    co = Counter()
    for i,j in idx:
        (p,fp),(q,tp) = pred[i],pred[j]
        co['correct' if tp and not fp else 'reverse' if fp and not tp else 'both_alarm' if tp else 'neither'] += 1
        co['higher' if q>p else 'lower' if q<p else 'tied'] += 1
    return dict(n=len(idx),**co)


def dist(v):
    if not v:
        return None
    v = sorted(v)
    return dict(n=len(v),minimum=v[0],median=v[(len(v)-1)//2],
                p95=v[math.ceil(.95*len(v))-1],maximum=v[-1])


def results(rows,arm,idx):
    pred = [r[4][arm] for r in rows]
    n = len(pred)
    counts = Counter()
    bins = defaultdict(list)
    for (p,alarm),r in zip(pred,rows,strict=True):
        y = r[5]
        c.must(0<=p<=1 and type(alarm) is bool)
        counts[['tn','fp','fn','tp'][2*y+alarm]] += 1
        bins[bisect_right(LIMITS,p)].append((p,y))
    c.must(sum(counts.values())==n)
    table = {k:[len(l),math.fsum(t[0] for t in l),sum(t[1] for t in l)] for k,l in bins.items()}
    tp,fp = counts['tp'],counts['fp']
    pos,neg = tp+counts['fn'],fp+counts['tn']
    return dict(tp=tp,fp=fp,positive=pos,controls=neg,
                pass_both=bool(pos and neg and tp*5>=pos*4 and fp*20<=neg),
                expected_positive=math.fsum(z[0] for z in pred),
                brier=math.fsum((p-r[5])**2 for (p,_),r in zip(pred,rows))/n,
                ece=math.fsum(abs(f-o) for _,f,o in table.values())/n,bins=table,
                **{k:pairs(pred,v) for k,v in idx.items()})


def compare(rows):
    if not rows:
        return {}
    idx = {key:pairing(rows,flag) for key,flag in (('path',False),('text',True))}
    return {key:results(rows,i,idx) for i,key in enumerate(c.ARMS[:len(rows[0][4])])}


def reference(root,name,rows):
    # The independent variable here is still the follow-on action. The day
    # judgement and assigned session mode are descriptive cross-tabs only.
    with c.connection() as con:
        for part in ('reference','outcomes'):
            con.read_parquet(str(project(root/'data',name,part))).create_view(part)
        raw = con.execute("""select sid,reference.actor,dt,session_mode,outcome from reference
              left join outcomes on (reference.actor=outcomes.actor and reference.dt=outcomes.date)
              """).fetchall()
    sessions = {(s,a):(dt,mode,outcome) for s,a,dt,mode,outcome in raw}
    c.must(len(sessions)==len(raw))
    kinds = defaultdict(Counter)
    ids = [set(),set()]
    accounts = [set(),set()]
    days = [set(),set()]
    for (s,a,_),_,_,_,pred,y,_,receipt,url,_ in rows:
        dt,mode,outcome = sessions[s,a]
        ids[y].add(s)
        accounts[y].add(a)
        days[y].add((a,dt))
        co = kinds[str(mode)+'/'+str(outcome)]
        co['observations'] += 1
        co['positive'] += y
        co['receipt'] += receipt
        co['url'] += url
        co['alarm'] += pred[3][1]
        co['hit'] += y*pred[3][1]
    def overlap(a,b):
        return dict(control=len(a),positive=len(b),both=len(a&b))
    return dict(cross=kinds,sessions=overlap(*ids),accounts=overlap(*accounts),
                assigned_days=overlap(*days))


def score(root,name):
    rows,stats = matched(root,name)
    c.must(len(rows)==stats['retained'] and sum(r[5] for r in rows)==stats['positive'])
    dev = name==c.NAMES[0]
    if dev:
        models = c.get_models()[:4]
        rows = [(*r[:4],[m.predict(r[4]) for m in models],*r[5:]) for r in rows]
    table = compare(rows)
    ns = [r[6] for r in rows if r[6] is not None]
    data = dict(name=name,development=dev,counts=stats,score=table,
                timings_ns=dist(ns),outside_250ms=sum(t>250000000 for t in ns),
                interval_us=dist([r[9] for r in rows if r[5]]),
                reference=reference(root,name,rows),limits=LIMITS,
                seal=c.u.digest(c.HERE/('seal309_'+name+'.json')),
                script=c.u.digest(Path(__file__)),model=c.u.digest(c.WEIGHTS))
    if dev:
        data['calibration'] = compare([r for r in rows if r[0][0][0] in 'cdef'])
        for key,d in data['calibration'].items():
            par = json.loads(c.WEIGHTS.read_bytes())['params'][key]
            c.must((d['tp'],d['fp'])==(par['tp'],par['fp']))
    f = c.HERE/('scores309_'+name+'.json')
    b = (json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
    if not f.exists():
        with f.open('xb') as out:
            out.write(b)
    c.must(f.read_bytes()==b)
    print(name,[(k,d['tp'],d['fp'],d['text'].get('correct',0),d['text']['n'])
                for k,d in table.items()],flush=True)


if __name__=='__main__':
    score(Path(sys.argv[1]),sys.argv[2])
