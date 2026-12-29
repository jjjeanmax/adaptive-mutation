"""Known-data challenge for common prior lookups. Do not fit thresholds here."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import inputs308 as x
import numeric308
import capture308 as c
from phase_pair_prefix import PairPrefix

NAMES = ('base','own','both','shared')


def count(group, prefix, code, q, timely=True):
    for name, restore in zip(NAMES,(False,*prefix),strict=True):
        mask = 63 if code==6 else 1<<code
        if restore and code==1:
            mask |= 1
        if name=='shared':
            x.check(mask==prefix.mask(code))
        group[name].update(n=1,single=mask==1<<q,excluded=not(mask & (1<<q)),
                           timely=timely and mask==1<<q,changed=code==1 and restore)


def emit(tracker, event, key):
    t,slot,k,m,start,aux = event
    if k==1:
        return tracker.enter(t,slot,m,key,recorded=bool(aux))
    if k==2:
        tracker.returned(t,slot,m,start,aux)


def local_calls(doc, copy):
    for row in doc['rows']:
        keys, calls, checks = [], [], {}
        if copy:
            # Both read the sole catalogue in their current task generation.
            # The second opening could not be used by any test on a first response.
            for slot,v in enumerate(row['observed']):
                t0,t1,_,entered,_,_,after,_ = v['times']
                checks[entered,slot] = v
                calls.extend([(t0,slot,0,t1,200,False),(entered,slot,0,after,200,False)])
                keys.extend([0,None])
        else:
            ids = {}
            for v in row['calls']:
                keys.append(ids.setdefault((v['service'],v['object']),len(ids)))
                calls.append((v['start'],v['slot'],v['method'],v['finish'],v['status'],False))
                if v['switch'] and v['method']==0:
                    checks[v['start'],v['slot']] = None
        yield dict(calls=calls,stop=max(a[3] for a in calls)),keys,checks


def controls(name,model):
    copy = name=='records312'
    doc = json.loads((HERE/(name+'.json')).read_bytes())
    totals = defaultdict(Counter)
    reliability = Counter()
    for row,keys,checks in local_calls(doc,copy):
        tracker = PairPrefix()
        lanes = [x.Dispatch(),x.Dispatch()]
        for e,j in x.queries(row,'clean'):
            if not e[2]:
                continue
            flags = emit(tracker,e,None if j is None else keys[j])
            f = x.step(lanes,e)
            if j is None or e[:2] not in checks:
                continue
            saved = checks.pop(e[:2])
            code,conf = model.predict(f,True)
            if copy:
                x.check((code,conf)==(saved['base'],saved['confidence']))
            if code!=6:
                reliability.update(n=1,correct=code==0,confidence_1e4=conf,
                                   sq_1e8=(conf-int(code==0)*10000)**2)
            count(totals,flags,code,0)
        x.check(not checks)
    x.check(totals['base']['n']==(512 if copy else 96))
    return dict(counts=totals,confidence=reliability)


def prepared(root,part):
    offsets = random.Random(30601)
    out = []
    for src in x.records(root,part):
        r = x.adapter(src,offsets.randrange(10))
        ids,keys = {},[]
        for call in r['calls']:
            e = src['events'][call[-1]]
            keys.append(ids.setdefault((e['target'],e['path']),len(ids)))
        out.append((r,keys))
    return out


def archive(rows,part,mode):
    path = c.path(part,mode)
    pins = json.loads((HERE/'pins308.json').read_bytes())
    for f in [*(HERE/n for n in c.FILES),path]:
        x.check(pins[f.name]==x.sha(f))
    data = path.read_bytes()
    outputs = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = c.sha256()
    by_q = {q:defaultdict(Counter) for q in range(6)}
    onset = defaultdict(Counter)
    for r,keys in rows:
        tracker = PairPrefix()
        end = 0
        stamps = [x.v.clock(t['time_s']) for t in r['truth']]
        stop = r['stop']*x.UNIT
        wanted = {i for i,t in enumerate(r['truth'])
                  if i and stamps[i]<stop and t['state']==1}
        for e,j in x.queries(r,mode):
            digest.update(c.WIRE.pack(*e))
            duration,code,_,conf,_ = next(outputs)
            end = max(e[0],end)+duration
            flags = emit(tracker,e,None if j is None else keys[j])
            if j is None:
                continue
            # Only the retrospective scorer sees the reference and the deadline.
            t,slot,m,_,_,_,q,idx,http,_ = r['calls'][j]
            count(by_q[q],flags,code,q)
            if q==1 and idx in wanted:
                wanted.remove(idx)
                limit = min(stamps[idx]+x.DUE*x.UNIT,http*x.UNIT,stop,
                            stamps[idx+1] if idx+1<len(stamps) else stop)
                good = stamps[idx] < t*x.UNIT < end*x.UNIT < limit
                count(onset,flags,code,q,good)
        x.check(not wanted)
    x.check(next(outputs,None) is None and data[:32]==digest.digest())
    locked = json.loads(path.with_suffix('.json').read_bytes())
    totals = sum((g['base'] for g in by_q.values()),Counter())
    x.check([totals[k] for k in ('n','single','excluded')]==
            [locked['totals']['open/call/raw'][k] for k in ('n','ok','wrong')])
    ref = locked['onset']['open/call/all/1']
    x.check([onset['base'][k] for k in ('n','timely')]==[ref['n'],ref['first']])
    for g in by_q.values():
        for v in g.values():
            v.pop('timely',None)
    return dict(counts=by_q,first_q1=onset)


def run(root):
    model = numeric308.load()[1]
    result = {}
    for name in ('records312','routine308','routine308b'):
        result[name] = controls(name,model)
        print(name,result[name]['counts']['shared'],flush=True)
    for part in ('test','r06'):
        rows = prepared(root,part)
        for mode in x.MODES:
            result[part+'_'+mode] = d = archive(rows,part,mode)
            print(part,mode,d['first_q1']['shared'],flush=True)
    files = [HERE/f for f in ('PLAN312B.md','check312b.py','routine308.json','routine308b.json',
                               'records312.json','pins308.json')]
    files.append(x.LAB/'phase_pair_prefix.py')
    result['pins'] = {p.name:x.sha(p) for p in files}
    x.save(HERE/'check312b.json',result)


if __name__=='__main__':
    run(Path(sys.argv[1]))
