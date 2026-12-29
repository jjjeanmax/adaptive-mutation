"""Conditional observation recovery under paired declared losses; no new roles."""
from collections import Counter, defaultdict
from bisect import bisect_right
from pathlib import Path
import sys
import time
import zlib
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture306 as c
from inputs306 import HERE, check, sha, STEP, DUE, MS, save, LAB
from phase_lane_resume import ResumeLanes
from score306 import eval_run, v, UNIT, enough, before
from ownership108 import ACTORS


def outage(t):
    return t > 1200*MS and (t-1200*MS-1) % (3000*MS) < 350*MS


def file(part):
    return HERE/f'resume306_{part}.z'


def capture(root, part):
    models = c.load()
    data = bytearray()
    inputs = c.sha256()
    for i, (groups, _) in enumerate(c.p.streams(c.p.records(root,part),'clean')):
        states = [ResumeLanes(), ResumeLanes()]
        for t,http,lanes in groups:
            present = not outage(t)
            if not present:
                http, lanes = [], [[],[]]
            start = time.perf_counter_ns()
            payload = c.packet([i,t,http,lanes,present])
            _,t,http,lanes,present = json.loads(payload)
            rows = []
            for keep, state in enumerate(states):
                pair = state.update(t,http,lanes,present,continuous=bool(keep))
                rows.extend(pair)
            labels,probs = [],[]
            for x in rows:
                if x is None:
                    labels.append(6)
                    probs.append(0)
                else:
                    d = models[1].score(x[1],'observed')
                    labels.append(d.possible[0] if len(d.possible)==1 else 6)
                    probs.append(round(10000*max(d.probabilities)))
            response = json.loads(c.packet([i,t,*labels,*probs]))
            lag = time.perf_counter_ns()-start
            check(response[:2]==[i,t] and lag>0)
            data.extend(c.FMT.pack(lag,*response[2:]))
            inputs.update(payload)
    with file(part).open('xb') as f:
        f.write(inputs.digest())
        f.write(zlib.compress(data,9))
    print(part,sha(file(part)),flush=True)


def gap(t):
    """Last barrier at the end of the last declared gap, or zero."""
    return ((t-1550*MS)//(3000*MS)*3000*MS+1550*MS) if t>=1550*MS else 0


def score(root,part):
    data = file(part).read_bytes()
    raw = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = c.sha256()
    rows = c.p.records(root,part)
    cells,splits,pairs,confidence,times,effects = (defaultdict(Counter) for _ in range(6))
    info=Counter()
    for i,(r,(groups,slots)) in enumerate(zip(rows,c.p.streams(rows,'clean'),strict=True)):
        end=0
        at, snapshots=[],[]
        fresh=[False,False]
        for t,http,lanes in groups:
            present=not outage(t)
            if not present:
                http,lanes = [],[[],[]]
                fresh=[False,False]
                if snapshots:
                    snapshots[-1]=(min(t*UNIT,snapshots[-1][0]),snapshots[-1][1])
            digest.update(c.packet([i,t,http,lanes,present]))
            lag,*values=next(raw)
            for k, lane in enumerate(lanes):
                fresh[k] |= any(row[0]>=gap(t) for row in lane)
                if not fresh[k]:
                    check(values[k]==values[k+2]==6)
                    info['gated']+=1
            end=max(t,end)+lag
            info['cuts']+=1
            info['overdue']+=int(end>=t+DUE)
            info['peak_ns']=max(info['peak_ns'],lag)
            check(end<t+STEP)
            at.append(end*UNIT)
            snapshots.append(((t+DUE)*UNIT,values))
        stream=at,snapshots
        eval_run(r,stream,None,slots,cells,splits,pairs,confidence,times,info)
        truth,_,_=v.truth(r)
        starts=[v.clock(e['time_s']) for e in r['truth']]
        for idx,(owner,phase) in truth.items():
            if owner is None:
                continue
            when=v.clock(r['events'][idx]['received_s'])
            t=when//UNIT
            barrier=gap(t)
            target=phase if owner else 0
            values=before(stream,when)
            slot=slots[ACTORS[owner]]
            old,new=(values[slot],values[slot+2]) if values else (6,6)
            keys=['all','q'+str(target)]
            if barrier and when<(barrier+DUE)*UNIT:
                keys.append('first250')
                if owner and any((barrier-350*MS)*UNIT<=s<barrier*UNIT for s in starts[1:]):
                    keys.append('first250_changed')
            for group in keys:
                z=effects[group]
                z['n']+=1
                z['old_ok']+=int(old==target)
                z['new_ok']+=int(new==target)
                z['old_wrong']+=int(old not in (6,target))
                z['new_wrong']+=int(new not in (6,target))
                z['newly_wrong']+=int(old in (6,target) and new not in (6,target))
                z['newly_right']+=int(old!=target and new==target)
                z['lost_right']+=int(old==target and new!=target)
    check(next(raw,None) is None and digest.digest()==data[:32])
    results={}
    for j,key in enumerate(('returns','links')):
        name=('reset','retain')[j]
        groups={k.split('/',1)[1]:v for k,v in cells.items() if k.startswith(key+'/')}
        results[name]=dict(cells=groups,passed=sum(map(enough,groups.values())),all=splits[key+'/all'])
    check(results['reset']['all']['ok']==effects['all']['old_ok'])
    check(results['retain']['all']['ok']==effects['all']['new_ok'])
    dest=HERE/('resume306_'+part+'.json')
    save(dest,dict(results=results,effects=effects,info=info,files={f.name:sha(f) for f in
        [file(part),HERE/'resume306.py',HERE/'PLAN306R.md',LAB/'phase_lane_resume.py',
         HERE/'score306.py',HERE/'weights306.json']}))
    print(part,[x['passed'] for x in results.values()],effects['all'],flush=True)


if __name__=='__main__':
    check(sys.argv[1] in ('capture','score') and sys.argv[3] in c.SIZES)
    (capture if sys.argv[1]=='capture' else score)(Path(sys.argv[2]),sys.argv[3])
