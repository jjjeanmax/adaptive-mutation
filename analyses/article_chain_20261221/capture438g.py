"""Passive 438G replay. Require exact agreement with every sealed 438B output."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import cadence366c as cad
from capture438b import (load, c, commit, digest, seal_digest, require, setup,
                         train_rules, mirrored, MODES)
from phase_corroborated438 import Corroborated, ARMS


def timelines(model):
    seeds = {key:i for i,key in enumerate(sorted(cad.selected()))}
    batch = []
    for rec in cad.cases():
        lines,_ = cad.tracks(rec)
        if len(lines)!=2:
            continue
        forecasts = {}
        for mode in ('observed','equal'):
            events, shared = cad.schedule(lines, mode, seeds[rec['run_id']])
            stream = Corroborated(*model, timed=False)
            out = {}
            require(len({t for t,*_ in events})==len(events))
            for t, returned, i, item, status in events:
                if returned:
                    stream.returned(t, item, status)
                else:
                    out[i] = stream.issue_at(t, *cad.a.request(item))[1]
                    stream.observe(status)
            forecasts[mode] = out,sorted(shared)
        batch.append((rec,lines,forecasts))
    require(len(batch)==30)
    return batch


def trace(row, model, flip=0):
    streams = [Corroborated(*model) for _ in MODES]
    events = [(e['received_s'],i,e) for i,e in c.calls(row).items()]
    events.extend((e['time_s'],None,e) for e in row['clients']
                  if e['time_s'] < row['observation_end_s'])
    counts,old,out = [0,0],{},{}
    for stamp,i,e in sorted(events,key=lambda a:a[0]):
        t = int(stamp*1_000_000_000)
        channel = int(i is None)
        hide = counts[channel]%32 < 4
        counts[channel] += 1
        if channel:
            lane = c.ref.ACTORS.index(e['actor'])^flip
            for k,s in enumerate(streams):
                s.returned(t,lane,None if k and hide else e['status'],
                           elapsed=int(e['latency_ms']*1_000_000))
            continue
        frames = [s.compare(t,e['method'],c.operation(e)) for s in streams]
        old[i] = tuple((v,f) for v,f,g in frames)
        out[i] = tuple((v,g) for v,f,g in frames)
        for k,s in enumerate(streams):
            s.observe(None if k and hide else e['status'],
                      occurred=int(e['occurred_s']*1_000_000_000),
                      elapsed=int(e['latency_ms']*1_000_000))
    return old,out


def main():
    arg, = sys.argv[1:]
    require(arg in ('--collect','--verify'))
    base = load('seal438b.json')
    kernel,graphs,recent = setup()
    rules,info = train_rules(recent)
    require(info==base['training'])
    model = kernel,graphs,recent,rules
    batch = timelines(model)
    timeline_sum = digest([(rec['run_id'],data) for rec,lines,data in batch])
    print('timelines',len(batch),flush=True)
    seen,pins,rows,baseline = set(),[],[],[]
    for name,_,row,rec in c.inputs(False):
        prior,out = trace(row,model)
        if name not in seen:
            mirrored(out,trace(row,model,1)[1])
            seen.add(name)
        baseline.append(digest((name,rec['id'],prior)))
        pins.append(digest((name,rec['id'],out)))
        rows.append((name,row,rec,out))
        if len(rows)%90==0:
            print('records',len(rows),flush=True)
    require(seal_digest(baseline)==base['observations'] and len(rows)==len(baseline)==276)
    header = dict(original=base['observations'],arms=list(ARMS),timelines=timeline_sum,
                  swapped=sorted(seen),modes=list(MODES))
    if arg=='--collect':
        seal = commit(pins,header,'seal438g.json')
    else:
        seal = load('seal438g.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins)
                and all(seal[k]==v for k,v in header.items()))
    from score438g import score
    doc = dict(seal=seal,**score(rows,batch))
    require(pins==[digest((name,rec['id'],out)) for name,_,rec,out in rows])
    require(timeline_sum==digest([(rec['run_id'],data) for rec,lines,data in batch]))
    if arg=='--verify':
        require(load('results438g.json')==doc)
    else:
        with (HERE/'results438g.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print('verified',flush=True)


if __name__=='__main__':
    main()
