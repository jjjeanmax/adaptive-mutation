"""Post hoc withholding on previously measured clocks. No new issue time implied."""
from bisect import bisect_left
from collections import defaultdict, Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture307 as c
from inputs307 import HERE, BUFFER, MS, STEP, DUE, check, sha, save, records, streams, references
from phase_lane_context import associate, KEEP, LIMIT, SPAN
from phase_lane_support import evidence, restrict
from score307 import add, enough
import real307d as d


def sweep(parts):
    http,clients=[],[[],[]]
    for cut,h,b in parts:
        http=[x for x in http+h if x[0]>=cut-KEEP-LIMIT-SPAN]
        clients=[[x for x in lane+new if x[0]>=cut-KEEP] for lane,new in zip(clients,b,strict=True)]
        edges=associate(http,clients)
        yield [evidence(lane,edges,i) for i,lane in enumerate(clients)]


def local():
    data=json.loads((HERE/'real307d.json').read_bytes())
    check(data['pins']==d.pins())
    out=defaultdict(Counter)
    for run,(sizes,_,_) in zip(data['runs'],d.design(),strict=True):
        clients=[[e['returned'] for e in log] for log in run['logs']]
        raw=run['server']
        parts=[(t,*d.earlier(t,0 if i==0 else t-STEP,raw,clients)) for i,t in enumerate(d.GRID)]
        flags=list(sweep(parts))
        for event in raw:
            j=event['tick']
            slot=event['channel']
            y=event['choices'][2]
            code=restrict(y,flags[j][slot],bound=True) if j>=0 else 6
            for key,answer in (('base',y),('filter',code)):
                add(out[key+'/all'],answer,0)
                add(out[key+'/'+str(sizes[slot])],answer,0)
    check(out['base/all']==Counter(n=1024,ok=291,wrong=210,unknown=523))
    save(HERE/'support307_local.json',out)
    print(out['filter/all'])


def archive(root,part,mode):
    f=c.path(part,mode)
    check(json.loads((HERE/'pins307.json').read_bytes())[f.name]==sha(f))
    data=f.read_bytes()
    raw=c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest=sha256()
    rows=records(root,part)
    cells,prior,stages,counts=(defaultdict(Counter) for _ in range(4))
    info=Counter()
    for i,(r,(groups,slots)) in enumerate(zip(rows,streams(rows,mode),strict=True)):
        end=0
        at,trace=[],[]
        for (cut,h,b),flags in zip(groups,sweep(groups),strict=True):
            digest.update(c.packet([i,cut,h,b]))
            lag,*vals=next(raw)
            end=max(end,cut)+lag
            at.append(end)
            trace.append((cut,vals[4:8],flags))
        calls,labels,idx=references(r)
        seen=set()
        for k in sorted(calls,key=lambda j:r['events'][j]['received_s']):
            actor,target,m,start=calls[k]
            key=actor,idx[k]
            stage='later' if key in seen else 'first'
            seen.add(key)
            slot=slots[actor]
            j=bisect_left(at,start-BUFFER)-1
            old=code=6
            if j>=0 and start<trace[j][0]+DUE:
                cut,table,flags=trace[j]
                old=table[slot*2+m]
                code=restrict(old,flags[slot],bound=True)
            group=r.get('profile','all')+'/'+str(target)
            add(prior['admission/'+group],old,target)
            add(cells[group],code,target)
            add(stages[f'{target}/{stage}'],code,target)
            add(counts['all'],code,target)
            if code!=old:
                check(code==6)
                info['removed_correct' if old==target else 'removed_wrong']+=1
                info[f"removed_q{old}_in_{target}"]+=1
    check(next(raw,None) is None and data[:32]==digest.digest())
    base=json.loads(f.with_suffix('.json').read_bytes())
    check(prior=={k:v for k,v in base['cells'].items() if k.startswith('admission/')})
    passed=sum(map(enough,cells.values()))
    print(part,mode,passed,info.get('removed_correct',0),info.get('removed_wrong',0),flush=True)
    return dict(cells=cells,passed=passed,info=info,all=counts['all'],stages=stages)


if __name__=='__main__':
    if len(sys.argv)==1:
        local()
    else:
        p=sys.argv[2]
        save(HERE/f'support307_{p}.json',{m:archive(Path(sys.argv[1]),p,m) for m in c.p.MODES})
