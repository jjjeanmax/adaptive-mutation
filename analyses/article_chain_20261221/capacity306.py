"""Ceiling from the availability policy alone. No assumptions on estimator quality."""
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import resume306 as r
from inputs306 import HERE, MS, DUE, STEP, save, check
from score306 import v, UNIT
from ownership108 import ACTORS


def check_stream(root, part, mode):
    resume = mode=='resume'
    source = r.file(part) if resume else r.c.path(part,mode)
    ref = json.loads(source.with_suffix('.json').read_bytes())
    if resume:
        reference = ref['results']['retain']['cells']
    else:
        reference = {k[6:]:v for k,v in ref['cells'].items() if k.startswith('links/')}
    raw = r.c.FMT.iter_unpack(zlib.decompress(source.read_bytes()[32:]))
    result = defaultdict(Counter)
    rows = r.c.p.records(root,part)
    for record,(groups,slots) in zip(rows,r.c.p.streams(rows,'clean' if resume else mode),strict=True):
        last = [None,None]
        ready, history = [], []
        for tick,_,batch in groups:
            lag,*values=next(raw)
            check(0<lag<STEP)
            down = resume and r.outage(tick)
            for k,events in enumerate(batch):
                if down:
                    last[k]=None
                elif events and (not resume or events[-1][0]>=r.gap(tick)):
                    last[k]=events[-1][0]
            ready.append((tick+lag)*UNIT)
            history.append((tick,last.copy(),values[2:4]))
        truth,_,_=v.truth(record)
        for j,(owner,q) in truth.items():
            if owner is None:
                continue
            t=v.clock(record['events'][j]['received_s'])
            slot = slots[ACTORS[owner]]
            target=q if owner else 0
            x = result[record.get('profile','all')+'/'+str(target)]
            x['n']+=1
            index=bisect_left(ready,t)-1
            if index<0:
                x['early']+=1
                continue
            cut,seen,pred=history[index]
            if resume and r.outage(t//(STEP*UNIT)*STEP):
                x['outage']+=1
                continue
            check(t<(cut+DUE)*UNIT)
            if seen[slot] is None or cut-seen[slot]>=DUE:
                check(pred[slot]==6)
                x['no_recent']+=1
            else:
                x['available']+=1
                x['abstention' if pred[slot]==6 else 'ok' if pred[slot]==target else 'wrong']+=1
    check(next(raw,None) is None and set(reference)==set(result))
    for k,x in result.items():
        check(x['n']==x['early']+x['outage']+x['no_recent']+x['available'])
        check(x['available']==x['ok']+x['wrong']+x['abstention'])
        check(all(x[name]==reference[k].get(name,0) for name in ('n','ok','wrong')))
        x['need']=(4*x['n']+4)//5
        x['min_extra']=max(0,x['need']-x['available'])
        x['missing_right']=max(0,x['need']-x['ok'])
    return result


if __name__=='__main__':
    out = {}
    for part in ('r06','r04'):
        for mode in ('resume','both','burst','loss','clean'):
            row=check_stream(Path(sys.argv[1]),part,mode)
            out[part+'/'+mode] = row
            print(part,mode,sum(x['min_extra']>0 for x in row.values()),flush=True)
    save(HERE/'capacity306.json',out)
