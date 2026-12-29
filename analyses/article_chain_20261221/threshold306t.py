"""Post hoc feasibility of abstaining on low scores. Never refits on test."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare306t as t
from inputs306 import HERE, check, sha, save
from ownership108 import ACTORS
from score306 import v, before, lanes


def bounds(item):
    n=item['n']
    need,allowed=(4*n+4)//5,n//20
    # Keep only previously issued singletons with rounded confidence >= h.
    # The upper endpoint keeps the need-th correct result. The lower
    # endpoint removes the (allowed+1)-th wrong result and all ties.
    ok=sorted(item['correct'],reverse=True)
    err=sorted(item['errors'],reverse=True)
    lo=8000 if len(err)<=allowed else err[allowed]+1
    hi=ok[need-1] if len(ok)>=need else 7999
    return dict(n=n,ok=len(ok),wrong=len(err),need=need,allowed=allowed,
                low=lo,high=hi,feasible=lo<=hi,
                wrong_codes=dict(item['wrong_codes']),wrong_interval=dict(item['interval']),
                wrong_above99=sum(e>=9900 for e in err))


def analyze(root,part,mode):
    f=t.dst(part,mode)
    check(sha(f)==json.loads((HERE/'pins306t.json').read_bytes())[f.name])
    raw=t.c.FMT.iter_unpack(zlib.decompress(f.read_bytes()[32:]))
    ref=json.loads(f.with_suffix('.json').read_bytes())['results']['stretch']['cells']
    info=Counter()
    digest=t.c.sha256()
    rows=t.records(root,part)
    table=defaultdict(lambda:dict(n=0,correct=[],errors=[],wrong_codes=Counter(),interval=Counter()))
    for r,(groups,slots) in zip(rows,t.streams(rows,mode),strict=True):
        stream=lanes(raw,groups,digest,info)
        labels,_,intervals=v.truth(r)
        starts=[v.clock(e['time_s']) for e in r['truth']]
        for i,(owner,phase) in labels.items():
            if owner is None:
                continue
            key=slots[ACTORS[owner]]
            target=phase if owner else 0
            row=table[r.get('profile','all')+'/'+str(target)]
            row['n']+=1
            when=v.clock(r['events'][i]['received_s'])
            values=before(stream,when)
            if values is None or values[2+key]==6:
                continue
            code,score=values[2+key],values[6+key]
            if code==target:
                row['correct'].append(score)
            else:
                row['errors'].append(score)
                row['wrong_codes'][str(code)]+=1
                age=when-starts[intervals[i]]
                row['interval']['first50' if age<50*10**18 else
                                'next200' if age<250*10**18 else 'later']+=1
    check(next(raw,None) is None and digest.digest()==f.read_bytes()[:32])
    cells={k:bounds(x) for k,x in table.items()}
    for k,x in cells.items():
        check(all(ref[k].get(a,0)==x[a] for a in ('n','ok','wrong')))
    return cells


if __name__=='__main__':
    out={}
    for part in ('r06','r04'):
        for mode in ('burst','both'):
            cells=analyze(Path(sys.argv[1]),part,mode)
            out[part+'/'+mode]=cells
    flat={p+'/'+k:x for p,g in out.items() for k,x in g.items()}
    a=max(flat,key=lambda k:flat[k]['low'])
    b=min(flat,key=lambda k:flat[k]['high'])
    lo,hi=flat[a]['low'],flat[b]['high']
    print(a,lo,b,hi)
    save(HERE/'threshold306t.json',dict(groups=out,low=lo,high=hi,feasible=lo<=hi))
