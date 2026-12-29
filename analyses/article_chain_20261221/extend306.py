"""Complete the previously unscored profiles at the identical frozen threshold."""
from pathlib import Path
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
from collections import Counter, defaultdict
import zlib

import compare306t as t
from score306 import v, lanes, before, add, mask, enough
from ownership108 import ACTORS
import validate306 as a
FIX=a.FIX
from inputs306 import HERE, check, sha, save


def extra(part,mode):
    check(mode in ('clean','loss') and part in a.t.c.SIZES)
    return HERE/f'{part}_{mode}306x.z'


def score(root,part,mode):
    # Reuse the scorer of the separate partition, overriding only the trace
    # source and checksum manifest. It also checks the 8000-point reference.
    files=json.loads((HERE/'pins306x.json').read_bytes())
    check(all(sha(HERE/n)==h for n,h in files.items()))
    a.t.score(root,part,mode)
    out=extra(part,mode).with_suffix('.json')
    check(sha(extra(part,mode))==files[extra(part,mode).name])
    result=score_fixed(root,part,mode)
    save(HERE/f'{part}_{mode}306v.json',result)
    print(out.name,[x['passed'] for x in result['results'].values()],flush=True)


def score_fixed(root,part,mode):
    check(sha(HERE/'validate306.py')==json.loads((HERE/'pins306v.json').read_bytes())['validate306.py'])
    return fixed(root,part,mode)

def fixed(root,part,mode):
    test=part=='test'
    check(not test)
    source=extra(part,mode)
    pins=json.loads((HERE/'pins306x.json').read_bytes())
    check(pins[source.name]==sha(source))
    data=source.read_bytes()
    raw=t.c.FMT.iter_unpack(zlib.decompress(data[32:]))
    info=Counter()
    digest=t.c.sha256()
    rows=t.records(root,part)
    table=defaultdict(Counter)
    pairs=defaultdict(Counter)
    for record,(groups,slots) in zip(rows,t.streams(rows,mode),strict=True):
        stream=lanes(raw,groups,digest,info)
        truth,_,intervals=v.truth(record)
        by_event={}
        for i,(owner,phase) in truth.items():
            info['direct']+=1
            if owner is None:
                info['unresolved']+=1
                continue
            info['known']+=1
            slot=slots[ACTORS[owner]]
            target=phase if owner else 0
            values=before(stream,v.clock(record['events'][i]['received_s']))
            code,conf=(values[2+slot],values[6+slot]) if values else (6,0)
            key=record.get('profile','all')+'/'+str(target)
            by_event[i]={}
            for h in (8000,FIX):
                state=mask(code if conf>=h else 6)
                by_event[i][h]=add(table[str(h)+'/'+key],state,target)
        for group,cases in v.matches(record,truth,intervals).items():
            for h in (8000,FIX):
                cnt=pairs[str(h)+'/'+group]
                cnt['n']+=len(cases)
                cnt['both']+=sum(by_event[a][h] and by_event[b][h] for a,b in cases)
    check(next(raw,None) is None and digest.digest()==data[:32])
    out={}
    for h in (8000,FIX):
        cells={k.split('/',1)[1]:c for k,c in table.items() if k.startswith(str(h)+'/')}
        check(len(cells)==(18 if part=='r06' else 6))
        total=sum(cells.values(),Counter())
        check(total['n']==info['known'])
        if not test and h==8000:
            check(cells==json.loads(source.with_suffix('.json').read_bytes())['results']['stretch']['cells'])
        out[str(h)]=dict(cells=cells,passed=sum(map(enough,cells.values())),all=total)
    return dict(results=out,pairs=pairs,info=info)



if __name__=='__main__':
    check(FIX==a.FIX==8564)
    a.t.dst=extra
    if sys.argv[1]=='seal':
        files=[extra(p,m) for p in a.t.c.SIZES for m in ('clean','loss')]
        files+=[HERE/n for n in ('extend306.py','trained306t.json','validate306.py','compare306t.py')]
        save(HERE/'pins306x.json',{f.name:sha(f) for f in files})
    else:
        check(sys.argv[1] in ('score','capture'))
        for part in ('r06','r04'):
            (score if sys.argv[1]=='score' else a.t.capture)(Path(sys.argv[2]),part,sys.argv[3])
