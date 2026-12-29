"""Lock one stricter threshold, withhold r05 test from selecting it."""
from pathlib import Path
import sys
import json
from collections import Counter, defaultdict
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare306t as t
from inputs306 import HERE, check, sha, save, MODES
from score306 import v, lanes, before, add, mask, enough
from ownership108 import ACTORS

FIX = 8564


def test_file(mode):
    check(mode in MODES)
    return HERE/f'r05_{mode}306v.z'


def capture(root,mode):
    # Reuse the exact paired process from 306T in a fresh interpreter.
    t.c.SIZES['test']=(36,477)
    t.dst=lambda part,method:test_file(method)
    t.capture(root,'test',mode)


def score(root,part,mode):
    test=part=='test'
    source=test_file(mode) if test else t.dst(part,mode)
    pins=json.loads((HERE/('pins306v.json' if test else 'pins306t.json')).read_bytes())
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
    low=json.loads((HERE/'threshold306t.json').read_bytes())
    check(FIX==(low['low']+low['high']+1)//2)
    if sys.argv[1]=='capture':
        for mode in sys.argv[3:]:
            capture(Path(sys.argv[2]),mode)
    elif sys.argv[1]=='seal':
        files=[test_file(m) for m in MODES]+[HERE/n for n in ('validate306.py','PLAN306V.md',
            'trained306t.json','compare306t.py','threshold306t.json')]
        save(HERE/'pins306v.json',{f.name:sha(f) for f in files})
    elif sys.argv[1]=='score':
        check(all(sha(HERE/n)==h for n,h in json.loads((HERE/'pins306v.json').read_bytes()).items()))
        root=Path(sys.argv[2])
        for part in sys.argv[3:]:
            result={mode:score(root,part,mode) for mode in (MODES if part=='test' else ('burst','both'))}
            save(HERE/(part+'306v.json'),result)
            print(part,[(k,[x['passed'] for x in v['results'].values()]) for k,v in result.items()],flush=True)
    else:
        raise ValueError('bad mode')
