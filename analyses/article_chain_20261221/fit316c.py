"""Learn at every entry or delayed response, never only near a change."""
from bisect import bisect_right
from collections import Counter,deque
from pathlib import Path
import hashlib
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import inputs313 as p
from phase_response_context import AFTER, Counts, ResponseModel, WAIT, symbol, check

FILE=HERE/'response316.json'


def sha(path):
    return hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    paths = [HERE/n for n in ('PLAN316C.md','fit316c.py','inputs313.py','inputs308.py',
                              'inputs307.py','inputs306.py')]
    paths.extend(p.LAB/n for n in ('phase_response_context.py','phase_lane_links.py'))
    return {f.name:sha(f) for f in paths}


def train(root):
    counts=Counts()
    sizes=Counter()
    for r in p.rows(root,'train'):
        active=r['slots'].get('agent')
        edges=[p.x.v.clock(v['time_s']) for v in r['truth']]
        known={(a,t):m for t,a,m,*_ in r['calls']}
        for slot in r['slots'].values():
            def add(at,mode):
                if at>=r['stop']:
                    return
                idx=bisect_right(edges,at*p.x.UNIT)-1
                check(idx>=0)
                label=r['truth'][idx]['state'] if slot==active else 0
                counts.update(history,mode,label)
                sizes[f'{mode}/{label}']+=1
            history=deque(maxlen=16)
            items=[(t,u,v) for u,i,t,v,*_ in r['replies'] if i==slot]
            for (at,end,status),nxt in zip(items,[v[0] for v in items[1:]]+[r['stop']]):
                m=known.get((slot,at),-1)
                if m>=0:
                    add(at,m)
                history.append(symbol(m,status))
                if end+WAIT<nxt:
                    add(end+WAIT,AFTER)
    result=dict(pins=pins(),rows=counts.export(),sizes=sizes)
    ResponseModel(result['rows'])
    p.x.save(FILE,result)
    print(sha(FILE),len(result['rows']),sizes)


def load():
    obj=json.loads(FILE.read_bytes())
    check(obj['pins']==pins())
    return ResponseModel(obj['rows'])


if __name__=='__main__':
    train(Path(sys.argv[1]))
