"""Report phase loss by alignment and source. No selected best offsets."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336c as c
from capture336c import cap, check, digest, MODES
from score334 import count,metadata
from score335 import measure,passed


def sched(rows):
    out = defaultdict(lambda:defaultdict(Counter))
    for key,pair,bounds in c.replays():
        group = key.split('/')[0]
        for mode in ('full',0,1,2,3,'none'):
            records = rows[f'{key}/{mode}']
            for k in MODES:
                dst = out[f'{group}/{mode}/{k}']
                table = defaultdict(Counter)
                early = set()
                for line,r in zip(pair,records,strict=True):
                    packet,times = r[k]
                    dst['gate'].update(recovered=len(times))
                    for (t,q,_),a,p in zip(line,cap.unpack(packet),cap.unpack(r['chain'][0]),strict=True):
                        measure(table,q,a)
                        bit = 1<<q
                        table[f'q{q}'].update(gained=int(p!=bit==a),lost=int(a!=bit==p),
                            new=int(bool(p&bit) and not a&bit),saved=int(bool(a&bit) and not p&bit))
                        if q and t-12*bounds[q-1]<3000 and a==bit:
                            early.add(q)
                check(len(table)==6)
                dst['gate'].update(records=1,passed=int(passed(table)),early=len(early))
                for j,v in table.items():
                    dst[j].update(v)
                    dst['total'].update(v)
    return out


def archives(rows):
    out = defaultdict(lambda:defaultdict(Counter))
    for i,(ref,edges,_,views) in enumerate(metadata(c.ROOT)):
        for mode in ('full',0,1,2,3,'none'):
            r = rows[f'{i}/{mode}']
            for k in MODES:
                packet,times = r[k]
                for view,labels in views.items():
                    dst = out[f'{view}/{mode}/{k}']
                    n,ok = count(dst,ref,labels,edges,cap.unpack(packet),
                                 cap.unpack(r['chain'][0]),0,len(ref))
                    dst['gate'].update(recovered=len(times))
                    if i in cap.FULL:
                        check(n==6)
                        dst['gate'].update(records=1,passed=int(ok))
    return out


if __name__=='__main__':
    seal = json.loads(c.SEAL.read_bytes())
    check(seal['forecasts']==digest(c.F) and seal['code']==c.pins())
    cap.audit.provenance(c.ROOT)
    rows = json.loads(c.F.read_bytes())
    report = dict(schedules=sched(rows['schedules']),records=archives(rows['records']),
                  primary=rows['primary'])
    target = HERE/'results336c.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print('336c verified')
