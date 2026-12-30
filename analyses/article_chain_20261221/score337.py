"""Evaluate the sealed masks without filtering ambiguous or stopped operations."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337 as x
from capture337 import cap, check, digest, c
from score334 import count,metadata
from score335 import measure,passed


def detail(dst,r,method):
    packet,joins = r[method]
    dst['gate'].update(dropped=r['dropped'],joins=len(joins))
    dst['gate'].update(reason for _,reason in joins)
    return cap.unpack(packet),cap.unpack(r['service'][0])


def sched(rows):
    out = defaultdict(lambda:defaultdict(Counter))
    for key,pair,bounds in c.replays():
        group = key.split('/')[0]
        for loss in x.LOSS:
            records = rows[key+'/'+loss]
            for k in x.MODES:
                dst = out[f'{group}/{loss}/{k}']
                table = defaultdict(Counter)
                early = set()
                for line,r in zip(pair,records,strict=True):
                    a,b = detail(dst,r,k)
                    for (t,q,_),v,p in zip(line,a,b,strict=True):
                        measure(table,q,v)
                        bit = 1<<q
                        table[f'q{q}'].update(gained=int(p!=bit==v),lost=int(v!=bit==p),
                            new=int(bool(p&bit) and not v&bit),saved=int(bool(v&bit) and not p&bit))
                        if q and t-12*bounds[q-1]<3000 and v==bit:
                            early.add(q)
                check(len(table)==6)
                dst['gate'].update(records=1,passed=int(passed(table)),early=len(early))
                for j,v in table.items():
                    dst[j].update(v)
                    dst['total'].update(v)
                    if j!='q0':
                        dst['gate']['early_'+j]+=int(int(j[1]) in early)
    return out


def archives(rows):
    out = defaultdict(lambda:defaultdict(Counter))
    for i,(ref,edges,_,views) in enumerate(metadata(x.ROOT)):
        for mode in x.MULTI:
            r = rows[f'{i}/{mode}']
            for k in x.ARCH:
                for view,labels in views.items():
                    dst = out[f'{view}/{mode}/{k}']
                    answers,old = detail(dst,r,k)
                    n,ok = count(dst,ref,labels,edges,answers,old,0,len(ref))
                    if i in cap.FULL:
                        check(n==6)
                        dst['gate'].update(records=1,passed=int(ok))
                        dst['complete'][str(i)]=int(ok)
    return out


if __name__=='__main__':
    seal = json.loads(x.SEAL.read_bytes())
    check(seal['forecasts']==digest(x.F) and seal['code']==x.pins())
    cap.audit.provenance(x.ROOT)
    rows = json.loads(x.F.read_bytes())
    report = dict(schedules=sched(rows['schedules']),records=archives(rows['records']),
                  primary=rows['primary'],failures=rows['failures'])
    target = HERE/'results337.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print('337 verified')
