"""Score all corrections against both baselines, including adverse routine readings."""
from pathlib import Path
from collections import Counter,defaultdict
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337b as b
from capture337b import a,c,z,cap,check,digest
from score334 import count,metadata
from score335 import measure,passed


def schedules(frozen,ref):
    out = defaultdict(lambda:defaultdict(Counter))
    for key,pair,bounds in c.replays():
        group = key.split('/')[0]
        j = next(i for i,f in enumerate(z.c.old_events(z.inputs(pair[1]))) if f[2] is not None)
        for loss in a.LOSS:
            h = key+'/'+loss
            dst = out[group+'/'+loss]
            table = defaultdict(Counter)
            early = set()
            for l,(line,packet,r) in enumerate(zip(pair,frozen[h],ref[h],strict=True)):
                masks = cap.unpack(packet)
                for k in ('matched','service'):
                    prev = cap.unpack(r[k][0])
                    for (_,q,_),v,p in zip(line,masks,prev,strict=True):
                        truth = 1<<q
                        dst[k].update(gained=int(p!=truth==v),lost=int(v!=truth==p),
                                new=int(bool(p&truth) and not v&truth),
                                saved=int(bool(v&truth) and not p&truth))
                        if k=='matched':
                            check(v in (p,p|5))
                            if v!=p:
                                check(v&5==5)
                    if l==1:
                        dst['twins'].update({k+'_routine_excluded':int(not prev[j]&1),
                            k+'_q2_correct':int(prev[j]==4)})
                if l==1:
                    check(line[j][1]==2)
                    dst['twins'].update(n=1,routine_excluded=int(not masks[j]&1),
                       q2_correct=int(masks[j]==4),both_possible=int(masks[j]&5==5))
                for (t,q,_),v in zip(line,masks,strict=True):
                    measure(table,q,v)
                    if q and t-12*bounds[q-1]<3000 and v==1<<q:
                        early.add(q)
            dst['gate'].update(records=1,passed=int(passed(table)),early=len(early))
            for q,row in table.items():
                dst[q].update(row)
                dst['total'].update(row)
    return out


def archives(frozen,ref):
    out = defaultdict(lambda:defaultdict(Counter))
    for i,(r,edges,_,views) in enumerate(metadata(a.ROOT)):
        for mode in a.MULTI:
            h = f'{i}/{mode}'
            masks = cap.unpack(frozen[h])
            for view,labels in views.items():
                dst = out[view+'/'+mode]
                for method in ('matched','service'):
                    hist = defaultdict(Counter)
                    prev = cap.unpack(ref[h][method][0])
                    n,ok = count(hist,r,labels,edges,masks,prev,0,len(r))
                    dst[method].update(hist['total'])
                    if method=='matched':
                        check(all(v in (p,p|5) for v,p in zip(masks,prev,strict=True)))
                        if i in cap.FULL:
                            check(n==6)
                            dst['gate'].update(records=1,passed=int(ok))
                        for q in range(6):
                            dst[f'q{q}'].update(hist[f'q{q}'])
    return out


if __name__=='__main__':
    seal = json.loads(b.SEAL.read_bytes())
    check(seal['forecasts']==digest(b.F) and seal['code']==b.pins())
    cap.audit.provenance(a.ROOT)
    rows,ref = [json.loads(p.read_bytes()) for p in (b.F,a.F)]
    report = dict(schedules=schedules(rows['schedules'],ref['schedules']),
                  records=archives(rows['records'],ref['records']),primary=rows['primary'])
    target = HERE/'results337b.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print('337b verified')
