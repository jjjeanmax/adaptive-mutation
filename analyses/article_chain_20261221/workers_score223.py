"""Audit the two distinct service-side workloads against the archived labels."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import workers223 as w
from workers223 import HERE, check, t, f, a, verify_or_write, GAP
from score223 import decode, percentile2, tally

LOCK = '9be5c59bbe35bc9c27ce5d9c35931a4405c1bdcdda36e212769b311beaa9f175'
NAMES = ('claim','endpoint','union','used')


def verify(work,job):
    """No client labels or timing-based reassignment needed for this check."""
    check(work['pins']==w.pins() and work['columns']==list(w.COLUMNS))
    check(set(work['records'])=={f'{i}/{m}' for i in range(12) for m in w.MODES})
    bins = [Counter(),Counter()]
    for i in range(12):
        frozen = job['jobs'][f'{i}/clean']
        faults = set(frozen['faults'])
        rows = decode(frozen)
        for pos,(oracle,left,right) in enumerate(zip(rows,*(work['records'][f'{i}/{m}']
                                                         for m in w.MODES),strict=True)):
            check((left[0]!=right[0])==(pos in faults))
            for route,(ch,answers,got,pair,n,clocks) in enumerate((left,right)):
                check(ch in (0,1) and n>0 and type(got) is bool)
                start,sent,obs,issued,ready,poll,receipt,choice,use,end = clocks
                check(start==0 and 0<=sent<=obs<=issued<=receipt)
                check(sent<=ready<=poll<=choice<=use<=end)
                check(poll<=receipt<=choice if got else receipt>=end)
                check(answers[route]==list(oracle[4:6]) and answers[1-route]==list(oracle[:2]))
                check(answers[2]==[x|y for x,y in zip(*answers[:2],strict=True)])
                check(pair==(answers[1] if got and choice<GAP else [63,63]))
                for k,mask in enumerate(pair):
                    bins[ch][k,mask] += n
    check(work['bins']==[sorted([*k,v] for k,v in x.items()) for x in bins])


def verified():
    d = json.loads(w.DATA.read_bytes())
    check(verify_or_write(w.DATA,d,False)==LOCK)
    job = t.sealed()
    verify(d,job)
    return d,job


def audit(root):
    d,job = verified()
    cells = defaultdict(Counter)
    stamps = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        faults = set(job['jobs'][f'{i}/clean']['faults'])
        rows = f.m.incoming(rec)
        # Reconstruct the designated worker independently using earlier aliases.
        active = {}
        original = []
        for _,(token,b,*rest),(after,_) in rows:
            actor = active.pop(b,len(active))
            check(actor in (0,1) and after not in active)
            active[after] = actor
            original.append(actor)
        for mode in w.MODES:
            live = d['records'][f'{i}/{mode}']
            for pos,(ref,entry,actor) in enumerate(zip(refs,live,original,strict=True)):
                ch,answers,got,used,n,clocks = entry
                check((ch!=actor)==(mode=='route' and pos in faults))
                y = ref[3]
                start,sent,obs,issue,ready,poll,receipt,choice,use,end = clocks
                for field,value in zip(w.COLUMNS,clocks,strict=True):
                    stamps[f'{mode}/{field}'].append(value)
                timely = got and issue<=receipt<=choice<use<end and use<GAP
                cells[mode+'/clock'].update(n=1,delivered=int(receipt<GAP),
                    issued=int(issue<GAP),available=int(got),timely=int(timely),
                    ready_before_issue=int(ready<issue),issue_at_or_after_poll_start=int(issue>=poll),
                    consumed_during_poll=int(issue>=poll and got),missed=int(not got),
                    late_read=int(not got and issue<poll),ties=int(choice==use or use==end),
                    other_process=int(ch!=actor))
                for k,cut in enumerate(t.frozen.CUTS):
                    baseline = answers[int(mode=='claims')][k]
                    for name,votes in zip(NAMES,[*answers,used],strict=True):
                        mask = votes[k]
                        key = f'{mode}/{name}/{cut}/'
                        for group in ('all',f'q{y}','fault' if pos in faults else 'elsewhere',
                                      *([f'first_q{y}'] if pos in first else [])):
                            cell = cells[key+group]
                            tally(cell,mask,y,baseline)
                            cell.update(different=int(mask!=baseline),omitted=int(not mask&baseline))
                            if name=='used':
                                cell.update(timely=int(timely and mask==1<<y))
            for phase,l,r,_ in pairs:
                for k,cut in enumerate(t.frozen.CUTS):
                    for j,name in enumerate(NAMES):
                        def ok(idx,q):
                            _,ans,got,used,_,ts = live[idx]
                            if name!='used':
                                return ans[j][k]==1<<q
                            return got and ts[-3]<ts[-2]<ts[-1] and ts[-2]<GAP and used[k]==1<<q
                        for group in ('pairs',f'pairs_q{phase}'):
                            cells[f'{mode}/{name}/{cut}/{group}'].update(n=1,both=int(ok(l,0) and ok(r,phase)))
    for mode in w.MODES:
        check(cells[mode+'/clock']['n']==6088)
    return dict(cells=cells,workers=LOCK,script=a.c.digest(Path(__file__)),corporate=None,
                twice_ns_median_p95={k:[percentile2(v,50),percentile2(v,95)] for k,v in stamps.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'workers_score223.json',result,len(sys.argv)==3))
