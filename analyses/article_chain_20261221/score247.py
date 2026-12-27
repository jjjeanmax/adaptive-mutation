"""Evaluate preserved predictions separately from issue. No outcome feedback."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import capture247 as c
import capture247c as extra
from capture247 import HERE,a,check,verify_or_write,ARMS,MODES,digest
import score246 as s
from score246 import bounds,b,change

LOCK = '1078d81c44254f719a311a830360ba67e9d7ac1644576c65b35452349396dcef'
SECOND = '37a46af0b881f591de814298511b0e2bc0fb33554391421dc0efcaeea4b6eae7'
OUT = HERE/'score247.json'


def sealed():
    check(digest(c.OUT)==LOCK and digest(extra.OUT)==SECOND)
    d = json.loads(c.OUT.read_bytes())
    e = json.loads(extra.OUT.read_bytes())
    check(d['pins']==c.pins()==e['pins'] and e['script']==digest(Path(extra.__file__)))
    check(d['delivery'] is e['delivery'] is d['corporate'] is e['corporate'] is None)
    check(d['arms']==list(ARMS) and d['modes']==list(MODES))
    return d['records'],e['records']


def normal(cells,mode,fields,row):
    for arm,mask in zip(ARMS,row[:4],strict=True):
        for key in fields:
            z = cells[f'{mode}/{arm}/{key}']
            b.tally(z,mask,0,row[0])
            if mask.bit_count()==1:
                z[f'q{mask.bit_length()-1}']+=1


def ordinary(data,other):
    stats = defaultdict(Counter)
    for i in range(363):
        rows = c.decode(data.pop(f'development/{i}/clean'))
        for row in rows[-5:]:
            check(row[4]==1)
            normal(stats,'clean',['training_first' if i<243 else 'training_repeat'],row)
    check(stats['clean/original/training_first']['correct']==243)
    check(stats['clean/original/training_repeat']['correct']==18)
    checks = Counter()
    for name in c.NUM:
        corpus = json.loads((HERE/(name+'.json')).read_bytes())
        for i,r in enumerate(corpus['runs']):
            for mode in MODES:
                rows = c.decode(data.pop(f'{name}/{i}/{mode}'))
                if mode=='clean' and name=='ordinary247c':
                    zero,one = [c.decode(other.pop(f'{i}/{k}')) for k in (0,1)]
                    for first,second,line in zip(zero,one,rows,strict=True):
                        checks.update(events=1,changed=int(first!=second),
                                      other=int(first!=line[:4] or second!=line[:4]))
                openings = reads = 0
                by_task = []
                for (verb,site,kind,status,score),row in zip(r['events'],rows,strict=True):
                    check(score is (verb=='GET'))
                    if kind==c.OPEN and status==200:
                        openings+=1
                        reads=0
                    if not score:
                        continue
                    check(openings>0)
                    by_task.append(row)
                    family = name+'_'+r['family']
                    cycle = 'repeat' if openings>1 else 'initial'
                    support = 'known' if row[4] else 'new'
                    keys = [name,family,name+'_'+cycle,name+'_'+support,family+'_'+cycle,
                            family+'_'+support,family+'_'+cycle+'_'+support]
                    if name=='ordinary247c':
                        tag = name+'_unavailable_'+str(r['failures'])
                        keys.extend([tag,tag+'_'+cycle])
                    if not reads:
                        keys.extend([name+'_first_'+cycle,family+'_first_'+cycle])
                        if name=='ordinary247c':
                            keys.append(tag+'_first_'+cycle)
                    normal(stats,mode,keys,row)
                    reads+=1
                check(by_task)
                for col,arm in enumerate(ARMS):
                    values = [v[col] for v in by_task]
                    for side in (name,name+'_'+r['family']):
                        stats[f'{mode}/{arm}/{side}'].update(
                            jobs=1,all_correct=int(all(m==1 for m in values)),
                            job_error=int(any(not m&1 for m in values)))
    check(not other and checks['events']==1350)
    for mode in MODES:
        for name,n in zip(c.NUM,(8880,675)):
            for arm in ARMS:
                check(stats[f'{mode}/{arm}/{name}']['n']==n)
    return dict(cells=stats,readiness=checks)


def archive(folder,root,raw):
    totals = defaultdict(Counter)
    limits = defaultdict(lambda:bounds.extrema([],[],[]))
    groups = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,r in enumerate(source):
            labels,pairs,first,(known,joint,info) = s.evaluation(r,part)
            for mode in MODES:
                rows = c.decode(raw.pop(f'{part}/{i}/{mode}'))
                check(info['n']==len(rows))
                base = [v[0] for v in rows]
                for arm,col in zip(ARMS if part=='r08b' else ARMS[:2],zip(*rows,strict=True),strict=True):
                    name = f'{part}/{mode}/{arm}'
                    cells = groups[name]
                    metric = bounds.extrema(known,joint,col)
                    full = all(z[4][0] for z in metric)
                    passed = full and all(map(bounds.robust,metric))
                    delta = Counter(change(known,joint,base,col))
                    delta.update(n=len(rows),unresolved=len(rows)-len(labels),
                                 changed=sum(x!=y for x,y in zip(base,col,strict=True)),
                                 complete=int(full),passed=int(passed))
                    totals[name].update(delta)
                    runs[name].append(dict(measures=delta,margins=[bounds.margins(z[0])[0:1]+
                                             bounds.margins(z[2])[1:] for z in metric]))
                    bounds.integrate(limits[name],metric)
                    for j,q in labels:
                        b.tally(cells[f'q{q}'],col[j],q,base[j])
                        b.tally(cells['known'],col[j],q,base[j])
                        if j in first:
                            b.tally(cells['first'],col[j],q,base[j])
                        if q and col[j]==1:
                            cells[f'q{q}'].update(routine=1,correct_to_routine=int(base[j]==1<<q))
                    for q,l,u in pairs:
                        success = col[l]==1 and col[u]==1<<q
                        old = base[l]==1 and base[u]==1<<q
                        for kind in ('pairs',f'pair_q{q}'):
                            cells[kind].update(n=1,correct=int(success),gain=int(success and not old),
                                               loss=int(old and not success))
        print(part,flush=True)
    check(not raw)
    for name,stats in totals.items():
        part,mode,arm = name.split('/')
        cells=groups[name]
        check(stats['n']==(6088 if part=='r08b' else a.N[part]))
        check(stats['n']==stats['unresolved']+cells['known']['n'])
        if part=='r08b':
            check(cells['pairs']['n']==524 and cells['first']['n']==93)
            if arm=='original':
                check(cells['known']['correct']==dict(clean=5609,both_bursts=5465)[mode])
    return {k:dict(totals=totals[k],cells=groups[k],bounds=bounds.summarize(limits[k]),
                   runs=runs[k]) for k in totals}


def score(folder,root):
    raw,other = sealed()
    cases = ordinary(raw,other)
    return dict(seal=LOCK,extra=SECOND,script=digest(Path(__file__)),ordinary=cases,
                archive=archive(folder,root,raw),corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,score(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
