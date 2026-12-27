"""Audit the post-hoc scope restriction. Reuse 247's label definitions only."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import capture247e as trial
from capture247e import HERE,a,c,MODES,check,digest,verify_or_write,prev
from score247 import b,s,bounds,change

OUT = HERE/'score247e.json'
LOCK = '3a17f02038e15d61d574aae18841dea13e2fd994646a923be492a14dea13faa4'


def sealed():
    check(digest(trial.OUT)==LOCK)
    raw = json.loads(trial.OUT.read_bytes())
    check(raw['pins']==trial.pins() and raw['corporate'] is raw['delivery'] is None)
    check(raw['arms']==['original','domain','exact','merged'] and raw['legacy_last']=='extended')
    return raw


def ordinary(data,arms):
    cells = defaultdict(Counter)
    for name in c.NUM:
        runs = json.loads((HERE/(name+'.json')).read_bytes())['runs']
        for i,rec in enumerate(runs):
            family = name+'_'+rec['family']
            for mode in MODES:
                rows = c.decode(data.pop(f'{name}/{i}/{mode}'))
                opened = 0
                masks = []
                for action,row in zip(rec['events'],rows,strict=True):
                    if action[2]==c.OPEN and action[3]==200:
                        opened+=1
                        first=True
                    if not action[4]:
                        continue
                    check(opened>0)
                    masks.append(row)
                    scope = 'repeat' if opened>1 else 'initial'
                    support = 'known' if row[4] else 'new'
                    keys = [name,name+'_'+scope,name+'_'+support,family,family+'_'+scope,
                            family+'_'+scope+'_'+support]
                    if first:
                        keys.append(name+'_first_'+scope)
                    if name=='ordinary247c':
                        tag = name+'_unavailable_'+str(rec['failures'])
                        keys.append(tag)
                        if first:
                            keys.append(tag+'_first_'+scope)
                    first=False
                    for arm,mask in zip(arms,row[:4],strict=True):
                        for key in keys:
                            z = cells[f'{mode}/{arm}/{key}']
                            b.tally(z,mask,0,row[0])
                            if mask.bit_count()==1:
                                z[f'q{mask.bit_length()-1}']+=1
                for index,arm in enumerate(arms):
                    for side in (name,family):
                        cells[f'{mode}/{arm}/{side}'].update(
                            jobs=1,all_correct=int(all(row[index]==1 for row in masks)),
                            job_error=int(any(not row[index]&1 for row in masks)))
    return cells


def archive(folder,root,data,arms):
    total = defaultdict(Counter)
    limits = defaultdict(lambda:bounds.extrema([],[],[]))
    results = defaultdict(lambda:defaultdict(Counter))
    all_runs = defaultdict(list)
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        order = arms if part=='r08b' else arms[:3]+['extended']
        for i,rec in enumerate(source):
            labels,pairs,first,(known,joint,info) = s.evaluation(rec,part)
            for mode in MODES:
                rows = c.decode(data.pop(f'{part}/{i}/{mode}'))
                check(info['n']==len(rows))
                base = [v[0] for v in rows]
                for arm,col in zip(order,zip(*rows,strict=True),strict=True):
                    name = f'{part}/{mode}/{arm}'
                    cells = results[name]
                    metric = bounds.extrema(known,joint,col)
                    full = all(z[4][0] for z in metric)
                    passed = full and all(map(bounds.robust,metric))
                    delta = Counter(change(known,joint,base,col))
                    delta.update(n=len(rows),unresolved=len(rows)-len(labels),
                                 changed=sum(x!=y for x,y in zip(base,col,strict=True)),
                                 complete=int(full),passed=int(passed))
                    total[name].update(delta)
                    bounds.integrate(limits[name],metric)
                    all_runs[name].append(delta)
                    for j,q in labels:
                        b.tally(cells[f'q{q}'],col[j],q,base[j])
                        b.tally(cells['known'],col[j],q,base[j])
                        if j in first:
                            b.tally(cells['first'],col[j],q,base[j])
                    for q,l,u in pairs:
                        success = col[l]==1 and col[u]==1<<q
                        old = base[l]==1 and base[u]==1<<q
                        for kind in ('pairs',f'pair_q{q}'):
                            cells[kind].update(n=1,correct=int(success),gain=int(success and not old),
                                               loss=int(old and not success))
        print(part,flush=True)
    check(not data)
    return {k:dict(totals=total[k],cells=results[k],bounds=bounds.summarize(limits[k]),
                   runs=all_runs[k]) for k in total}


def score(folder,root):
    d = sealed()
    cases = ordinary(d['records'],d['arms'])
    history = archive(folder,root,d['records'],d['arms'])
    old = json.loads(prev.OUT.read_bytes())
    check(old['seal']==prev.LOCK and old['script']==digest(Path(prev.__file__)))
    for k,out in history.items():
        if k.endswith(('/original','/extended')):
            check(out['totals']==old['archive'][k]['totals'])
            check(out['cells']['known']==old['archive'][k]['cells']['known'])
    for k,out in cases.items():
        if '/original/' in k:
            check(out==old['ordinary']['cells'][k])
    return dict(seal=LOCK,script=digest(Path(__file__)),archive=history,ordinary=cases,
                union=d['counts'],delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,score(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
