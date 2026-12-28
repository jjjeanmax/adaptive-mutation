"""Compare sealed conditional forecasts. Do not assign unresolved calls independently."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
import json

import score232e as allocation
from score292 import bounds,passed,s
import capture293 as trial
from capture293 import HERE, a, rule, pc, c, check, verify_or_write, old

OUT = HERE/'score293.json'
NAMES = ('joint','both',*trial.NAMES,'matched','swapped',
         'restored','restored_preferred','restored_equal','restored_matched','restored_swapped')


def masks(row,ctrl,lane):
    def group(offset):
        x,y,mix,hard,avg = row[offset:offset+5]
        if lane is None:
            return mix,hard,avg,mix,mix
        return mix,hard,avg,(x,y)[lane] or mix,(y,x)[lane] or mix
    return ctrl[1],ctrl[2],*group(0),*group(5)


def calibration(summary,row,q):
    summary['count']['known']+=1
    if not any(row[11:]):
        return
    summary['count']['common']+=1
    for name,p in zip(trial.NAMES,(row[11:17],row[17:23],row[23:29]),strict=True):
        top = max(p)
        bin_id = min(9,top*10//pc.SCALE)
        err = sum((x-pc.SCALE*int(i==q))**2 for i,x in enumerate(p))
        summary[f'{name}/{bin_id}'].update(n=1,correct=int(p.index(top)==q),
            confidence=top,brier=err,ties=int(p.count(top)>1))


def diagnostics(bins):
    out = {}
    for name in trial.NAMES:
        cells = [bins[f'{name}/{i}'] for i in range(10)]
        n = sum(cell['n'] for cell in cells)
        check(n==bins['count']['common'])
        out[name] = dict(n=n,brier=sum(v['brier'] for v in cells)/(pc.SCALE**2*n) if n else None,
            ece=sum(abs(v['correct']*pc.SCALE-v['confidence']) for v in cells)/(pc.SCALE*n) if n else None,
            ties=sum(v['ties'] for v in cells))
    return out


def evaluate(rec,part):
    if part=='r08b':
        r = s.reference(rec)
        pairs,first = s.groups(r)
        return ([(i,x[3],None) for i,x in enumerate(r)],[],None,
                [(q,j,k) for q,j,k,_ in pairs],first,r)
    refs = list(s.b.prev.reference(rec))
    known,linked = allocation.split(rec,refs)
    return ([(i,refs[i][1],lane) for i,lane in known],linked,refs,
            list(s.b.paired(refs,list(s.b.observations(rec)))),
            {i for i,x in enumerate(refs) if x[3]=='strict'},None)


def linked_limits(fixed,linked,refs,branches,col):
    # For each allowed joint assignment count the chosen mask for THAT owner.
    limits = [[v.copy() for _ in bounds.FIELDS] for v in fixed]
    inc = [v[3] for v in fixed]
    for v in limits:
        for t in v:
            t.pop()
    for ids,cases in linked:
        considered = {0,*(refs[i][2] for i in ids)}
        possible = {q:[] for q in considered}
        for owners in cases:
            cells = {q:[0,0,0,0] for q in considered}
            for i,lane in zip(ids,owners,strict=True):
                q = lane*refs[i][2]
                row = branches[i,lane]
                mask = row[col]
                bounds.add(cells[q],bounds.contribution(q,mask))
                cells[q][3] += int(bool(row[1]&1<<q))-int(bool(mask&1<<q))
            for q,v in cells.items():
                possible[q].append(v)
        for q,choices in possible.items():
            inc[q] += max(t[3] for t in choices)
            for k,acc in enumerate(limits[q]):
                bounds.add(acc,min((v[:3] for v in choices),key=lambda v:(bounds.objective(v,k),v)))
    return limits,inc


def measure(ref,rows,baseline,totals,bins,runs):
    known,linked,refs,pairs,first,clock = ref
    n = len(rows)
    check(len(baseline)==n==len(known)+sum(len(ids) for ids,_ in linked))
    choices = {}
    for i,q,lane in known:
        row = rows[i]
        if clock is not None:
            lane = row[10] if row[10]<2 else None
            bins['count']['present' if lane is not None else 'absent']+=1
            if lane is not None:
                check(row[lane] and row[lane+5])
        else:
            check(row[10]==2 and row[lane] and row[lane+5])
        choices[i]=masks(row,baseline[i],lane)
        calibration(bins,row,q)
    branches = {}
    for ids,cases in linked:
        for owners in cases:
            for i,lane in zip(ids,owners,strict=True):
                check(rows[i][lane] and rows[i][lane+5])
                branches[i,lane]=masks(rows[i],baseline[i],lane)
    summary = {}
    for col,name in enumerate(NAMES):
        tab = totals[name]
        cells = tab['cells']
        fixed = [[0,0,0,0] for _ in range(6)]
        for i,q,_ in known:
            row = choices[i]
            z,prior = row[col],row[1]
            bounds.add(fixed[q],bounds.contribution(q,z))
            fixed[q][3]+=int(bool(prior&1<<q))-int(bool(z&1<<q))
            s.b.tally(cells['q'+str(q)],z,q,prior)
            if i in first:
                s.b.tally(cells['first'],z,q,prior)
            if clock is not None:
                ts = clock[i]
                pos = ts[0]<ts[1]
                cells['timing'].update(n=1,positive=int(pos),correct=int(pos and z==1<<q))
                s.b.tally(cells['other_q'+str(ts[4])],z,ts[4],prior)
                s.b.tally(cells['linked' if rows[i][10]<2 else 'unlinked'],z,q,prior)
        for q,j,k in pairs:
            now = choices[j][col]==1 and choices[k][col]==1<<q
            was = choices[j][1]==1 and choices[k][1]==1<<q
            for key in ('pairs','pair_q'+str(q)):
                cells[key].update(n=1,correct=int(now),gain=int(now and not was),
                                  loss=int(was and not now))
        limits,inc = linked_limits(fixed,linked,refs,branches,col)
        bounds.integrate(tab['limits'],limits)
        for q,g in enumerate(inc):
            tab['growth'][q] += g
        full = all(v[4][0] for v in limits)
        ok = bool(passed(limits))
        summary[name]=[int(full),int(ok)]
        tab['counts'].update(n=n,runs=1,unresolved=n-len(known),complete=int(full),passed=int(ok))
    runs.append(summary)


def grade(folder,root):
    pred = json.loads(trial.OUT.read_bytes())
    raw = json.loads(old.trial.OUT.read_bytes())
    prior = json.loads(old.OUT.read_bytes())
    check(a.c.digest(old.trial.OUT)==prior['forecast']==trial.SOURCE)
    check(pred['pins']==trial.pins() and pred['n']==458500)
    tags = {}
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = {m:({name:dict(cells=defaultdict(Counter),growth=[0]*6,counts=Counter(),
                    limits=bounds.extrema([],[],[])) for name in NAMES},defaultdict(Counter),[])
                    for m in c.MODES}
        for i,rec in enumerate(source):
            ref = evaluate(rec,part)
            for mode in c.MODES:
                key = f'{part}/{i}/{mode}'
                rows = trial.decode(pred['records'].pop(key))
                ctrl = old.decode(raw['records'].pop(key))
                measure(ref,rows,ctrl,*tables[mode])
        for mode,(data,bins,runs) in tables.items():
            tag = f'{part}/{mode}'
            for k,v in data.items():
                v['passed'] = bool(passed(v['limits']))
                for q in range(6):
                    v['cells']['known'].update(v['cells'][f'q{q}'])
                if k in ('joint','both'):
                    prev = prior['conditions'][tag]['methods'][k]
                    check(v['limits']==prev['limits'] and v['passed']==prev['passed'])
                    for field in ('first','pairs',*[f'q{i}' for i in range(6)]):
                        for stat in ('n','correct') if field=='pairs' else ('n','correct','excluded'):
                            check(v['cells'][field][stat]==prev['cells'][field][stat])
            tags[tag]=dict(methods=data,bins=bins,calibration=diagnostics(bins),runs=runs)
        print(part,flush=True)
    check(not pred['records'] and not raw['records'])
    totals = {}
    for name in NAMES:
        cell = defaultdict(Counter)
        conditions = 0
        count = Counter()
        for row in tags.values():
            item = row['methods'][name]
            for k,v in item['cells'].items():
                cell[k].update(v)
            conditions+=item['passed']
            count.update(item['counts'])
        check(cell['known']['n']==453636 and count['unresolved']==4864)
        check(cell['timing']['positive']==800 and cell['pairs']['n']==48006)
        totals[name]=dict(cells=cell,counts=count,conditions=conditions)
    base = totals['both']
    for k,item in totals.items():
        criteria = dict(conditions=item['conditions']>base['conditions'],
            pairs=item['cells']['pairs']['correct']>base['cells']['pairs']['correct'],
            first=item['cells']['first']['correct']>=base['cells']['first']['correct'],
            no_growth=all(max(v['methods'][k]['growth'])<=0 for v in tags.values()))
        item.update(checks=criteria,passed=all(criteria.values()))
    return dict(forecast=a.c.digest(trial.OUT),source=prior['forecast'],conditions=tags,
                totals=totals,main='restored',external=None,measured_delivery=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,grade(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
