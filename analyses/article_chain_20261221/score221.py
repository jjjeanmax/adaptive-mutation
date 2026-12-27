"""Grade only after all predictions in the requested archive match the seal."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture221 as a
from capture221 import HERE, SEAL, check, c, verify_or_write

LOCK = '9b4c0671eb425d11a78a2fc84ab36aec1a0113acd5d5c4f03841556dcb88fa0f'


def reference(rec):
    """Match the conditional aggregate from 135. Unknown ownership has no label."""
    labels = a.ARCH.p.targets(rec)
    times = [r['time_s'] for r in rec['truth']]
    first,unclear = set(),set()
    check(all(u['state']!=v['state'] for u,v in zip(rec['truth'],rec['truth'][1:])))
    for t,index,e in a.ARCH.p.events(rec):
        if e['target']=='peer':
            continue
        slot = bisect_right(times,t)-1
        check(slot>=0)
        lane,global_q = labels[index]
        check(global_q==rec['truth'][slot]['state'])
        # Received is registration of a formed response. Never a dispatch timestamp.
        check(e['occurred_s']<t and times[slot]<t and e['occurred_s']>=times[slot])
        if lane is None:
            unclear.add(slot)
        onset = None
        if lane==1 and slot not in first:
            onset = 'initial' if slot==0 else ('unclear' if slot in unclear else 'strict')
        if lane==1:
            first.add(slot)
        y = (global_q if lane else 0) if lane is not None else None
        same = (slot,global_q,e['target'],e['path'],e['bytes'])
        eligible = global_q and lane is not None and e['method']=='GET' and e['status']==200
        yield lane,y,global_q,onset,same if eligible else None


def pairs(refs):
    grouped = defaultdict(lambda:([],[]))
    for j,(lane,y,q,first,key) in enumerate(refs):
        if key is not None:
            grouped[key][lane].append(j)
    for (_,q,*_),slots in grouped.items():
        for left,right in zip(*slots):
            yield q,left,right


def tally(cell,mask,owner,lane,y,baseline):
    truth = 1<<y
    correct = mask==truth
    excluded = not mask&truth
    wrong_owner = not owner&(1<<lane)
    cell.update(n=1,correct=int(correct),excluded=int(excluded),
                wrong=int(excluded and mask.bit_count()==1),ambiguous=int(mask.bit_count()>1),
                right_owner=int(owner==1<<lane),wrong_owner=int(wrong_owner),
                owner_unknown=int(owner==3),right_despite_wrong=int(correct and wrong_owner),
                gained=int(correct and baseline!=truth),lost=int(not correct and baseline==truth),
                new_errors=int(excluded and bool(baseline&truth)))


def grade(refs,raw):
    cells = defaultdict(Counter)
    predictions = list(zip(*[iter(raw)]*4,strict=True))
    for (lane,y,q,onset,_),choices in zip(refs,predictions,strict=True):
        check(choices[3] in (1,2,3) and all(1<=x<=63 for x in choices[:3]))
        for name,value in zip(a.METHODS,choices[:3],strict=True):
            if lane is None:
                cell = cells[name+'/unresolved']
                cell.update(n=1,single=int(value.bit_count()==1))
                cells[name+'/possible_q0']['n'] += 1
                if not q:
                    cells[name+'/unresolved_but_q0'].update(n=1,correct=int(value==1),
                                                            excluded=int(not value&1))
                if q:
                    cells[f'{name}/possible_q{q}']['n'] += 1
                continue
            tags = ['all',f'q{y}']
            if onset:
                tags += ['first_known',f'first_known_q{y}',onset,f'{onset}_q{y}']
            if q and not lane:
                tags += ['concurrent_routine']
            for tag in tags:
                tally(cells[name+'/'+tag],value,choices[3],lane,y,choices[0])
    for q,left,right in pairs(refs):
        for i,name in enumerate(a.METHODS):
            for tag in ('pairs',f'pairs_q{q}'):
                cells[name+'/'+tag].update(n=1,both=int(predictions[left][i]==1 and
                                                       predictions[right][i]==1<<q))
    return cells


def audit(folder):
    seal = json.loads(SEAL.read_bytes())
    check(verify_or_write(SEAL,seal,False)==LOCK and seal['pins']==a.pins())
    model = json.loads(a.MODEL.read_bytes())
    total,per = defaultdict(Counter),{}
    for part in a.PARTS:
        runs,jobs = a.forecasts(folder,part,model,mirror=False)
        for tag,value in a.fingerprint(jobs).items():
            check(value==seal['jobs'].pop(tag))
        for i,rec in enumerate(runs):
            refs = list(reference(rec))
            intervals = Counter(item['state'] for item in rec['truth'][1:])
            for mode in a.MODES:
                key = f'{part}/{i}/{mode}'
                raw,reason,limit = jobs.pop(key)
                cells = grade(refs,raw)
                for q,n in intervals.items():
                    cell = total[f'{part}/{mode}/transitions/q{q}']
                    strict = cells.get(f'mix/strict_q{q}',{}).get('n',0)
                    unclear = cells.get(f'mix/unclear_q{q}',{}).get('n',0)
                    check(n>=strict+unclear)
                    cell.update(n=n,strict=strict,unclear=unclear,no_link=n-strict-unclear)
                total[f'{part}/{mode}/availability'].update(
                    hidden=sum(a.ARCH.m.losses(len(refs),mode,i)),direct=len(refs))
                for name,cell in cells.items():
                    total[f'{part}/{mode}/{name}'].update(cell)
                per[key] = {k:[v['n'],v['correct'],v['excluded']]
                            for k,v in cells.items() if k.startswith('mix/q') or k=='mix/all'}
        check(not jobs)
        print(part,flush=True)
    check(not seal['jobs'])
    for part in a.PARTS:
        for mode in a.MODES:
            for name in a.METHODS:
                k = f'{part}/{mode}/{name}/'
                n = total[k+'all']['n']
                check(n+total[k+'unresolved']['n']==a.N[part])
                check(sum(total[k+'q'+str(i)]['n'] for i in range(6))==n)
                for i in range(6):
                    cell = total[k+f'q{i}']
                    cell['n_upper'] = cell['n']+total[k+f'possible_q{i}']['n']
                    if i==0:
                        extra = total.get(k+'unresolved_but_q0',Counter())
                        total[k+'phase_only_q0'] = dict(n=cell['n']+extra['n'],
                            correct=cell['correct']+extra['correct'],
                            excluded=cell['excluded']+extra['excluded'])
                    check(cell['correct']+cell['wrong']+cell['ambiguous']==cell['n'])
                    check(cell['right_owner']+cell['wrong_owner']+cell['owner_unknown']==cell['n'])
    return dict(seal=LOCK,script=c.digest(Path(__file__)),rows=total,mix_runs=per,
                corporate=None,live=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'score221.json',result,len(sys.argv)==3))
