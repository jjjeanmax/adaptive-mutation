"""Join pre-registered outputs to reference cases and test their scope."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture221c as h
from capture221c import HERE, a, c, check, verify_or_write
import score221 as s

LOCK = '8f6992e166e22a28c9a1c61fd1ac11cf532924dabeaaf177660bef43956c8d66'


def grade(refs,raw):
    cells = defaultdict(Counter)
    predictions = list(zip(*[iter(raw)]*4,strict=True))
    for (lane,y,q,onset,_),choices in zip(refs,predictions,strict=True):
        check(all(1<=x<=63 for x in choices))
        for name,value in zip(h.METHODS,choices,strict=True):
            if lane is None:
                cells[name+'/unresolved'].update(n=1,single=int(value.bit_count()==1))
                cells[name+'/possible_q0']['n'] += 1
                if q:
                    cells[f'{name}/possible_q{q}']['n'] += 1
                continue
            tags = ['all',f'q{y}']
            if onset:
                tags += ['first_known',f'first_known_q{y}',onset,f'{onset}_q{y}']
            if q and not lane:
                tags += ['concurrent_routine']
            base = choices[0]
            truth = 1<<y
            exact = value==truth
            excluded = not value&truth
            for tag in tags:
                cells[name+'/'+tag].update(n=1,correct=int(exact),excluded=int(excluded),
                    ambiguous=int(value.bit_count()>1),wrong=int(excluded and value.bit_count()==1),
                    gained=int(exact and base!=truth),lost=int(not exact and base==truth),
                    new_errors=int(excluded and bool(base&truth)))
    for q,left,right in s.pairs(refs):
        for i,name in enumerate(h.METHODS):
            for tag in ('pairs',f'pairs_q{q}'):
                cells[name+'/'+tag].update(n=1,both=int(predictions[left][i]==1 and
                                                       predictions[right][i]==1<<q))
    return cells


def audit(folder):
    seal = json.loads(h.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,seal,False)==LOCK and seal['pins']==h.pins())
    prior = json.loads((HERE/'score221.json').read_bytes())
    check(prior['seal']==s.LOCK and prior['script']==c.digest(HERE/'score221.py'))
    total,per = defaultdict(Counter),{}
    for part in a.PARTS:
        runs,jobs = h.forecasts(folder,part)
        for tag,value in h.fingerprint(jobs).items():
            check(value==seal['jobs'].pop(tag))
        for i,rec in enumerate(runs):
            refs = list(s.reference(rec))
            for mode in a.MODES:
                key = f'{part}/{i}/{mode}'
                cells = grade(refs,jobs.pop(key))
                for name,cell in cells.items():
                    total[f'{part}/{mode}/{name}'].update(cell)
                per[key] = {k:[v['n'],v['correct'],v['excluded'],v['ambiguous']]
                            for k,v in cells.items() if '/q' in k or k.endswith('/all')}
        check(not jobs)
        print(part,flush=True)
    check(not seal['jobs'])
    for part in a.PARTS:
        for mode in a.MODES:
            for name in h.METHODS:
                k = f'{part}/{mode}/{name}/'
                n = total[k+'all']['n']
                check(n+total[k+'unresolved']['n']==a.N[part])
                check(sum(total[k+'q'+str(i)]['n'] for i in range(6))==n)
                for i in range(6):
                    cell = total[k+f'q{i}']
                    cell['n_upper'] = cell['n']+total[k+f'possible_q{i}']['n']
                    check(cell['correct']+cell['wrong']+cell['ambiguous']==cell['n'])
    for key,cell in total.items():
        if '/old/' in key:
            previous = prior['rows'][key.replace('/old/','/mix/')]
            for field in ('n','correct','excluded','ambiguous','both','wrong','n_upper','single'):
                check(cell.get(field)==previous.get(field))
    return dict(seal=LOCK,script=c.digest(Path(__file__)),rows=total,runs=per,
                corporate=None,live=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'score221c.json',result,len(sys.argv)==3))
