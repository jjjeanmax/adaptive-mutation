"""Score signed-off forecasts. Reference assignment happens only at this stage."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture222b as b
from capture222b import h, a, HERE, check, verify_or_write
import score221 as prev
from phase_request_handler_history import (ALL, OPEN, FORWARD, READ_REMOTE, handler)

LOCK = '03b50b013f3fc709d742062da6fd1358e32e24420355fd9ee417db5946917344'
CONTROL = '05623af23bfca800df5e596c9b13312a4511f438e050b001c08053bb43700246'
METHODS = h.METHODS+b.METHODS
STAGES = (OPEN,FORWARD,READ_REMOTE)
NAMES = ('unknown','describe','catalog','open','forward','remote','unmapped')


def assembled(one,two):
    check(len(one)==len(two))
    for main,other in zip(zip(*[iter(one)]*5,strict=True),zip(*[iter(two)]*5,strict=True),strict=True):
        check(other[:2]==(0,ALL))
        row = main+other[2:]
        check(all(1<=x<=ALL for x in row))
        yield row


def observations(rec):
    times = [r['time_s'] for r in rec['truth']]
    for t,index,e in a.ARCH.p.events(rec):
        if e['target']!='peer':
            key = bisect_right(times,t)-1,e['method'],e['target'],e['path']
            yield key,handler(e['method'],e['path'])


def paired(refs,features):
    groups = defaultdict(lambda:([],[]))
    for j,((lane,y,q,onset,unused),(op,kind)) in enumerate(zip(refs,features,strict=True)):
        if lane is not None and q:
            groups[q,op][lane].append(j)
    for (q,_),sides in groups.items():
        for left,right in zip(*sides):
            yield q,left,right


def tally(cell,mask,y,baseline):
    truth = 1<<y
    correct = mask==truth
    excluded = not mask&truth
    cell['n'] += 1
    cell['correct'] += int(correct)
    cell['excluded'] += int(excluded)
    cell['wrong'] += int(excluded and mask.bit_count()==1)
    cell['ambiguous'] += int(mask.bit_count()>1)
    cell['gain'] += int(correct and baseline!=truth)
    cell['loss'] += int(not correct and baseline==truth)
    cell['new_errors'] += int(excluded and bool(baseline&truth))


def grade(refs,features,outputs):
    cells = defaultdict(Counter)
    for (lane,y,q,onset,_),(_,kind),row in zip(refs,features,outputs,strict=True):
        if lane is None:
            for name,mask in zip(METHODS,row,strict=True):
                cell = cells[name+'/unresolved']
                cell['n'] += 1
                cell['single'] += int(mask.bit_count()==1)
            continue
        tags = ['all',f'q{y}']
        if onset:
            tags.append(f'{onset}_q{y}')
        if kind in STAGES:
            tags.append(f'{NAMES[kind]}_q{y}')
        for name,mask in zip(METHODS,row,strict=True):
            for tag in tags:
                tally(cells[name+'/'+tag],mask,y,row[0])
    for prefix,pairs in [('same',paired(refs,features)),('pairs',prev.pairs(refs))]:
        for q,left,right in pairs:
            for k,name in enumerate(METHODS):
                cell = cells[f'{name}/{prefix}_q{q}']
                x,z = outputs[left][k],outputs[right][k]
                cell.update(n=1,both=int(x==1 and z==1<<q),routine_excluded=int(not x&1),
                            target_excluded=int(not z&(1<<q)),same_answer=int(x==z))
    return cells

def audit(folder):
    main,other = json.loads(h.SEAL.read_bytes()),json.loads(b.SEAL.read_bytes())
    check(verify_or_write(h.SEAL,main,False)==LOCK and main['pins']==h.pins())
    check(verify_or_write(b.SEAL,other,False)==CONTROL and other['pins']==b.pins())
    check(main['methods']==list(h.METHODS) and other['columns'][2:]==list(b.METHODS))
    old = json.loads((HERE/'score221.json').read_bytes())
    check(old['script']==a.c.digest(HERE/'score221.py') and old['seal']==prev.LOCK)
    total = defaultdict(Counter)
    runs = defaultdict(Counter)
    distributions = Counter()
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(prev.reference(rec))
            features = list(observations(rec))
            for (lane,y,q,onset,_),(_,kind) in zip(refs,features,strict=True):
                distributions[f'{part}/{lane}/{NAMES[kind]}/{y}'] += 1
            for mode in h.MODES:
                key = f'{part}/{i}/{mode}'
                values = list(assembled(h.decode(main['jobs'].pop(key)),
                                        h.decode(other['jobs'].pop(key))))
                cells = grade(refs,features,values)
                for name,cell in cells.items():
                    target = f'{part}/{mode}/{name}'
                    total[target].update(cell)
                    if '/q' in name or name.endswith('/all'):
                        n,ok,bad = cell['n'],cell['correct'],cell['excluded']
                        runs[target].update(n=1,passing=int(5*ok>=4*n and 20*bad<=n),
                                            any_exclusion=int(bad!=0))
            check(len(features)==len(refs))
        print(part,flush=True)
    check(not main['jobs'] and not other['jobs'])
    for part in a.PARTS:
        for mode in h.MODES:
            for name in METHODS:
                key = f'{part}/{mode}/{name}/'
                n = total[key+'all']['n']
                check(n+total[key+'unresolved']['n']==a.N[part])
                check(sum(total[key+f'q{k}']['n'] for k in range(6))==n)
                for q in range(6):
                    row = total[key+f'q{q}']
                    check(row['correct']+row['ambiguous']+row['wrong']==row['n'])
                    if name=='old':
                        previous = old['rows'][f"{part}/{mode.removeprefix('both_')}/mix/q{q}"]
                        check(all(previous[k]==row[k] for k in ('n','correct','excluded','wrong','ambiguous')))
    return dict(rows=total,runs=runs,distribution=distributions,predictions=LOCK,control=CONTROL,
                script=a.c.digest(Path(__file__)),live=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'score222.json',result,len(sys.argv)==3))
