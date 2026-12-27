"""Audit only. Client bindings and scenario boundaries are read after freezing."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import capture222c as f
from capture222c import HERE, SEAL, METHODS, MODES, check, a, verify_or_write
from score138 import reference
from score199 import groups
from score222 import tally

LOCK = '98cf58845715850ef47a10ebbf60b88a4ccd52692d9ff03d7933de79bf960205'


def decode(info):
    body,n,digest = info
    raw = zlib.decompress(b64decode(body,validate=True))
    check(a.pin(raw)==digest and len(raw)==n*len(METHODS) and all(1<=x<=63 for x in raw))
    return list(zip(*[iter(raw)]*len(METHODS),strict=True))


def grade(refs,answers):
    pairs,first = groups(refs)
    cells = defaultdict(Counter)
    for i,(ref,choices) in enumerate(zip(refs,answers,strict=True)):
        at,end,actor,y,prior,edge,state,index,sig,returned = ref
        for j,(name,mask) in enumerate(zip(METHODS,choices,strict=True)):
            baseline = choices[j-j%6+2+j%2]
            for tag in ('all',f'q{y}',('edge' if edge else 'inside')+f'_q{y}'):
                tally(cells[name+'/'+tag],mask,y,baseline)
            tally(cells[name+f'/previous_q{prior}'],mask,prior,baseline)
            if i in first:
                tally(cells[name+f'/strict_q{y}'],mask,y,baseline)
            if actor=='legit' and state:
                tally(cells[name+f'/concurrent_q{state}'],mask,y,baseline)
            if mask==1<<y:
                cells[name+'/all']['zero_return_margin'] += int(returned==at)
    for q,left,right,verb in pairs:
        for i,name in enumerate(METHODS):
            x,z = answers[left][i],answers[right][i]
            for tag in ('same',f'same_q{q}'):
                cells[name+'/'+tag].update(n=1,both=int(x==1 and z==1<<q),
                    routine_excluded=int(not x&1),target_excluded=int(not z&(1<<q)))
    return cells


def audit(root):
    doc = json.loads(SEAL.read_bytes())
    check(verify_or_write(SEAL,doc,False)==LOCK and doc['pins']==f.pins())
    check(doc['methods']==list(METHODS))
    total = defaultdict(Counter)
    runs = defaultdict(Counter)
    for i,rec in enumerate(f.m.source(root)):
        refs = reference(rec)
        rows = f.m.incoming(rec)
        check(len(rows)==len(refs))
        for ref,(_,(_,_,(svc,path),verb),_) in zip(refs,rows,strict=True):
            check(ref[8][:3]==(svc,path,verb))
        for mode in MODES:
            cells = grade(refs,decode(doc['jobs'].pop(f'{i}/{mode}')))
            for name,cell in cells.items():
                target = mode+'/'+name
                total[target].update(cell)
                if '/q' in name or name.endswith('/all'):
                    n,ok,bad = cell['n'],cell['correct'],cell['excluded']
                    runs[target].update(n=1,passing=int(5*ok>=4*n and 20*bad<=n),
                                        any_exclusion=int(bad!=0))
    check(not doc['jobs'])
    for mode in MODES:
        for name in METHODS:
            k = f'{mode}/{name}/'
            check(total[k+'all']['n']==6088)
            check([total[k+f'q{q}']['n'] for q in range(6)]==[4337,760,405,352,157,77])
            check(total[k+'strict_q1']['n']==28 and total[k+'same_q4']['n']==20)
            check(sum(total[k+f'previous_q{q}']['n'] for q in range(6))==6088)
            check(sum(total[k+f'edge_q{q}']['n']+total[k+f'inside_q{q}']['n']
                      for q in range(6))==6088)
    return dict(rows=total,runs=runs,predictions=LOCK,script=a.c.digest(Path(__file__)),
                live=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'score222c.json',result,len(sys.argv)==3))
