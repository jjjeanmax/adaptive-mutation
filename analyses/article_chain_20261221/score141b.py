"""See PLAN141B. Compare two preselected transition windows."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import transition141 as tr
from transition141 import p, read, save, digest, check, HERE, s
from phase_request_transition import Transition, ServiceCall, Query, ALL

PIN = '59206e27e1e41c405d137cb75150038d595204691e566609d0edcb9f5b2f7514'


def counterexamples():
    results = {}
    for q in (3,5):
        history = Transition()
        for i in range(4):
            task = Query(str(i),'s',0 if q==3 else i%2,'POST')
            obs = ('auth',i==3) if q==3 else ('flow',True) if i%2 else (None,None)
            history.commit(i,(ServiceCall(task,'s',*obs),))
        call = Query('new','s',2,'GET')
        for n in (2,12):
            value = history.refine(4,call,ALL,n)
            results[f'q{q}/{n}'] = dict(value=value,correct_if_routine=value==1,
                                         correct_if_active=value==1<<q)
    return results


def assess(root):
    check(digest(HERE/'transitions141.json')==PIN)
    t = read('transitions141')
    check(t['pins']==tr.pins())
    tape = p.unpack(t['tape'])
    check(p.sha256(p.pack(tape)).hexdigest()==t['sha256'])
    _,aux = s.sealed()
    partial = s.b.tape()
    groups = defaultdict(Counter)
    changes = defaultdict(Counter)
    pairs = defaultdict(Counter)
    p.provenance(root)
    for i,r in enumerate(p.m.source(root)):
        ref = s.ref.reference(r)
        for mode in ('clean',*s.a.MODES):
            union = [r[0] for r in partial[f'r08b/{i}'][mode]]
            base = aux[f'{mode}/both/{i}'] if mode!='clean' else union
            for src in ('wrong','lost'):
                check(tape.pop(f'{mode}/{src}/{i}')==[[v,v] for v in union])
            two,twelve = zip(*tape.pop(f'{mode}/both/{i}'),strict=True)
            for name,masks in (('base',base),('early',two),('long',twelve)):
                for original,new,x in zip(base,masks,ref,strict=True):
                    check(new & original == new and new>0)
                    q = x[3]
                    for tag in ('all',f'q{q}','edge' if x[5] else 'inner',f'client_{x[2]}'):
                        s.compare(groups[f'{mode}/{name}/{tag}'],new,original,q)
                    if new!=original:
                        changes[f'{mode}/{name}'][f'q{q}_to_q{new.bit_length()-1}'] += 1
                for q,left,right in s.ref.matching(ref,False):
                    c = pairs[f'{mode}/{name}']
                    c['n'] += 1
                    c['both'] += int(masks[left]==1 and masks[right]==1<<q)
    check(not tape)
    return dict(trace=PIN,groups=groups,changes=changes,pairs=pairs,controls=counterexamples())


if __name__=='__main__':
    save('result141b',assess(Path(sys.argv[1])),sys.argv[2:])
