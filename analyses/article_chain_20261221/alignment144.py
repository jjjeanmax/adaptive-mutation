"""An external workload control, never a source of attack labels."""
from collections import defaultdict, Counter
from pathlib import Path
import sys
import score140b as frozen
from score140b import p, digest, check, HERE, save
from outside140 import cases, MODES
from phase_request_alignment import Alignment
from phase_request_template import Prefix, include
from phase_request_history import Query


def compare(seq,doc,key,version,mode,values):
    a = Alignment(doc,key,version)
    b = Prefix(doc,key,version,flexible=True)
    wrong = Alignment(doc,key+'-other',version)
    for i,((verb,obj,status),(_,mask,_)) in enumerate(zip(seq,values,strict=True),1):
        q = Query(str(i),'s',obj,verb)
        old = b.begin(i,q)
        current = a.begin(i,q)
        bad = wrong.begin(i,q)
        check(not bad and (not old or current))
        adjusted = a.adjust(q,mask) if current else mask
        check(adjusted==(mask|1 if current else mask))
        yield mask, include(mask,old),adjusted,include(mask,bad)
        seen = status!=999 and mode!='empty' and (mode!='tenth' or i%10!=0)
        code = status if seen else None
        a.finish(q,code,observed=seen)
        b.finish(q,code)


def count(raw,values):
    c = Counter(tasks=1,any_active=0,all_routine=1)
    for m,value in zip(raw,values,strict=True):
        check(type(value) is int and 0<value<=63 and value & m==m)
        active = value.bit_count()==1 and value!=1
        c['n'] += 1
        c['routine'] += int(value==1)
        c['active'] += int(active)
        c['ambiguous'] += int(value.bit_count()>1)
        c['excluded'] += int(not value&1)
        c['changed'] += int(value!=m)
        c['would_lose'] += int(value!=m and m.bit_count()==1 and m!=1)
        c['any_active'] |= int(active)
        c['all_routine'] &= int(value==1)
    check(c['routine']+c['active']+c['ambiguous']==c['n'])
    return c


def control(folder):
    t = frozen.tape()
    summary = defaultdict(Counter)
    for key,seq,doc,version in cases(folder):
        if key.startswith('ties/'):
            continue
        category = 'agent' if key.startswith('agent/') else 'azure'
        label = 'no_template' if doc is None else 'identical' if seq==doc.steps else 'changed'
        values = t.pop(key)
        for mode in MODES:
            before,old,current,bad = zip(*compare(seq,doc,key,version,mode,values[mode]),strict=True)
            check(before==bad)
            if mode=='clean' and category=='azure':
                check(old==current)
            for name,data in zip(('base','legacy','aligned','wrong'),(before,old,current,bad),strict=True):
                cell = count(before,data)
                for tag in ('all',label):
                    summary[f'{category}/{mode}/{tag}/{name}'].update(cell)
    check(all(k.startswith('r08b/') for k in t) and len(t)==12)
    pins = {f.name:digest(f) for f in (Path(__file__),HERE/'PLAN144B.md',HERE/'sources140.json',
            HERE/'score140b.py',HERE/'outside140.py',p.LAB/'phase_request_template.py',
            p.LAB/'phase_request_alignment.py')}
    return dict(pins=pins,trace=frozen.PIN,results=summary)


if __name__=='__main__':
    save('alignment144',control(Path(sys.argv[1])),sys.argv[2:])
