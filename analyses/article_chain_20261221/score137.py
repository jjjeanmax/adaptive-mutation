"""Join the frozen pair of proposals to the verifier's recovered slot only here."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import measure137 as a
from measure137 import UNIT, ALL, NAMES, select, b, check, save
from score135 import truth, matches, clock, ref, EXTRA, PAIR_TYPES
from score136 import enough

RULES = ('stream','recent','persistent','recent_swap','persistent_swap',
         'recent_union','persistent_union','local')
DELAYS = (0,EXTRA)


def key_slots(r):
    # Same input order as line_times. Never make this association in the observer.
    order=list(dict.fromkeys(x['actor'] for x in sorted(r['clients'],key=lambda x:x['time_s'])
                             if clock(x['time_s']) <= (b.STOP-1)*UNIT))
    check(1<=len(order)<=2 and set(order)<=set(ref.ACTORS))
    return {ref.ACTORS.index(v):i for i,v in enumerate(order)}


def state(mask,q,late=False):
    if not mask & (1<<q):
        return 'wrong'
    if mask.bit_count()!=1:
        return 'unknown'
    return 'late' if late else 'ok'


def service_result(tap,delay,stop):
    mask,ready,expires,line=tap
    at=ready+delay
    if line!=0 and at>=expires:
        mask=ALL
    return mask,at>=stop


def options(pairs,slot,ns):
    stream,recent,persistent=pairs
    return (select(stream,None,ns),select(recent,slot,ns),select(persistent,slot,ns),
            select(recent,1-slot,ns),select(persistent,1-slot,ns),
            select(recent,None,ns),select(persistent,None,ns))


def enough_count(v):
    return sum(enough(c) for c in v.values())


class Scores:
    def __init__(self):
        self.by=defaultdict(Counter)
        self.groups=defaultdict(lambda:defaultdict(Counter))
        self.unknown_line=defaultdict(Counter)
        self.pairs=defaultdict(Counter)
        self.lost=Counter()
        self.runs=Counter()

    def add(self,r,verify,view,estimates,delay):
        (labels,ends,idx),pairs,slots=verify
        profile=r.get('profile','all')
        hits={}
        failed=set()
        self.runs['all']+=1
        for i,(line,q) in labels.items():
            t=clock(r['events'][i]['received_s'])
            ready=view.at(t,delay)
            ns=t//UNIT
            if line is None:
                self.lost['unresolved']+=1
                for rule,p in zip(NAMES,ready,strict=True):
                    mask=select(p,None,ns)
                    c=self.unknown_line[rule]
                    c['n']+=1
                    if mask.bit_count()==1:
                        c['sure']+=int(q==0 and mask==1)
                        c['possible']+=int(mask in (1,1<<q))
                continue
            check(line in slots and ends[i][1] is not None)
            slot=slots[line]
            target=q if line else 0
            subgroup=('routine_active' if q else 'routine_idle') if not line else (
                      'other_active' if q else 'other_idle')
            self.lost['known']+=1
            base=options(ready,slot,ns)
            point,late=service_result(estimates[i],delay,min(ends[i]))
            good=[]
            for rule,mask in zip(RULES,(*base,point),strict=True):
                z=state(mask,target,late and rule=='local')
                good.append(z=='ok')
                self.groups[rule][profile+'/'+str(target)][z]+=1
                self.by[rule+'/'+subgroup][z]+=1
                if z=='wrong':
                    failed.add(rule)
                    if subgroup=='routine_active':
                        failed.add(rule+'/routine_active')
            hits[i]=good
        self.runs.update(failed)
        for group,ids in pairs.items():
            for left,right in ids:
                check(labels[left][0]==0 and labels[right][0]==1)
                for k,rule in enumerate(RULES):
                    self.pairs[group][rule]+=int(hits[left][k] and hits[right][k])
                self.pairs[group]['n']+=1

    def summary(self,part):
        big=part=='r06'
        n=18 if big else 6
        check(self.runs['all']==(216 if big else 36))
        check(self.lost['known']==(168686 if big else 24355))
        check(self.lost.total()==(170636 if big else 24669))
        check(all(c['n']==self.lost['unresolved'] and c['sure']<=c['possible']<=c['n']
                  for c in self.unknown_line.values()))
        if big:
            check([self.pairs[g]['n'] for g in PAIR_TYPES]==[26,7,25,8])
        passed={}
        totals={}
        for rule in RULES:
            counts=self.groups[rule]
            totals[rule]=sum(counts.values(),Counter())
            check(len(counts)==n and totals[rule].total()==self.lost['known'])
            check(totals[rule]==sum((v for k,v in self.by.items()
                                     if k.startswith(rule+'/')),Counter()))
            passed[rule]=enough_count(counts)
        return dict(n=self.lost,passed=passed,totals=totals,by=self.by,groups=self.groups,
                    unresolved=self.unknown_line,pairs=self.pairs,runs=self.runs)


def run(root,mode,flags):
    key='lanes137_'+mode
    sha,tape=a.old.sealed(key+'_trace','pins137')
    doc=dict(mode=mode,seal=sha,script=a.digest(Path(__file__)))
    for part in ('test','r06'):
        check(tape[part]['meta']==a.meta(part,mode))
        tables={(case,d):Scores() for case in b.CASES for d in DELAYS}
        prev=None
        for (r,case,events,out,taps),saved in zip(a.inputs(root,part,mode),tape[part]['rows'],strict=True):
            _,view,est=a.replay(events,out,taps,saved,swap=False)
            if r is not prev:
                prev=r
                labels=truth(r)
                verify=labels,matches(r,labels[0],labels[2]),key_slots(r)
            for d in DELAYS:
                tables[case,d].add(r,verify,view,est,d)
        doc[part]={}
        for (case,d),table in tables.items():
            name=case[0]+str(case[1])+('plus1' if d else '')
            row=table.summary(part)
            doc[part][name]=row
            print(part,mode,name,[row['passed'][k] for k in RULES],flush=True)
    save(key+'_result',doc,flags)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    check(flags in ([],['--write']) and mode in a.old.STREAM)
    run(Path(folder),mode,flags)
