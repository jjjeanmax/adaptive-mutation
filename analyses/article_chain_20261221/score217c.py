"""Rebuild edited histories and compare them to the frozen 217B baseline."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

import score217b as s
import capture217b as c
from capture217b import check, HERE
from phase_case_edit import robust_case
from phase_case_resolution import ResolvedHistory, vote, BOTH

OUT=HERE/'score217c.json'


def resolve(local, linked, known):
    p,n=local
    t,m=linked
    frame=t,m-t,p-t,n-p-m+t
    check(min(frame)>=0 and (known or m==0),'invalid nested groups')
    frozen=vote(t,m).stable if m else vote(p,n).stable
    one=robust_case(frame,known=known,minimum=1,complete=True)
    twenty=robust_case(frame,known=known,minimum=20,complete=True)
    # If m=0 and the object is known, inserting a single match can switch
    # to either singleton. A single observed match already implies uncertainty.
    check(one==(BOTH if known and not m else frozen),'edit projection')
    return vote(p,n).stable,frozen,one,twenty


RULES=('local','original','one','twenty')


def compare(pairs, answers, omitted):
    counts={tag:Counter() for tag in RULES}
    for a,b in pairs:
        if a[0] in omitted:
            continue
        for tag,x,y in zip(RULES,answers[a],answers[b],strict=True):
            group=('correct' if (x,y)==(2,1) else 'reverse' if (x,y)==(1,2)
                   else 'uncertain' if BOTH in (x,y) else 'same')
            counts[tag][group]+=1
    return counts


def measure(grades, pairs, answers):
    comp,mixed,trim=s.paired(grades,pairs)
    totals={tag:defaultdict(Counter) for tag in RULES}
    differences=defaultdict(Counter)
    changes=defaultdict(Counter)
    for k,g in grades.items():
        local,old,one,twenty=answers[k]
        for tag,mask in zip(RULES,answers[k],strict=True):
            totals[tag][g][s.CODES[mask]]+=1
        check(one in (old,BOTH),'narrowed')
        differences[g][s.CODES[old]+'_withdrawn']+=old!=one
        changes[g]['changed']+=local!=twenty
        if g in s.CLASSES:
            bit=s.CLASSES[g]
            changes[g]['won']+=local!=bit and twenty==bit
            changes[g]['lost']+=local==bit and twenty!=bit
            changes[g]['new_exclusions']+=local!=3-bit and twenty==3-bit
            changes[g]['repaired_exclusions']+=local==3-bit and twenty!=3-bit
    matched=compare(mixed,answers,set())
    trimmed=compare(trim,answers,set())
    gained=[changes[g]['won']-changes[g]['lost'] for g in s.CLASSES]
    passed=(min(gained)>=0 and max(gained)>0
            and all(changes[g]['new_exclusions']<=changes[g]['repaired_exclusions']
                    for g in s.CLASSES)
            and matched['twenty']['correct']>matched['local']['correct'])
    return dict(cases=totals,withdrawn=differences,changed=changes,composition=comp,
                matched=matched,trimmed=trimmed,passed=passed)


def replay(history,data,gap,digest):
    # Independently reconstruct the counts that the chosen branch depends on.
    import hashlib
    state=hashlib.sha256()
    model=ResolvedHistory()
    local=defaultdict(Counter)
    linked=defaultdict(Counter)
    counts=Counter()
    records={}
    j=0
    for at,k in sorted((card[0],k) for k,card in data.items()):
        while j<len(history) and history[j][0]+gap<at:
            end,old,sig,obj,positive=history[j]
            model.receive(end+gap,old[0],sig,obj,positive)
            local[old[0],sig][positive]+=1
            if obj:
                linked[old[0],sig,obj][positive]+=1
            j+=1
        _,_,sig,obj=data[k]
        reply=model.observe(at,k[0],sig,obj,complete=True)
        c.update(state,(k,at,sig,obj,reply))
        loc=local.get((k[0],sig),Counter())
        exact=linked.get((k[0],sig,obj),Counter())
        n=exact.total()
        counts['unknown' if not obj else 'none' if not n else
               'below' if n<20 else 'equal' if n==20 else 'above']+=1
        out=resolve((loc[True],loc.total()),(exact[True],n),bool(obj))
        check((exact[True],n)==s.exact_cell(reply),'exact scope')
        check(out[:2]==(reply[1].stable,reply[3].stable),'reconstruction')
        records[k]=out
    check(state.hexdigest()==digest,'unsealed forecast')
    return records,counts


def validate(evidence,old):
    for tag in ('local','original'):
        baseline='local' if tag=='local' else 'adaptive'
        for grade,matrix in old['methods'][baseline]['tables']['stable'].items():
            check(matrix['n']==evidence['cases'][tag][grade].total(),'missing grade')
            check(all(matrix.get(name,0)==evidence['cases'][tag][grade][name]
                      for name in s.CODES[1:]),'wrong grade')
        for field,key in (('matched','pairs'),('trimmed','without_leaders')):
            check(evidence[field][tag]==old[key]['results'][baseline]['stable'],'pair drift')


def run(source,target):
    lock=json.loads(c.LOCK.read_bytes())
    original=json.loads(s.OUT.read_bytes())
    checked=json.loads((HERE/'check217b.json').read_bytes())
    history,data=c.populations(source,target)
    pairs,ties,odds=c.matched(data)
    import hashlib
    commitment=hashlib.sha256()
    for pair in pairs:
        c.update(commitment,pair)
    check(commitment.hexdigest()==lock['matching'] and
          (ties,odds)==(lock['ties'],lock['unpaired']),'changed groups')
    labels=s.labels_from(target,data)
    check(Counter(labels.values())==checked['target_grades']==original['cases'],'grades')
    report={}
    for lag in c.DELAYS:
        d=str(lag)
        records,counts=replay(history,data,lag*c.DAY,lock['predictions'][d])
        stats=measure(labels,pairs,records)
        check(stats['composition']==original['composition'] and
              stats['composition']['ordered']==checked['composition']['all']['ordered_grades'],
              'opposite pairs')
        validate(stats,original['lag'][d])
        stats['support']=counts
        report[d]=stats
        print('Rechecked selections',lag,len(records),flush=True)
        del records
    return dict(lag=report,passed=all(t['passed'] for t in report.values()),
                phase_accuracy=None,receipt_time=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']),'reference target [--write]')
    c.save(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:]))
