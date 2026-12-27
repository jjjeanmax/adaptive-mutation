"""Audit disjoint GUIDE cases after freezing the two prediction streams."""
import csv
from collections import Counter, defaultdict
from math import fsum
from pathlib import Path
import json
import sys

import capture217b as c
from capture217b import check, HERE, NAMES

OUT=HERE/'score217b.json'
CODES=('','BP','TP','uncertain')
CLASSES={'BP':1,'TP':2}


def labels_from(path, keys):
    c.pin(path,'train')
    names={c.TP:'TP', c.BP:'BP', c.FP:'FP'}
    grades={}
    with path.open(encoding='utf-8-sig',newline='') as f:
        rows=csv.reader(f,strict=True)
        header=next(rows)
        i,j,h=(header.index(k) for k in ('OrgId','IncidentId','IncidentGrade'))
        for n,row in enumerate(rows,1):
            k=int(row[i]),int(row[j])
            if k in keys:
                value=names.get(row[h],'unknown')
                if grades.setdefault(k,value)!=value:
                    grades[k]='unknown'
    check(n==9516837 and grades.keys()==keys.keys(),'denominator mismatch')
    c.pin(path,'train')
    return grades


def risks(groups):
    n=correct=0
    by_org=defaultdict(list)
    by_bin=defaultdict(list)
    for (org,y,h,t),num in groups.items():
        p=h/t
        n+=num
        correct+=num*((2*h>=t)==y)
        by_org[org].append((num,num*(p-y)**2))
        by_bin[min(9,10*h//t)].append((num,num*p,num*y))
    if not n:
        return None
    def calibration(batch):
        m=sum(z[0] for z in batch)
        return m,fsum(z[1] for z in batch),sum(z[2] for z in batch)
    bins=[calibration(by_bin[i]) for i in range(10)]
    errors=[(sum(x[0] for x in v),fsum(x[1] for x in v)) for v in by_org.values()]
    return dict(n=n,orgs=len(by_org),forced_correct=correct,
                brier=fsum(e for m,e in errors)/n,
                macro_brier=fsum(e/m for m,e in errors)/len(errors),
                ece=fsum(abs(s-y) for _,s,y in bins)/n,
                bins=[dict(n=m,sum_prob=s,actual=y) for m,s,y in bins])


def performance(grades, forecasts, index):
    tab={tag:defaultdict(Counter) for tag in ('stable','plain')}
    groups=Counter()
    for k,g in grades.items():
        v=forecasts[k][index]
        tab['stable'][g][CODES[v.stable]]+=1
        tab['plain'][g][CODES[v.plain]]+=1
        if g in CLASSES:
            groups[k[0],int(g=='TP'),v.hits,v.total]+=1
    matrix=tab['stable']
    for group in tab.values():
        for g,counts in group.items():
            counts['n']=counts.total()
    thresholds={g:matrix[g]['n']>0 and
                5*matrix[g][g]>=4*matrix[g]['n'] and
                20*matrix[g][CODES[3-bit]]<=matrix[g]['n'] for g,bit in CLASSES.items()}
    return dict(tables=tab,thresholds=thresholds,risk=risks(groups))


def paired(grades,pairs):
    counts=Counter(grades[a]+'_'+grades[b] for a,b in pairs)
    tp_bp=[(a,b) if grades[a]=='TP' else (b,a) for a,b in pairs
           if {grades[a],grades[b]}=={'BP','TP'}]
    orgs=Counter(a[0] for a,b in tp_bp)
    peak=max(orgs.values(),default=0)
    dropped={org for org,n in orgs.items() if n==peak}
    trimmed=[(a,b) for a,b in tp_bp if a[0] not in dropped]
    return dict(ordered=counts,mixed=len(tp_bp),mixed_orgs=len(orgs),peak=peak,
                omitted=len(dropped),remaining=len(trimmed)),tp_bp,trimmed


def decision(v,tag):
    return 1+int(2*v.hits>=v.total) if tag=='forced' else getattr(v,tag)


def exact_cell(row):
    # On a match, the very same vote instance occupies positions 2 and 3.
    # Otherwise a *new* abstaining vote carries the fallback probability.
    # Equal fractions or equal masks alone do not prove a linked history.
    return (row[2].hits,row[2].total) if row[2] is row[3] else (0,0)


def both(mixed,forecasts):
    answers={name:defaultdict(Counter) for name in NAMES}
    ceiling=Counter(n=len(mixed),orgs=len({a[0] for a,b in mixed}))
    for a,b in mixed:
        x,y=forecasts[a],forecasts[b]
        u,v=exact_cell(x),exact_cell(y)
        ceiling['same_exact_counts']+=u==v
        ceiling['neither_has_exact']+=not (u[1] or v[1])
        ceiling['both_have_exact']+=bool(u[1] and v[1])
        ceiling['different_exact_counts']+=u!=v
        for model,xv,yv in zip(NAMES,x,y,strict=True):
            for tag in ('stable','plain','forced'):
                a1,b1=decision(xv,tag),decision(yv,tag)
                outcome=('correct' if (a1,b1)==(2,1) else 'reverse' if (a1,b1)==(1,2)
                         else 'uncertain' if 3 in (a1,b1) else 'same')
                answers[model][tag][outcome]+=1
    return dict(coverage=ceiling,results=answers)


def changes(grades,forecasts):
    changed=defaultdict(Counter)
    for k,g in grades.items():
        row=forecasts[k]
        x,y=row[1],row[3]
        counts=changed[g]
        counts['n']+=1
        counts['exact_support']+=bool(exact_cell(row)[1])
        counts['different']+=x.stable!=y.stable
        if g in CLASSES:
            bit=CLASSES[g]
            counts['won']+=x.stable!=bit and y.stable==bit
            counts['lost']+=x.stable==bit and y.stable!=bit
            counts['new_exclusions']+=x.stable!=3-bit and y.stable==3-bit
            counts['repaired_exclusions']+=x.stable==3-bit and y.stable!=3-bit
            counts['won_forced']+=decision(x,'forced')!=bit and decision(y,'forced')==bit
            counts['lost_forced']+=decision(x,'forced')==bit and decision(y,'forced')!=bit
    return changed


def audit(grades,forecasts,mixed,trimmed):
    methods={name:performance(grades,forecasts,i) for i,name in enumerate(NAMES)}
    pairs=both(mixed,forecasts)
    primary=methods['adaptive']
    control=methods['local']
    def improve():
        if not mixed or not primary['risk']:
            return False
        for key in ('brier','macro_brier','ece'):
            if primary['risk'][key]>=control['risk'][key]:
                return False
        b,a=(pairs['results'][tag]['stable'] for tag in ('local','adaptive'))
        if a['correct']<=b['correct'] or a['reverse']>b['reverse']:
            return False
        for g,bit in CLASSES.items():
            other=CODES[3-bit]
            y,x=(row['tables']['stable'][g] for row in (primary,control))
            if y[g]<x[g] or y[other]>x[other]:
                return False
        return True
    return dict(methods=methods,pairs=pairs,without_leaders=both(trimmed,forecasts),
                changes=changes(grades,forecasts),passed=improve())


def run(src,path):
    lock,pairs,forecasts=c.freeze(src,path)
    c.save(c.LOCK,lock,False)
    grades=labels_from(path,forecasts[1])
    composition,mixed,trimmed=paired(grades,pairs)
    report={}
    for lag in c.DELAYS:
        report[str(lag)]=audit(grades,forecasts.pop(lag),mixed,trimmed)
        print('Graded lag',lag,flush=True)
    return dict(cases=Counter(grades.values()),composition=composition,
                lag=report,passed=all(g['passed'] for g in report.values()),
                independently_labeled_task_intervals=None,phase_accuracy=None,receipt_time=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']),'reference target [--write]')
    c.save(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:]))
