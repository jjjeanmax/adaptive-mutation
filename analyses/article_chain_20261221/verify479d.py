"""Verify the 479d consensus replay against the 479c aggregate margins.

The two R08B references share all inputs. Changes, queries and contradictions
are independent of these two labellings. Capture checks individual masks
and replays the prior observation seal. Aggregates cannot establish timing
or re-identify all individual contradictions.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, reference, size

REV='ff50c74ce29384e629f94ae14f9467cfc574cfb1'
FP='485a1dbc5aa008c3e7e0f73c6aaf02d1ddff3b03bae5d2f9e28026c7422917f3'
FP_C='db49bcc5ec4038eb7ab18e516cf9a2723072529ed44e0fcf25d1ead7e8c06215'
RULES='union success conflict ask sparse'.split()
MODES='fifth burst none'.split()
MAIN=['r04','r05','r06']
EXTRA=['r08b_order','r08b_time']
ALL=MAIN+EXTRA
CONFLICTS={'r04/none/conflict/q1':1,'r05/none/conflict/q1':1,
           'r06/burst/success/q1':2,'r06/fifth/success/q1':1,
           'r06/none/conflict/q1':3,'r06/none/success/q0':1,
           'r06/none/success/q1':2}


def total(rows):
    a=Counter()
    for row in rows:
        a.update(row)
    return a


def session(row,base,query,x,key):
    size(row,'n errors fixed harm worse',key)
    n,e,f,h,w=numbers(row,'n errors fixed harm worse')
    require(n==base['n']==query['n'] and e<=min(n,x['e']) and bool(e)==bool(x['e']),key)
    require(f<=min(base['errors'],x['fixed']) and bool(f)==bool(x['fixed']),key)
    require(h<=min(e,x['harm']) and bool(h)==bool(x['harm']),key)
    require(base['errors']-f<=e<=base['errors']+h,key)
    require(max(0,h-f)<=w<=h,key)
    # Each worsening session with any correction has at least two harms.
    require(x['harm']>=h+max(0,f+w-n),key)
    if not w:
        require(x['harm']<=x['fixed'],key)


def details(d,expected):
    require(d.keys()==expected.keys(),'all changed ask cells')
    flags={str(1<<q) for q in range(6)}
    for k,row in d.items():
        truth=str(1<<int(k[-1]))
        fixed=harm=changed=0
        for pair,n in row.items():
            a,b=pair.split('>')
            require(a in flags and b in flags and a!=b and type(n) is int and n>0,k)
            changed+=n
            if b==truth:
                fixed+=n
            if a==truth:
                harm+=n
        require((changed,fixed,harm)==expected[k],(k,'details'))


def validate(doc,prev):
    s=doc['seal']
    require(set(doc)=={'seal','by','entry','sessions','details'} and
            s['blocks']==336 and s['modes']==MODES==prev['seal']['modes'] and
            s['rules']==['full','defer']+RULES==prev['seal']['rules'],'design')
    groups={f'{a}/{m}/{r}' for a,m,r in product(ALL,MODES,RULES)}
    keys={f'{g}/q{q}' for g,q in product(groups,range(6))}
    require(set(doc['sessions'])==groups and set(doc['by'])==keys and
            set(doc['entry'])=={k for k in keys if k[:3] in MAIN},'keys')
    expected={}
    all_totals={}
    for g in sorted(groups):
        src,m,r=g.split('/')
        combined=Counter()
        for q in range(6):
            k=g+'/q'+str(q)
            x=doc['by'][k]
            size(x,'n h e ask lost unresolved'+(' fixed harm changed' if 'changed' in x else ''),k)
            n,h,e,c,f,a,u=numbers(x,'n h e changed fixed harm unresolved')
            old=Counter(prev['by'][k])
            base,full=(Counter(prev['by'][f'{src}/{m}/{name}/q{q}']) for name in ('defer','full'))
            require(numbers(x,'n ask lost')==numbers(old,'n ask lost') and n==h+e,k)
            require(h-base['h']==f-a and e-base['e']==a-f,k)
            # The probe's singleton must equal full. Full and defer are
            # singletons throughout. Thus old['same'] counts singletons,
            # and every old gain remains a correction in the new replay.
            require(f==old['gain']<=full['gain'] and a<=old['harm']<=full['harm'],k)
            require(c==f+a and c<=min(n-base['same'],old['same']),k)
            require(old['h']<=h and old['same']-old['h']<=e<=old['e']+old['fixed'] and
                    base['h']-old['drop']==old['h']-f,k)
            # A contradiction requires a non-singleton outside defer and
            # consumes one of the positions on which full differs from it.
            # If defer was correct, this count is known exactly.
            bad=old['harm']-a
            require(bad<=u<=min(n-old['same'],n-base['same']-c),k)
            require(u-bad<=base['e']-f and u==CONFLICTS.get(k,0),(k,'unresolved'))
            if r=='ask' and c:
                expected[f'{src}/{m}/q{q}']=(c,f,a)
            combined.update(x)
            combined['residual']+=n-base['same']-c
            if src in EXTRA:
                continue
            window=doc['entry'][k]
            size(window,'n'+(' before h250 e250 fixed harm' if 'before' in window else ''),k)
            count,seen,hh,ee,ff,aa=numbers(window,'n before h250 e250 fixed harm')
            b,z,t=[Counter(prev['entry'][f'{src}/{m}/{name}/q{q}']) for name in ('defer',r,'full')]
            require((count,seen)==numbers(b,'n before') and hh+ee==seen<=count,k)
            require(hh-b['h250']==ff-aa and ee-b['e250']==aa-ff,k)
            require(ff<=min(f,b['e250'],z['h250'],t['h250']) and
                    aa<=min(a,b['h250'],z['e250'],t['e250']),k)
            require(z['h250']<=hh<=h and ee<=e and
                    hh-z['h250']<=h-old['h'],k)
            require(f-ff<=base['e']-b['e250'] and a-aa<=base['h']-b['h250'],k)
            combined.update({'w'+field:v for field,v in window.items()})
        session(doc['sessions'][g],prev['sessions'][f'{src}/{m}/defer'],prev['sessions'][g],combined,g)
        all_totals[src,m,r]=combined
    details(doc['details'],expected)
    for m,r in product(MODES,RULES):
        x=total(all_totals[s,m,r] for s in MAIN)
        require(numbers(x,'n wn wbefore')==(231656,3599,2660),(m,r,'471 windows'))
        a,b=[all_totals[s,m,r] for s in EXTRA]
        fields='n ask lost changed unresolved residual'
        require(numbers(a,fields)==numbers(b,fields) and a['n']==6088,(m,r,'R08B dual labels'))
        if r=='ask':
            p,q=[total(v for k,v in doc['details'].items() if k.startswith(s+'/'+m+'/')) for s in EXTRA]
            require(p==q,(m,'R08B mask pairs'))
    return all_totals


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('479d',REV,'consensus',extra=('capture479c.py','seal479c.json',
             '@phase_probe479c.py','capture476.py','@phase_transfer476.py',
             'capture476d.py','@phase_gap476d.py','capture471.py','capture476c.py',
             'r08_425b.py','@phase_handoff469.py','@phase_scope467.py','@phase_pending467b.py'))
    old=reference('479c',FP_C)
    prev_seal=Path(__file__).with_name('seal479c.json')
    require(old['seal']==json.loads(prev_seal.read_bytes()),'original commitment')
    data=validate(d,old)
    edits=[('by','r06/none/ask/q1','harm'),('by','r05/fifth/ask/q0','fixed'),
           ('by','r06/none/sparse/q0','lost'),('by','r04/fifth/union/q3','ask'),
           ('by','r06/none/conflict/q1','unresolved'),('by','r06/burst/ask/q1','changed'),
           ('entry','r04/fifth/ask/q0','n'),('entry','r06/none/ask/q1','harm'),
           ('entry','r06/burst/ask/q2','e250'),('entry','r05/fifth/success/q4','before'),
           ('sessions','r08b_order/fifth/union','n'),('sessions','r06/burst/ask','harm'),
           ('sessions','r06/fifth/ask','worse'),('details','r06/none/q1','1>2'),
           ('details','r08b_time/burst/q0','2>1')]
    for tab,key,f in edits:
        bad=deepcopy(d)
        row=bad[tab][key]
        row[f]+=1
        try:
            validate(bad,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,f))
    require(digest(d)==FP,'479d aggregate')
    print('479d: 336 sessions, 3599 transitions,',len(edits),'alterations rejected.')
    print('R06 requests H E corrections harms unresolved residual-vs-full H250 E250 fixed250 harm250')
    for m in MODES:
        for r in ('conflict','ask'):
            print(m,r,*numbers(data['r06',m,r],'ask h e fixed harm unresolved residual wh250 we250 wfixed wharm'))
    require([data['r06',m,'ask']['wharm'] for m in MODES]==[1,0,4],'first-window harms')
    print('R06 first-window criterion failed in fifth and none. No new cohort or timing measurements.')


if __name__=='__main__':
    main()
