"""Verify the frozen 480b aggregates, including 479c/d transition margins.

No numpy, model, archive, clock measurements or associated raw memory are
read here. A paired ordinary control never fills a missing q0 transition.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, reference, size

REV='c8d7a8a5077ce1c5b1af5d6fe5ec97473049424b'
FP='1b6749ddd884ac70f5482734d10e2857443012fbd5127584adc96f6ff3d7a828'
VIEWS='linear stride reverse copy same'.split()
SENSORS='blind bounds exact cells'.split()
FITS=['phase','direct']
CHANNELS=['full','none','ask']
KINDS={'prior':[773,519,293,151,66],'new':[106]}
NHE='n h e'
T='own strict cold'


def total(rows):
    a=Counter()
    for row in rows:
        a.update(row)
    return a


def intersection(x,a,b,n,key):
    require(max(0,a+b-n)<=x<=min(a,b),key)


def linked(view,sensor):
    # Verify layout separately from the receiver code. Negative strides
    # do not change the set of byte offsets. Copy is external to both.
    if view=='copy' or sensor=='blind':
        return False
    if sensor=='bounds' and view!='linear':
        return False
    return True


def archive(d,c,prev):
    a=d['archive']
    require(a=={'q0':{'late':636,'missing':42},'q1':{'prior':773,'new':106},
           'q2':{'prior':519,'missing':2},'q3':{'prior':293,'missing':2},
           'q4':{'prior':151,'missing':4},'q5':{'prior':66}},'strata')
    for q,row in a.items():
        old=prev['entry']['r06/none/ask/'+q]
        require(sum(row.values())==old['n'] and
                row.get('prior',0)+row.get('new',0)==old.get('before',0),q)
        if q=='q0':
            continue
        for ch in CHANNELS:
            if ch=='ask':
                ref=old
            else:
                rule='defer' if ch=='none' else 'full'
                ref=c['entry'][f'r06/none/{rule}/{q}']
            # Both arms have a real evaluation-side prefix. For "new"
            # only the matched ordinary operation is constructed.
            joint=total(d['by'][f'{kind}/stride/cells/phase/{ch}/{q}']
                        for kind in KINDS if kind in row)
            require(numbers(joint,NHE)==numbers(ref,'before h250 e250'),(q,ch,'479'))
    require(sum(sum(x.values()) for x in a.values())==2594,'transition count')


def validate(d,c,prev):
    s=d['seal']
    require(set(d)=={'seal','archive','by','pairs','comparison'} and
            s['views']==VIEWS and s['sensors']==SENSORS and
            s['rules']==[list(x) for x in product(FITS,CHANNELS)] and s['blocks']==9540,'design')
    a,p,b=d['by'],d['pairs'],d['comparison']
    require((len(a),len(p),len(b))==(960,720,24),'number of cells')
    archive(d,c,prev)
    totals={}
    for kind,view,m,f,ch in product(KINDS,VIEWS,SENSORS,FITS,CHANNELS):
        sizes=KINDS[kind]
        n=sum(sizes)
        key=f'{kind}/{view}/{m}/{f}/{ch}/q'
        is_link=linked(view,m)
        marker='same' if view=='same' else ('stride' if is_link else 'copy')
        ref=f'{kind}/{marker}/cells/{f}/{ch}/q'
        for q,num in enumerate([n]+sizes):
            k=key+str(q)
            y=a[k]
            size(y,NHE+' '+T+' linked early ns setup_ns questions',k)
            require(y['n']==num and y['linked']==num*is_link and
                    y['h']+y['e']<=num and 0<y['ns'] and 0<y['setup_ns'],k)
            require(y['cold']<=y['strict']<=y['own']<=y['h'],k)
            require(y['early']<=num and y['questions']<=2*num*(ch=='ask'),k)
            intersection(y['strict'],y['h'],y['early'],num,k)
            require(numbers(y,NHE+' questions')==numbers(a[ref+str(q)],NHE+' questions'),k)
            setup=a[f'{kind}/{view}/blind/phase/full/q{q}']['setup_ns']
            require(y['setup_ns']==setup,(k,'registration shared'))
            if is_link or view=='same':
                require(y['h']+y['e']==num,k)
            if view=='same':
                require(y['questions']%2==0,k)
            else:
                # The two original singletons are contained in the union.
                full=a[f'{kind}/stride/cells/{f}/{ch}/q{q}']
                require(y['h']<=full['h'] and y['e']<=full['e']
                        and y['questions']==full['questions'],k)
            if not q:
                continue
            z=p[k]
            size(z,NHE+' '+T,k)
            require(z['n']==num and z['cold']<=z['strict']<=z['own']<=z['h']<=num-z['e'],k)
            require(numbers(z,NHE)==numbers(p[ref+str(q)],NHE),k)
            if is_link or view=='same':
                require(z['h']+z['e']==num,k)
            if not is_link or view=='same':
                require(z['h']==0,(k,'same answer'))
            if view!='same':
                full_pair=p[f'{kind}/stride/cells/{f}/{ch}/q{q}']
                require(z['e']<=full_pair['e'] and
                        num-z['e']-z['h']<=full_pair['h']+min(
                            num-full_pair['h'],a[f'{kind}/stride/cells/{f}/{ch}/q{q}']['e']),k)
        routine=a[key+'0']
        other=total(a[key+str(j)] for j in range(1,len(sizes)+1))
        pair=total(p[key+str(j)] for j in range(1,len(sizes)+1))
        require(routine['n']==other['n']==pair['n']==n and
                routine['questions']==other['questions'],(key,'same two histories'))
        for field in ('h','own','strict','cold'):
            intersection(pair[field],routine[field],other[field],n,(key,field))
        intersection(routine['e']+other['e']-pair['e'],routine['e'],other['e'],n,(key,'errors'))
        if is_link or view=='same':
            require(routine['h']+other['h']<=n+pair['h'],key)
        else:
            # With a common union, either both assignments are correct,
            # they are reversed, or at least one truth is excluded.
            require(routine['h']+other['h']<=pair['e'],key)
            known=f'{kind}/stride/cells/{f}/{ch}/q'
            hp=total(p[known+str(j)] for j in range(1,len(sizes)+1))['h']
            swapped=n-hp-pair['e']
            wrong=total(a[known+str(j)] for j in range(1,len(sizes)+1))['e']
            both_wrong=a[known+'0']['e']+wrong-(n-hp)
            require(0<=swapped<=both_wrong,key)
        totals[kind,view,m,f,ch]=routine,other,pair
    for k,row in b.items():
        kind,ch,q=k.split('/')
        size(row,'n gain loss fixed harm',k)
        x,y=[a[f'{kind}/stride/cells/{fit}/{ch}/{q}'] for fit in FITS]
        n,g,l,u,v=numbers(row,'n gain loss fixed harm')
        require(n==x['n']==y['n'] and (g,l)==(u,v) and g+l<=n and
                x['h']-y['h']==g-l and y['e']-x['e']==u-v,k)
        intersection(x['h']-g,x['h'],y['h'],n,k)
        require(ch in CHANNELS and int(q[1:]) in range(len(KINDS[kind])+1),k)
    return totals


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('480b',REV,'region',extra=('capture479d.py','capture479c.py',
          '@phase_consensus479d.py','@phase_probe479c.py','capture476.py','capture476d.py',
          '@phase_transfer476.py','@phase_gap476d.py','@phase_scope467.py','capture471.py',
          'results479c.json','results479d.json'))
    c=reference('479c','db49bcc5ec4038eb7ab18e516cf9a2723072529ed44e0fcf25d1ead7e8c06215')
    old=reference('479d','485a1dbc5aa008c3e7e0f73c6aaf02d1ddff3b03bae5d2f9e28026c7422917f3')
    totals=validate(d,c,old)
    edits=[('archive','q0','late'),('archive','q3','missing'),('archive','q1','new'),
           ('by','prior/stride/cells/phase/ask/q2','e'),
           ('by','prior/stride/cells/phase/ask/q0','questions'),
           ('by','prior/stride/bounds/direct/none/q1','linked'),
           ('by','new/reverse/cells/direct/none/q0','cold'),
           ('by','new/linear/exact/phase/ask/q1','setup_ns'),
           ('by','prior/same/cells/phase/ask/q0','questions'),
           ('by','prior/copy/bounds/direct/full/q3','strict'),
           ('pairs','new/copy/cells/phase/ask/q1','h'),
           ('pairs','prior/stride/bounds/direct/full/q5','e'),
           ('pairs','prior/reverse/exact/phase/none/q4','cold'),
           ('comparison','prior/none/q0','gain'),('comparison','new/ask/q1','harm')]
    for tab,key,f in edits:
        bad=deepcopy(d)
        bad[tab][key][f]+=1
        try:
            validate(bad,c,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,f))
    require(digest(d)==FP,'480b aggregate including run-specific durations')
    require(all(x['early']==0 for x in d['by'].values()),'strict timing')
    print('480b: 1802 prior matches and 106 constructed ordinary sides, 678 q0 and 8 other',
          'unobserved 250ms windows.',len(edits),'alterations rejected.')
    print('stride/cells: kind fit channel routine-H/E other-H/E pair-N/H/own/strict questions-per-pair-sum')
    for kind,f,ch in product(KINDS,FITS,CHANNELS):
        x,y,p=totals[kind,'stride','cells',f,ch]
        print(kind,f,ch,*numbers(x,'h e'),*numbers(y,'h e'),*numbers(p,'n h own strict'),x['questions'])


if __name__=='__main__':
    main()
