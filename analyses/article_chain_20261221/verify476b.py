"""Reconcile 476b across sources, modes and policies using summaries only.

The random schedule recovers the *assigned* source of the matched prefixes.
It cannot reproduce any individual history, predicted mask, receipt or clock.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
from random import Random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size

REV='d91431c85c6f13ffd3363a71dbaf47a72e9b8712'
PROGRAM='ebba40741c9c3b07be1955993d5dc352d55b8ce5'
MODES='normal tracked bypass queue nested outside'.split()
POLICIES=['group','tracked','drain']
RULES=['phase','direct']
VIEWS=['natural','matched']
SUPPORT={'r04':[580,7],'r05':[774,11]}
N=12
LIMIT=250_000_000


def cells(tab,*axes):
    require(set(tab)=={'/'.join(cols) for cols in product(*axes)},'cell keys')


def combine(rows):
    out=Counter()
    for r in rows:
        out.update(r)
    return out


def schedule():
    # Repeat only the random draws of indices. No archive or model inputs.
    draws=Counter()
    for src,sizes in SUPPORT.items():
        for b in range(N):
            rng=Random(f'476b/{src}/False/{b}')
            design=list(product(MODES,VIEWS))
            rng.shuffle(design)
            for mode,view in design:
                rng.randrange(1,1<<25)
                for n in sizes:
                    rng.randrange(n)
                if view=='matched':
                    q=rng.choice('05')
                    draws[src,q]+=1
                    draws[mode,q]+=1
                for _ in rng.sample('05',2):
                    rng.sample(range(4),4)
    require([draws[k,'0'] for k in [*SUPPORT,*MODES]]==[38,33,17,13,8,12,12,9],
            'matched schedule')
    return draws


def retirements(tab):
    cells(tab,MODES,POLICIES)
    good={'group':MODES[:1],'tracked':MODES[:2],'drain':MODES[:-1]}
    for k,x in tab.items():
        m,p=k.split('/')
        outcome='ok' if m in good[p] else 'early'
        size(x,'n retained duplicate_rejected transport_ns sent_before before_new after_new '+outcome,k)
        require(x['n']==8*N==x[outcome]==x['retained']==x['duplicate_rejected'],k)
        require(x['sent_before']==x.get('early',0) and x['transport_ns']>0,k)
        require(x['before_new']==int(k=='tracked/group') and x['before_new']+x['after_new']==8*N,k)
    for p,want in zip(POLICIES,(96,192,480),strict=True):
        x=combine(tab[f'{m}/{p}'] for m in MODES[:-1])
        require(x['ok']==want and x['early']==480-want and tab['outside/'+p]['early']==96,p)
    all_rows=combine(tab.values())
    require(numbers(all_rows,'n retained duplicate_rejected before_new after_new')==
            (1728,1728,1728,1,1727),'retirement counts')


def roles(phase,pairs,draws):
    cells(phase,SUPPORT,VIEWS,RULES,'05')
    cells(pairs,SUPPORT,VIEWS,RULES)
    for k,p in pairs.items():
        src,v,r=k.split('/')
        size(p,'n h e strict',k)
        n=N*len(MODES)
        natural=v=='natural'
        require(numbers(p,'n h e strict')==(n,n*natural,n*(not natural),0),k)
        a,b=[phase[k+'/'+q] for q in '05']
        for q,x in zip('05',(a,b),strict=True):
            size(x,'n h e early own h250 strict cost_ns concurrent',k)
            want=n if natural else draws[src,q]
            require(x['n']==n==x['h']+x['e'] and x['h']==x['h250']==want,k)
            require(x['concurrent']==N*5 and x['strict']==x['early']==0,k)
            require(x['strict']<=x['own']<=x['h'] and 0<x['cost_ns']<n*LIMIT,k)
            if not natural:
                other=b if q=='0' else a
                require(x['h']==other['e'],(k,'same mask, opposite role'))
        for f in ('h','strict'):
            require(a[f]+b[f]-n<=p[f]<=min(a[f],b[f]),(k,f))
        require(max(a['e'],b['e'])<=p['e']<=min(n,a['e']+b['e']),k)
    for rule,own in zip(RULES,(341,307),strict=True):
        totals=combine(x for k,x in phase.items() if k.split('/')[2]==rule)
        require(numbers(totals,'n h e strict concurrent own')==(576,432,144,0,480,own),rule)


def coupled(tab,retire,phase,draws):
    cells(tab,MODES,VIEWS,RULES,POLICIES,'05')
    for k,x in tab.items():
        mode,v,r,p,q=k.split('/')
        size(x,'n retired h e coupled strict overlap first',k)
        n=2*N
        h=n if v=='natural' else draws[mode,q]
        require(x['n']==n==x['h']+x['e'] and x['h']==h,k)
        require(x['retired']*4==retire[mode+'/'+p].get('ok',0),k)
        require(max(0,h+x['retired']-n)<=x['coupled']<=min(h,x['retired']),k)
        require(x['first']+x['overlap']<=x['coupled'] and x['strict']<=x['coupled'],k)
        require(x['strict']==x['first']==0 and x['overlap']==x['coupled']*(mode!='normal'),k)
    # Sum out role and view. Every policy is applied once per new assignment.
    for m,p,r in product(MODES,POLICIES,RULES):
        x=combine(tab[f'{m}/{v}/{r}/{p}/{q}'] for v,q in product(VIEWS,'05'))
        prev=retire[m+'/'+p]
        require(x['n']==prev['n'] and x['retired']==prev.get('ok',0),(m,p,r))
        require(x['first']<=prev['n']-prev['after_new'],(m,p,r,'order'))
    # Sum out mode and cross-check the disjoint split by source.
    for v,r,p,q in product(VIEWS,RULES,POLICIES,'05'):
        x=combine(tab[f'{m}/{v}/{r}/{p}/{q}'] for m in MODES)
        y=combine(phase[f'{s}/{v}/{r}/{q}'] for s in SUPPORT)
        require(numbers(x,'n h e')==numbers(y,'n h e'),(v,r,p,q))
        require(x['strict']<=y['strict'] and x['overlap']<=y['concurrent'],(v,r,p,q))
        require(x['coupled']+y['concurrent']-x['n']<=x['overlap'],(v,r,p,q,'overlap'))
    for v,r,p in product(VIEWS,RULES,POLICIES):
        x=combine(tab[f'{m}/{v}/{r}/{p}/{q}'] for m,q in product(MODES[:-1],'05'))
        factor=2 if v=='natural' else 1
        h={'group':24,'tracked':48,'drain':120}[p]*factor
        require(numbers(x,'n h coupled overlap first strict')==(240,120*factor,h,h-24*factor,0,0),
                (v,r,p,'in scope'))


def validate(doc,draws):
    s=doc['seal']
    require(set(doc)=={'seal','retire','phase','pairs','both'} and s['program']==PROGRAM and
            s['blocks']==24*N==288 and s['support']==SUPPORT and s['rules']==RULES and
            s['views']==VIEWS and s['policies']==POLICIES and s['modes']==MODES,'design')
    retirements(doc['retire'])
    roles(doc['phase'],doc['pairs'],draws)
    coupled(doc['both'],doc['retire'],doc['phase'],draws)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    extra=('capture473.py','capture467.py','@phase_scope473b.py','@phase_source467c.py',
           '@phase_pending467b.py','@phase_handoff469.py','@phase_scope467.py')
    doc=source('476b',REV,'drain',extra=extra)
    draws=schedule()
    validate(doc,draws)
    edits=[('retire','outside/drain','early'),('retire','tracked/group','before_new'),
           ('retire','queue/tracked','sent_before'),('retire','normal/drain','retained'),
           ('retire','nested/group','duplicate_rejected'),('phase','r04/matched/direct/0','h'),
           ('phase','r05/natural/phase/5','strict'),('phase','r05/matched/direct/0','own'),
           ('phase','r04/natural/phase/0','concurrent'),('pairs','r04/natural/phase','h'),
           ('pairs','r05/matched/phase','e'),('pairs','r04/natural/direct','strict'),
           ('both','normal/matched/direct/drain/0','overlap'),
           ('both','tracked/natural/phase/group/5','retired'),
           ('both','bypass/natural/phase/drain/5','first'),
           ('both','queue/matched/direct/tracked/0','coupled'),
           ('both','outside/natural/phase/drain/0','strict'),
           ('both','nested/matched/direct/group/5','h')]
    for section,key,field in edits:
        bad=deepcopy(doc)
        bad[section][key][field]+=1
        try:
            validate(bad,draws)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(doc)=='64bb1df17882d604544c8d275ecafddf4025c20638982d975091076acbe12473',
            '476b saved aggregate')
    print('476b verified. 288 pairs, 576 assignments,',len(edits),'alterations rejected.')
    print('Timely in-scope group/tracked/drain 96/192/480 of 480. Outside 0/96 for all.')
    print('Both rules natural 144/144, matched 0/144 pairs. Strict 0. No wall-clock replay.')


if __name__=='__main__':
    main()
