"""Verify 480c against frozen summaries only. No raw records or model imports."""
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

REV='ef016a02b0fac9d687df633728d32e9076829a70'
FP='da4a6b6eec5d25327d889daeb9468ae94aef26ecdcb1417019c13b0cb37f9ac8'
RULES='defer direct direct9 ranked replace union'.split()
SOURCES=('r06','r08b_order','r08b_time')
NHE='n h e'
MOVES='gain loss fixed harm'
ALL=NHE+' '+MOVES


def total(rows):
    a=Counter()
    for row in rows:
        a.update(row)
    return a


def compare(rows,tag):
    ref=Counter(rows['defer'])
    for r,x in rows.items():
        k=tag,r
        size(x,'n empty' if x.get('empty')==x['n'] else ALL+(' empty' if 'empty' in x else ''),k)
        require(x['n']==ref['n'] and x.get('empty',0)==ref['empty'],k)
        n=x['n']-ref['empty']
        h,e,g,l,f,a=numbers(x,'h e '+MOVES)
        require(h+e<=n and h-ref['h']==g-l and e-ref['e']==a-f,k)
        require(g<=f<=ref['e'] and a<=l<=ref['h'] and g<=h and a<=e,k)
        require(n-h-e==(f-g)+(l-a),k)
        if r in ('defer','direct','replace'):
            require(h+e==n and (g,l)==(f,a),k)
        if r=='defer':
            require(g==l==0,k)
    # Union of two singletons cannot gain a singleton or lose a member.
    # Every old mistake corrected by replacement becomes an ambiguity,
    # as does every newly introduced error on a previously correct item.
    replace=Counter(rows['replace'])
    require(numbers(rows['union'],MOVES)==(0,replace['harm'],replace['fixed'],0),tag)


def joint(x,y,p,k):
    n,h,e=numbers(p,NHE)
    require(n==x['n']==y['n'] and h+e<=n,k)
    require(max(0,x['h']+y['h']-n)<=h<=min(x['h'],y['h']),k)
    require(max(x['e'],y['e'])<=e<=x['e']+y['e'],k)
    require(n-h-e<=2*n-x['h']-x['e']-y['h']-y['e'],k)


def validate(d,old,b):
    s=d['seal']
    require(set(d)=={'by','entry','sessions','parts','matched','unique','seal','seen'}
        and d['seen']=={'r06':216,'r08b':12} and s['blocks']==228 and s['rules']==RULES
        and s['tables']==[30916,13041,7735,11894] and d['unique']==1800,'design')
    for name,length in [('by',108),('entry',36),('sessions',18),('parts',54),('matched',36)]:
        require(len(d[name])==length,name)
    groups={'by':{s:range(6) for s in SOURCES},'entry':{'r06':range(6)},
            'parts':{'prior':range(6),'new':(0,1),'counter':(1,)}}
    for tab,parts in groups.items():
        for src,phases in parts.items():
            for q in phases:
                data={r:d[tab][f'{src}/{r}/q{q}'] for r in RULES}
                compare(data,(tab,src,q))
                if tab=='by':
                    require(numbers(data['defer'],NHE)==numbers(
                        old['by'][f'{src}/none/defer/q{q}'],NHE),(src,q,'479c'))
                if tab=='entry':
                    ref=old['entry'][f'r06/none/defer/q{q}']
                    require(numbers(data['defer'],NHE)==numbers(ref,'n h250 e250')
                            and data['defer'].get('empty',0)==ref['n']-ref.get('before',0),q)
                if tab=='parts' and src!='counter':
                    for r,fit in [('direct','direct'),('defer','phase')]:
                        row=b['by'][f'{src}/stride/cells/{fit}/none/q{q}']
                        require(numbers(data[r],NHE)==numbers(row,NHE),(src,q,r))
                    cmp=b['comparison'][f'{src}/none/q{q}']
                    require(numbers(data['direct'],MOVES)==numbers(cmp,'loss gain harm fixed'),(src,q))
    for src,r in product(SOURCES,RULES):
        x=total(d['by'][f'{src}/{r}/q{q}'] for q in range(6))
        y=d['sessions'][f'{src}/{r}']
        size(y,'n new_errors worse lost',(src,r))
        n,a,w,l=numbers(y,'n new_errors worse lost')
        require(x['n']==(168686 if src=='r06' else 6088) and n==d['seen'][src[:4]],src)
        require(w<=a<=min(n,x['harm']) and bool(a)==bool(x['harm']) and
                l<=min(n,x['loss']) and a-w<=x['fixed'],(src,r))
        if x['harm']>x['fixed']:
            require(w>0,(src,r))
        if x['loss']>x['gain']:
            require(l>0,(src,r))
        if r in ('defer','direct','replace'):
            require(w==l,(src,r))
        if r=='union':
            require(l==d['sessions'][src+'/replace']['new_errors'],src)
    for r in RULES:
        x=total(d['entry'][f'r06/{r}/q{q}'] for q in range(6))
        require(numbers(x,'n empty')==(2594,686),r)
        for q in range(1,6):
            entry=Counter(d['entry'][f'r06/{r}/q{q}'])
            linked=total(d['parts'][f'{kind}/{r}/q{q}'] for kind in
                         (('prior','new') if q==1 else ('prior',)))
            require(entry['n']-entry['empty']==linked['n'] and
                    numbers(entry,'h e '+MOVES)==numbers(linked,'h e '+MOVES),(r,q,'window'))
            all_rows=d['by'][f'r06/{r}/q{q}']
            require(all(val<=all_rows[f] for f,val in linked.items()),(r,q,'archive'))
        for kind,n in [('prior',1802),('new',106)]:
            parts=d['parts']
            pairs=d['matched']
            a=parts[f'{kind}/{r}/q0']
            others,p=Counter(),Counter()
            for q in (range(1,6) if kind=='prior' else [1]):
                k=f'{kind}/{r}/q{q}'
                size(pairs[k],NHE,k)
                y=parts[k]
                require(pairs[k]['n']==y['n'] and pairs[k]['h']<=y['h']
                    and y['e']<=pairs[k]['e']<=y['n']-pairs[k]['h'],k)
                if r in ('defer','direct'):
                    fit='phase' if r=='defer' else 'direct'
                    ref=b['pairs'][f'{kind}/stride/cells/{fit}/none/q{q}']
                    require(numbers(pairs[k],NHE)==numbers(ref,NHE),(k,'480b'))
                if r=='union':
                    prev=pairs[f'{kind}/defer/q{q}']
                    require(pairs[k]['h']<=prev['h'] and pairs[k]['e']<=prev['e'],k)
                others.update(y)
                p.update(pairs[k])
            require(n==p['n'],(kind,r))
            joint(a,others,p,(kind,r))
            if kind=='new':
                # Only one constructed side, relabelled without new evidence.
                other=parts[f'counter/{r}/q1']
                require(other['n']==n and a['h']+other['h']<=n and
                        a['h']==other['e'] and a['e']==other['h'],r)
                require(others['h']==n and numbers(a,NHE)==numbers(p,NHE),r)
            else:
                require(all(a[key]<=d['by'][f'r06/{r}/q0'][key]+n-d['unique']
                            for key in a),r)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('480c',REV,'recency',extra=('capture480b.py','capture479c.py',
          'capture479d.py','capture476.py','capture476d.py','capture471.py',
          '@phase_scope467.py','@phase_transfer476.py','@phase_gap476d.py',
          '@phase_region480b.py','results479c.json','seal480b.json'))
    old=reference('479c','db49bcc5ec4038eb7ab18e516cf9a2723072529ed44e0fcf25d1ead7e8c06215')
    b=reference('480b','1b6749ddd884ac70f5482734d10e2857443012fbd5127584adc96f6ff3d7a828')
    require(b['seal']==json.loads(Path(__file__).with_name('seal480b.json').read_bytes()),'480b seal')
    validate(d,old,b)
    edits=[('by','r06/replace/q2','harm'),('entry','r06/union/q3','empty'),
           ('entry','r06/defer/q0','n'),('parts','prior/direct/q1','h'),
           ('parts','counter/replace/q1','e'),('matched','new/direct9/q1','h'),
           ('matched','prior/defer/q4','e'),('by','r08b_time/defer/q0','n'),
           ('by','r08b_order/union/q2','loss'),('sessions','r06/replace','lost'),
           ('sessions','r06/union','new_errors'),('sessions','r08b_time/direct9','n'),
           ('parts','new/ranked/q0','gain')]
    for tab,k,f in edits:
        bad=deepcopy(d)
        bad[tab][k][f]+=1
        try:
            validate(bad,old,b)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,k,f))
    require(digest(d)==FP,'480c aggregate')
    print('480c: 1800 distinct prior positions, 106 constructed ordinary sides,',len(edits),'alterations rejected.')
    print('rule H E fixed harm entry-H/E prior-H/E new-H/E R08B harm (order/time)')
    for r in RULES:
        def all_rows(tab,src):
            return total(x for k,x in d[tab].items() if k.startswith(f'{src}/{r}/'))
        print(r,*numbers(all_rows('by','r06'),'h e fixed harm'),
              *(numbers(all_rows(tab,src),'h e') for tab,src in
                [('entry','r06'),('matched','prior'),('matched','new')]),
              *(all_rows('by',s)['harm'] for s in SOURCES[1:]))


if __name__=='__main__':
    main()
