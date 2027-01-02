"""Reconcile 479c with 471 transition windows and 476d request counts.

Only committed summaries. Inclusion of individual masks is tested in the
capture program. Marginal bounds here are necessary, not sufficient, for
that inclusion. No raw archives or probe implementations are imported.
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

REV='73cd3b3c4f732904851b1fc4387bedbc32e53e63'
FINGERPRINT='db49bcc5ec4038eb7ab18e516cf9a2723072529ed44e0fcf25d1ead7e8c06215'
RULES='full defer union success conflict ask sparse'.split()
MODES='fifth burst none'.split()
CASES={'r04':36,'r05':72,'r06':216,'r08b_order':12,'r08b_time':12}
WINDOWS={'r04':30,'r05':4,'r06':9}
OLD={'none':'none','fifth':'drop0'}
BY='n h e same ask lost changes ch ce gain drop harm fixed'
ENTRY='n seen before h e h250 e250'


def total(rows):
    a=Counter()
    for row in rows:
        a.update(row)
    return a


def counts(row,fields,k):
    require(row.keys()<=set(fields.split()) and 'n' in row,k)
    size(row,' '.join(row),k)
    return Counter(row)


def subset(n,h,e,N,H,E,key):
    require(0<=h<=H and 0<=e<=E and 0<=n-h-e<=N-H-E,key)


def validate(doc,old,windows):
    seal=doc['seal']
    require(set(doc)=={'seal','by','entry','sessions'} and seal['blocks']==336 and
            seal['rules']==RULES and seal['modes']==MODES,'design')
    groups={f'{s}/{m}/{r}' for s,m,r in product(CASES,MODES,RULES)}
    cells={f'{k}/q{q}' for k,q in product(groups,range(6))}
    require(doc['sessions'].keys()==groups and doc['by'].keys()==cells and
            doc['entry'].keys()=={k for k in cells if k.split('/')[0] in WINDOWS},'keys')
    by={k:counts(x,BY,k) for k,x in doc['by'].items()}
    entry={k:counts(x,ENTRY,k) for k,x in doc['entry'].items()}
    all_totals={}
    for k,x in by.items():
        s,m,r,q=k.split('/')
        full,base,union=[by[f'{s}/{m}/{a}/{q}'] for a in ('full','defer','union')]
        n,h,e,c,u,v=numbers(x,'n h e changes ch ce')
        require(n==full['n']==base['n'] and h+e<=n and c==full['changes'],k)
        subset(c,u,v,n,h,e,k)
        require(x['lost']<=x['ask']<=n and x['same']<=n,k)
        if r!='sparse':
            require(not x['lost'],k)
        if r in ('full','union','defer'):
            require(not x['ask'],k)
        g,d,a,f=numbers(x,'gain drop harm fixed')
        require(h-base['h']==g-d and e-base['e']==a-f,k)
        require(g<=h and d<=base['h'] and a<=e and f<=base['e'] and
                g<=f and a<=d and g+d<=n and a+f<=n,k)
        require(-d<=u-base['ch']<=g and -f<=v-base['ce']<=a,k)
        if r=='defer':
            require(not g+d+a+f,k)
        if r in ('full','defer'):
            require(h+e==n and u+v==c,k)
        if r=='full':
            require(x['same']==n,k)
        if r!='defer':
            # Every response to a correct question retains the exact path.
            # Union contains every surviving path. Check changes and their
            # complements separately so that opposite shifts cannot cancel.
            for field in ('h','e','ch','ce','same','gain','harm'):
                require(union[field]<=x[field]<=full[field],(k,field))
            for field in ('drop','fixed'):
                require(full[field]<=x[field]<=union[field],(k,field))
            for field,part in [('h','ch'),('e','ce')]:
                require(union[field]-union[part]<=x[field]-x[part]<=full[field]-full[part],k)
            require(h<=x['same']<=h+e and e<=full['e'],k)
        if r=='full' or r=='defer' and m in OLD:
            arm='full/carry' if r=='full' else OLD[m]+'/defer'
            prev=f'{s}/{arm}/{q}'
            require((n,h,e)==numbers(old['by'][prev],'n h e'),(k,'476d'))
            require((c,u,v)==numbers(old['changes'].get(prev,{}),'n h e'),(k,'476d changes'))
        if s not in WINDOWS:
            continue
        w=entry[k]
        ref=windows['entry'][f'{s}/full/base/{q[1:]}']
        require(numbers(w,'n seen before')==numbers(ref,'n seen first250'),(k,'471 windows'))
        require(n==windows['by'][f'{s}/full/base/{q[1:]}']['n'],(k,'471 requests'))
        require(w['seen']==c+(WINDOWS[s] if q=='q1' else 0) and
                w['seen']<=w['n'] and w['before']<=w['seen'],k)
        subset(w['before'],w['h250'],w['e250'],w['seen'],w['h'],w['e'],k)
        subset(w['seen'],w['h'],w['e'],n,h,e,k)
        subset(c,u,v,w['seen'],w['h'],w['e'],k)
        if r in ('full','defer'):
            require(w['h']+w['e']==w['seen'],k)
        if r!='defer':
            for field in ('h','e','h250','e250'):
                require(entry[f'{s}/{m}/union/{q}'][field]<=w[field]<=
                        entry[f'{s}/{m}/full/{q}'][field],(k,field))
            require(u<=w['h'] and v<=w['e'],k)
        if r=='full':
            require(w==entry[f'{s}/fifth/full/{q}'],k)
    for k,row in doc['sessions'].items():
        s,m,r=k.split('/')
        size(row,'n errors',k)
        a=total(by[f'{k}/q{q}'] for q in range(6))
        require(row['n']==CASES[s] and row['errors']<=min(row['n'],a['e']) and
                bool(row['errors'])==bool(a['e']),k)
        if r!='defer':
            high=doc['sessions'][f'{s}/{m}/full']['errors']
            low=doc['sessions'][f'{s}/{m}/union']['errors']
            require(low<=row['errors']<=high,k)
        if r=='full':
            require(row==doc['sessions'][f'{s}/fifth/full'],k)
        if r=='sparse':
            # Every fifth attempted question on each of at most two lines
            # per session is intentionally unanswered.
            require(0<=a['ask']-5*a['lost']<=8*CASES[s],k)
        if s in WINDOWS:
            a.update({'w'+f:v for f,v in total(entry[f'{k}/q{q}'] for q in range(6)).items()})
        a.update(dict(sessions=row['n'],affected=row['errors']))
        all_totals[s,m,r]=a
    for m,r in product(MODES,RULES):
        x=total(all_totals[s,m,r] for s in WINDOWS)
        require(numbers(x,'n changes wn wseen wbefore sessions')==
                (231656,3464,3599,3507,2660,324),(m,r,'dates'))
        p,q=[all_totals[s,m,r] for s in ('r08b_order','r08b_time')]
        require(numbers(p,'n ask lost same')==numbers(q,'n ask lost same') and
                (p['n'],p['changes'],q['changes'])==(6088,107,99),(m,r,'same R08B inputs'))
    return all_totals


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('479c',REV,'probe',extra=('capture476.py','@phase_transfer476.py',
         'capture476d.py','@phase_gap476d.py','results471.json','results476d.json',
         'capture471.py','capture476c.py','r08_425b.py','@phase_handoff469.py',
         '@phase_scope467.py','@phase_pending467b.py'))
    old=reference('476d','87ecb14131743c6ed5ec5db3c4520b52e55d4c419e9217b2a0fff30dc9094434')
    win=reference('471','0a740d6868ba8554c11e7f3fd11e071bc376df6aa93aa11f90ee2417b5dbbcd0')
    stats=validate(d,old,win)
    edits=[('by','r04/fifth/full/q1','h'),('by','r05/none/defer/q4','e'),
           ('by','r06/burst/union/q3','ask'),('entry','r04/fifth/full/q0','seen'),
           ('entry','r05/none/success/q0','before'),('entry','r06/burst/sparse/q2','n'),
           ('by','r06/fifth/ask/q1','gain'),('by','r06/none/sparse/q1','ce'),
           ('entry','r06/none/conflict/q0','e250'),('by','r08b_order/none/ask/q0','ask'),
           ('by','r08b_time/burst/sparse/q0','lost'),('sessions','r06/fifth/ask','errors'),
           ('sessions','r08b_order/burst/union','n')]
    for tab,key,field in edits+[('by','r06/none/ask/q1','extra_exclusion'),
                                ('by','r06/none/sparse/q1','unanswered')]:
        bad=deepcopy(d)
        row=bad[tab][key]
        if field=='extra_exclusion':
            # Keep H/E delta identities and the total fixed. A new
            # exclusion on a full-correct item violates containment.
            row['h']-=1
            row['e']+=1
            row['drop']+=1
            row['harm']+=1
        elif field=='unanswered':
            row['lost']=row['ask']
        else:
            row[field]=row.get(field,0)+1
        try:
            validate(bad,old,win)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,field))
    require(digest(d)==FINGERPRINT,'479c aggregate')
    print('479c: 231656 requests and 3599 transitions, 324 + 12 sessions.',len(edits)+2,
          'alterations rejected. R08B has two labels for the same observations.')
    print('R06 requests H E first-H250 first-E250')
    for m in MODES:
        for r in ('defer','conflict','ask'):
            print(m,r,*numbers(stats['r06',m,r],'ask h e wh250 we250'))
        a,b=[stats['r06',m,r] for r in ('ask','conflict')]
        require(a['ask']<b['ask'] and a['wh250']>b['wh250'] and
                a['we250']>b['we250'] and a['e']>b['e'],(m,'R06 mixed result'))
    print('No timing measurements. The R06 no-increase criterion vs conflict failed in all modes.')


if __name__=='__main__':
    main()
