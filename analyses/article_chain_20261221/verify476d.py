"""Reconcile 476d against 471 and 476c using only the frozen summaries.

The five loss offsets are dependent replays. The two R08B references label
the same observations. A changed label is not a timed decision window.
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

REV='798b26f2d2fa5cd73b148a77e6b3b03d73157cec'
RULES=['base','carry','guard','force','defer']
MODES=['full','none']+['drop'+str(i) for i in range(5)]
OLD={'r04':30,'r05':4,'r06':9}
SOURCES=[*OLD,'r08b_order','r08b_time']
PREV={'full':'full','none':'none','drop0':'fifth'}
ALT={'full':'full','none':'none','drop4':'hidden'}
NHE='n h e'
DELTA='gain lost harm fixed diff'
# Per-archive totals for the carry control, in MODES order.
ERRORS={
    'r04':([20,42,28,26,24,24,23],[0,7,3,2,0,0,2]),
    'r05':([195,304,225,215,217,223,212],[5,18,8,6,9,9,6]),
    'r06':([629,915,683,695,690,708,667],[22,54,29,27,27,33,26]),
    'r08b_order':([0,4,1,0,2,1,2],[0,2,0,0,1,0,1]),
    'r08b_time':([98,102,99,98,100,99,100],[89,89,89,89,89,89,89]),
}
GAINS={'r04':[0,0,3,1,0,0,1],'r05':[0,0,1,1,1,4,1],
       'r06':[0,0,6,5,2,10,5],'r08b_order':[0,0,0,0,1,0,1],
       'r08b_time':[0,0,0,0,1,0,1]}


def baseline(s,m,q,x,y,old,extra):
    if s in OLD:
        prev=PREV.get(m,'full')
        k=f'{s}/{prev}/base/{q}'
        b=old['by'][k]
        t=old['entry'][k]
        # 471 counts initial visible entries. 476d only counts a change
        # from a previous label on this lane, missing the first active q1.
        skipped=OLD[s] if q==1 else 0
        require(x['n']==b['n'] and y['n']==t.get('seen',0)-skipped,k)
        if m in PREV:
            require(numbers(x,NHE)==numbers(b,NHE),(k,'471 requests'))
            require(numbers(y,NHE)==(t.get('seen',0)-skipped,t.get('h',0)-skipped,t.get('e',0)),
                    (k,'471 visible changes'))
    else:
        prev=ALT.get(m,'full')
        k=f'{s}/{prev}/recover/q{q}'
        for section,row in (('returns',x),('changes',y)):
            ref=extra[section][k]
            require(row['n']==ref['n'],k)
            if m in ALT:
                require(numbers(row,NHE)==numbers(ref,NHE),(k,section,'recover'))
        if m in ALT:
            # 476c measures carry against recover. 476d reverses this comparison.
            ref=extra['returns'][k.replace('recover','carry')]
            require(numbers(x,DELTA)==numbers(ref,'lost gain fixed harm diff'),(k,'reversed'))


def cell(rows,changes,k):
    old=rows['carry']
    for r,x in rows.items():
        y=changes[r]
        size(x,NHE+(' '+DELTA if 'diff' in x else ''),(k,r))
        size(y,NHE,(k,r,'changes'))
        n,h,e=numbers(x,NHE)
        g,l,a,f,d=numbers(x,DELTA)
        require(0<n==old['n'] and h+e<=n and y['n']==changes['carry']['n'],(k,r))
        require(y['h']<=h and y['e']<=e and 0<=y['n']-y['h']-y['e']<=n-h-e,(k,r))
        require(h-old['h']==g-l and e-old['e']==a-f,(k,r,'delta'))
        require(max(g+l,a+f)<=d<=n and g<=h and l<=old['h'] and a<=e and f<=old['e'],k)
        require(-l<=y['h']-changes['carry']['h']<=g and
                -f<=y['e']-changes['carry']['e']<=a,k)
        if r!='guard':
            require(h+e==n and g==f and l==a,(k,r,'singleton'))
        if r=='carry' or k[1]=='full' and r!='base' or k[1]=='none' and r=='defer':
            require(d==0,(k,r,'unchanged'))
    guard,force,defer=(Counter(rows[r]) for r in RULES[2:])
    require(guard['harm']==0 and guard['fixed']==force['fixed'] and
            guard['lost']==force['lost'] and guard['gain']==defer['gain'],k)
    require(guard['diff']==force['diff']==force['gain']+force['lost'],k)
    require(defer['diff']==defer['gain'] and defer['lost']==0,k)
    require(changes['defer']==changes['carry'] and
            changes['guard']['h']==changes['carry']['h'] and
            changes['guard']['e']==changes['force']['e'],(k,'changed labels'))
    if k[2]!=1:
        require(not defer['gain'] and changes['force']==changes['carry'],k)


def validate(doc,old,extra):
    seal=doc['seal']
    require(set(doc)=={'seal','by','changes'} and seal['blocks']==336 and
            seal['rules']==RULES and seal['modes']==MODES,'design')
    expected={f'{s}/{m}/{r}/q{q}' for s,m,r,q in product(SOURCES,MODES,RULES,range(6))}
    require(doc['by'].keys()==expected and doc['changes'].keys()==
            {k for k in expected if not(k.startswith('r04/') and k.endswith('/q0'))},'cells')
    all_totals={}
    for s,m in product(SOURCES,MODES):
        totals={r:Counter() for r in RULES}
        for q in range(6):
            def row(section,r):
                return doc[section].get(f'{s}/{m}/{r}/q{q}',dict(n=0,h=0,e=0))
            rows={r:row('by',r) for r in RULES}
            changes={r:row('changes',r) for r in RULES}
            baseline(s,m,q,rows['base'],changes['base'],old,extra)
            cell(rows,changes,(s,m,q))
            for r in RULES:
                x,y=rows[r],changes[r]
                totals[r].update(x)
                totals[r].update({'t'+f:v for f,v in y.items()})
                if s not in OLD and m in ALT and r=='carry':
                    k=f'{s}/{ALT[m]}/carry/q{q}'
                    require(numbers(x,NHE)==numbers(extra['returns'][k],NHE) and
                            y==extra['changes'][k],(k,'476c carry'))
        i=MODES.index(m)
        require(numbers(totals['carry'],'e te')==tuple(nums[i] for nums in ERRORS[s]),s)
        require(totals['defer']['gain']==GAINS[s][i],(s,m,'net defer'))
        for r,v in totals.items():
            require(numbers(v,'n tn')=={'r04':(14187,82),'r05':(48783,847),'r06':(168686,2535),
                    'r08b_order':(6088,107),'r08b_time':(6088,99)}[s],(s,m,r))
            all_totals[s,m,r]=v
    for i,m in enumerate(MODES):
        for r in RULES:
            a,b=(all_totals[s,m,r] for s in SOURCES[-2:])
            require(a['diff']==b['diff'],(m,r,'same R08B inputs'))
        def combined(rule):
            x=Counter()
            for s in OLD:
                x.update(all_totals[s,m,rule])
            return x
        g,l=[0,46,22,14,7,29,15][i],[0,120,7,6,14,6,13][i]
        d=[0,0,10,7,3,14,7][i]
        require(numbers(combined('guard'),DELTA)==(d,l,0,g,g+l),m)
        require(numbers(combined('force'),DELTA)==(g,l,l,g,g+l),m)
        require(numbers(combined('defer'),DELTA)==(d,0,0,d,d),m)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    doc=source('476d',REV,'gap',extra=('capture476.py','@phase_transfer476.py',
         'results471.json','results476c.json','capture471.py','capture476c.py','r08_425b.py',
         '@phase_handoff469.py','@phase_scope467.py','@phase_pending467b.py'))
    old=reference('471','0a740d6868ba8554c11e7f3fd11e071bc376df6aa93aa11f90ee2417b5dbbcd0')
    extra=reference('476c','87febcae9b133fb4f7ef85ba0b6e3250f0e6d73cc796595320bdbf443e7e61cb')
    validate(doc,old,extra)
    edits=[('by','r04/drop0/base/q1','h'),('by','r05/drop2/carry/q0','n'),
           ('by','r08b_order/drop4/base/q0','diff'),('by','r08b_time/full/carry/q3','e'),
           ('by','r06/drop1/defer/q1','gain'),('by','r04/drop2/guard/q0','harm'),
           ('by','r06/drop4/force/q1','lost'),('by','r05/none/defer/q2','e'),
           ('changes','r04/drop0/base/q1','n'),('changes','r06/none/base/q1','h'),
           ('changes','r05/drop4/force/q1','e'),('changes','r08b_time/none/carry/q1','h'),
           ('changes','r08b_order/drop4/defer/q1','n')]
    for tab,key,field in edits:
        bad=deepcopy(doc)
        row=bad[tab][key]
        row[field]=row.get(field,0)+1
        try:
            validate(bad,old,extra)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,field))
    swaps=[('drop0','drop4'),('drop1','drop3'),('r08b_order','r08b_time')]
    for left,right in swaps:
        bad=deepcopy(doc)
        for section in ('by','changes'):
            for key,row in doc[section].items():
                if left in key:
                    partner=key.replace(left,right)
                    bad[section][key],bad[section][partner]=doc[section][partner],row
        try:
            validate(bad,old,extra)
        except ValueError:
            continue
        raise ValueError(('accepted swapped groups',left,right))
    require(digest(doc)=='87ecb14131743c6ed5ec5db3c4520b52e55d4c419e9217b2a0fff30dc9094434',
            '476d aggregate')
    print('476d verified. 471 fifth=drop0, 476c hidden=drop4.',len(edits)+len(swaps),'alterations rejected.')
    print('R04-R06 defer gains 10/7/3/14/7, no added exclusions, no changed-label improvements.')
    print('R08B defer +1 at offsets 2 and 4 under each label convention. No timing replay.')


if __name__=='__main__':
    main()
