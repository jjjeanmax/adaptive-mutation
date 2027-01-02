"""Verify 475b aggregates locally, without SQLite, model inference or replay.

The seed reconstructs the assignments, not evidence that a write happened.
The provisional row, committed recipient and assigned role are different
targets. Aggregate checks cannot regenerate individual clocks or receipts.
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

REV = '43b438624a4b594735f6a52e10b0f0d5c5607fc0'
MODES = ['stable','switch','cancel','busy','decoy']
VIEWS = ['full','missing','late']
KINDS = ['distinct','inventory','independent']
RULES = ['absent','last','direct','phase']
N = 32
LIMIT = 250_000_000


def assignments():
    """Reconstruct which side receives both writes only for independent pairs.

    All other pairs use each side exactly once regardless of random order.
    No worker state, predicted mask, raw value or result table is used.
    """
    design=list(product(MODES,VIEWS,KINDS))
    first,ordinary=Counter(),Counter()
    for i in range(N):
        rng=Random(f'475b/False/{i}')
        rng.randrange(1,1<<28)
        rng.randrange(1,1<<29)
        order=list(range(len(design)))
        rng.shuffle(order)
        for index in order:
            cell=design[index]
            mode,_,kind=cell
            side=rng.randrange(2)
            shared=rng.randrange(2)
            if kind=='independent':
                first[cell]+=2*int(shared==int(mode=='switch'))
                # The decoy selects the opposite prehistory.
                ordinary[cell]+=int((shared==side)!=(mode=='decoy'))
            # Consume probe order, erased side, role order and two arm orders.
            rng.sample(range(2),2)
            rng.randrange(2)
            rng.sample(range(2),2)
            for _ in range(2):
                rng.sample(range(6),6)
    return first,ordinary


def expected_roles(cell,rule,unique,ordinary):
    """Counts of h and e in order q0, q5, pair (pair e means either)."""
    mode,_,kind=cell
    unknown=((0,0),)*3
    if rule=='last':
        return unknown  # Common preceding J with both labels in training.
    if kind=='inventory':
        return ((0,N),(N,0),(0,N))  # Both histories indicate C.
    if not unique:
        return unknown
    if kind=='independent':
        h=ordinary[cell]
        return ((h,N-h),(N-h,h),(0,N))
    return ((0,N),)*3 if mode=='decoy' else ((N,0),)*3


def timed(row,expected,key):
    size(row,'n h e own h250 early strict after_lock cost_ns confirmed_ns',key)
    require(numbers(row,'n h e')==expected,key)
    n,h,e=expected
    own,fast,early,strict,after=numbers(row,'own h250 early strict after_lock')
    require(h+e<=n and early<=n and own<=h and fast<=h and after<=own,key)
    require(max(0,h+early-n)<=strict<=min(early,own,fast),key)
    # A whole cell costs less than 250 ms, so every issue was within that
    # single deadline. Strict comparison additionally requires both controls.
    require(0<row['cost_ns']<=row['confirmed_ns']<LIMIT and fast==h,key)
    require(strict==after==0,key)


def validate(doc):
    require(set(doc)=={'observed','phase','posting','pairs','seal'},'sections')
    meta=doc['seal']
    require((meta['blocks'],meta['states'],meta['rules'],meta['modes'],meta['views'],meta['pairs'])==
            (N,[15,3],RULES,MODES,VIEWS,KINDS),'design')
    first,ordinary=assignments()
    keys={t:set() for t in ('observed','phase','posting','pairs')}
    totals={(t,r):Counter() for t,r in product(keys,RULES)}
    for cell in product(MODES,VIEWS,KINDS):
        mode,view,kind=cell
        prefix='/'.join(cell)
        keys['observed'].add(prefix)
        single=view=='full' and mode!='busy'
        expected=dict(n=2*N,same_as_control=2*N,none=2*N*(view!='full'),one=2*N*single,
                      both=2*N*(view=='full' and mode=='busy'),cancel=2*N*(mode=='cancel'),
                      changed=2*N*(mode=='switch'))
        left=first[cell] if kind=='independent' else N
        posts={'4':2*N} if mode=='cancel' else {'1':left,'2':2*N-left}
        for r in RULES:
            group=prefix+'/'+r
            unique=single and r!='absent'
            expected[r+'_reserved']=2*N*(unique and mode!='decoy')
            expected[r+'_reservation_error']=2*N*(unique and mode=='decoy')
            a,b,pair=expected_roles(cell,r,unique,ordinary)
            phase={'0':(N,*a),'5':(N,*b)}
            posting={q:(n,n*(unique and mode=='stable'),n*(unique and mode!='stable'))
                     for q,n in posts.items()}
            parts={}
            for section,want in [('phase',phase),('posting',posting)]:
                total=Counter()
                for label,counts in want.items():
                    k=group+'/'+label
                    keys[section].add(k)
                    require(k in doc[section],k)
                    row=doc[section][k]
                    timed(row,counts,k)
                    total.update(row)
                totals[section,r].update(total)
                parts[section]=total
            # These two tables regroup exactly the same arm executions.
            fields='n early cost_ns confirmed_ns'
            require(numbers(parts['phase'],fields)==numbers(parts['posting'],fields),group)
            if mode=='stable' and kind=='distinct' and r in ('direct','phase'):
                require(parts['phase']==parts['posting'],group)
            keys['pairs'].add(group)
            require(group in doc['pairs'],group)
            x=doc['pairs'][group]
            size(x,'n h e strict after_lock',group)
            require(numbers(x,'n h e')==(N,*pair),group)
            for field in ('h','strict','after_lock'):
                u,v=(doc['phase'][group+'/'+q][field] for q in '05')
                require(max(0,u+v-N)<=x[field]<=min(u,v,x['h']),group)
            require(max(a[1],b[1])<=x['e']<=min(N,a[1]+b[1]),group)
            totals['pairs',r].update(x)
        require(prefix in doc['observed'],prefix)
        size(doc['observed'][prefix],' '.join(expected),prefix)
        require(doc['observed'][prefix]==expected,prefix)
    for section,want in keys.items():
        require(set(doc[section])==want,section)
    # Timing totals are empirical. The two early decisions had no singleton.
    for r,early,own_role,own_post,cost,confirmed in zip(
            RULES,(2,0,0,0),(298,0,494,509),(0,109,107,121),
            (12069200,31616600,30496000,32371100),
            (57710800,79113500,77029600,105092900),strict=True):
        for t,own in [('phase',own_role),('posting',own_post)]:
            x=totals[t,r]
            require(numbers(x,'n early own cost_ns confirmed_ns')==
                    (2880,early,own,cost,confirmed),(t,r))
        require(numbers(totals['pairs',r],'n strict after_lock')==(1440,0,0),r)
    for r in ('direct','phase'):
        require(numbers(totals['phase',r],'h e')==(800,672),r)
        require(numbers(totals['pairs',r],'h e')==(96,640),r)
        require(numbers(totals['posting',r],'h e')==(192,576),r)
    return totals


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('475b',REV,'reservation',extra=('capture473.py','@phase_pending467b.py',
             '@phase_handoff469.py','@phase_scope467.py'))
    totals=validate(d)
    edits=[('observed','cancel/full/inventory','phase_reserved'),
           ('observed','decoy/full/distinct','direct_reservation_error'),
           ('observed','busy/full/independent','both'),('observed','stable/late/inventory','none'),
           ('observed','switch/missing/distinct','same_as_control'),
           ('phase','switch/full/independent/direct/0','h'),
           ('phase','stable/full/inventory/phase/0','e'),
           ('phase','stable/full/distinct/phase/5','strict'),
           ('phase','cancel/full/distinct/absent/0','early'),
           ('phase','decoy/late/inventory/last/5','h250'),
           ('posting','switch/full/independent/phase/1','n'),
           ('posting','cancel/full/inventory/last/4','e'),
           ('posting','busy/full/independent/phase/2','confirmed_ns'),
           ('posting','decoy/full/distinct/direct/2','cost_ns'),
           ('posting','stable/full/distinct/last/1','own'),
           ('pairs','stable/full/distinct/direct','after_lock'),
           ('pairs','switch/missing/distinct/phase','h'),
           ('pairs','decoy/full/independent/phase','e')]
    for section,key,field in edits:
        edited=deepcopy(d)
        edited[section][key][field]+=1
        try:
            validate(edited)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d)=='0dce9aabcfb0de4d125b786fda9410fa79e65c94a447af96c62e6647b1ba3c36','475b totals')
    print('475b verified. 1440 pairs, 2880 tasks, 45 conditions.',len(edits),'alterations rejected.')
    for rule in RULES:
        print(rule,'h/e/n for role, posting and role pair:',
              *(numbers(totals[t,rule],'h e n') for t in ('phase','posting','pairs')))
    print('Strict and after-lock hits: 0. No individual clock or receipt replay. Synthetic roles only.')


if __name__ == '__main__':
    main()
