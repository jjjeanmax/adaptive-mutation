"""Aggregate-only audit of 485C against 369, 401B and 485B.

No private labels, model imports or clocks. The published aggregates do not
identify each record's per-phase counts. Thus visibility ceilings can be
checked for feasibility and consistency but not reconstructed row by row.
"""
from copy import deepcopy
from pathlib import Path
import os
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify485b import history, PLANS, EXTRA, FP as PREVIOUS

PROGRAM = '25ed43359732b15f701e0ceec2440262422d37b2'
REV = '2363ad30c581a3a802672fb3f60a0b876622e135'
FP = '41f99c57553b33d7b5e29ce94090e9d1e374edf1d034efc0829ab0f0c6264ee6'
RESPONSES = '3baf950f4c2c2834299be13c9c9eab2ca2cc20c4f4670561ef3a7dc5bd335862'
RULES = ('legacy','agreement','joint','suffix','phase','context')
FIELDS = 'n h e missing gain harm changed'
# Sizes, six-phase counts, masked positions, after-gap counts and reported
# 4/32 ceilings. The last two columns support regression checks only.
DESIGN = {'r04': (9425,24,4,1173,290,20,4),
          'r05': (24355,36,6,3057,763,33,4),
          'r06': (168686,216,36,21090,5264,198,23)}


def denominators():
    # An absent phase is neither successful nor unsuccessful. A hidden
    # position belongs to the true class and remains in its denominator.
    # Check every possible nonempty class size and the frontier just to
    # either side of the largest permitted count of hidden positions.
    for n in range(1,1+max(x[0] for x in DESIGN.values())):
        minimum = (4*n+4)//5
        for missing in (n//5,1+n//5):
            require((n-missing>=minimum)==(5*missing<=n),n)
    require(sum(v[1] for v in DESIGN.values())==276,'sessions')


def blocks(row,legacy,allrows,src,plan,method):
    size(row,'n passed six pass_six possible possible_six gained lost',method)
    _,n,six,_,_,cap,cap6 = DESIGN[src]
    if plan!='4/32':
        cap,cap6 = n,six
    require(numbers(row,'n six possible possible_six')==(n,six,cap,cap6),method)
    a,b,u,v = numbers(row,'passed pass_six gained lost')
    old,old6 = numbers(legacy,'passed pass_six')
    require(0<=b<=cap6<=six and 0<=a-b<=cap-cap6<=n-six,method)
    require(a-u==old-v>=0 and old+u<=cap and -v<=b-old6<=u,method)
    require(u<=allrows['gain'] and v<=allrows['harm'],method)
    # A new H can restore a pass only when the old record failed on a
    # represented phase. No change of a previously correct singleton.
    if method=='legacy':
        require(not u and not v,method)


def checkrows(rows,base,src,plan,method):
    label = src,plan,method
    n,_,_,hidden,after,_,_ = DESIGN[src]
    if plan!='4/32':
        hidden = 0
    q = tuple(f'q{i}' for i in range(6))
    roles = ('routine','incident') if src=='r04' else ('routine','preparation','incident')
    transitions = tuple('transition_'+j for j in (q[1:] if src=='r04' else q))
    stages = ('start','ongoing','transition')
    tags = {'all',*q,*roles,*stages,*transitions}
    if hidden:
        tags.add('after_gap')
        require(numbers(rows['after_gap'],'n missing')==(after,0),label)
    require(set(rows)==tags and numbers(rows['all'],'n missing')==(n,hidden),label)
    for tag,r in rows.items():
        size(r,FIELDS,label)
        prev = base[tag]
        count,h,e,miss,gain,harm,changed = numbers(r,FIELDS)
        require(0<count and count==prev['n'] and miss==prev['missing'],label)
        require(h+e<=count-miss and h==prev['h']+gain and e==prev['e']+harm,label)
        # Changing a mask which already excludes the true phase does not
        # create a second exclusion. Do not equate changed with gain+harm.
        require(0<=changed-gain-harm<=prev['e'] and changed<=count-miss-prev['h'],label)
        if method=='legacy':
            require(not changed,label)
        if tag.startswith('transition_'):
            part = rows[tag.split('_')[1]]
            require(all(r[f]<=part[f] for f in r),label)
    for sub,target in ((roles,'all'),(q,'all'),(stages,'all'),(transitions,'transition'),
                       (roles[:-1],'q0'),(q[1:],'incident')):
        require(all(sum(rows[t][k] for t in sub)==v for k,v in rows[target].items()),label)


def validate(d,seal,old,prior,archive):
    require(set(d)=={'seal','totals','blocks'} and d['seal']==seal,'sections')
    require(seal['program']==PROGRAM and seal['blocks']==276 and
            seal['methods']==list(RULES),'seal')
    meta = seal['training']
    require(meta['product']==prior['seal']['training']['coarse'] and
            meta['legacy']==old['seal']['tables'] and meta['keys']==[2,3,2,9],'training')
    keys = {f'{s}/{p}/{m}' for s in DESIGN for p in PLANS for m in RULES}
    require(set(d['blocks'])==keys and
            {k.rsplit('/',1)[0] for k in d['totals']}==keys,'keys')
    for src in DESIGN:
        for plan in PLANS:
            prefix = src+'/'+plan+'/'
            groups = {m:{k.rsplit('/',1)[1]:v for k,v in d['totals'].items()
                         if k.startswith(prefix+m+'/')} for m in RULES}
            legacy = d['blocks'][prefix+'legacy']
            base = groups['legacy']
            for m,rows in groups.items():
                checkrows(rows,base,src,plan,m)
                blocks(d['blocks'][prefix+m],legacy,rows['all'],src,plan,m)
                for tag,r in rows.items():
                    if m=='joint':
                        # Every joint promotion must also be an agreement.
                        a = groups['agreement'][tag]
                        require(all(r[k]<=a[k] for k in ('gain','harm','changed')),tag)
                    if tag!='after_gap':
                        ref = d['totals'][src+'/full/legacy/'+tag]
                        require(ref['n']==r['n'],tag)
            if src!='r06':
                k = prefix+'replicated'
                for ref in (old,prior):
                    require(numbers(legacy,'n passed six pass_six')==
                            numbers(ref['blocks'][k],'n passed six pass_six'),k)
                for tag,row in base.items():
                    key = k+'/'+tag
                    require(numbers(row,'n h e missing')==
                            numbers(old['totals'][key],'n correct excluded missing')==
                            numbers(prior['totals'][key],'n h e missing'),key)
            if plan!='4/32':
                which = 'full' if plan=='full' else 'loss'
                actual = archive['passes'][src]
                require(numbers(legacy,'passed pass_six')==
                        (actual[which],actual[which+'_six']),prefix)
                for key,r in archive['main'][src].items():
                    tag,m = key.split('/')
                    if m==which:
                        require(numbers(r,'n correct excluded')==numbers(base[tag],'n h e'),key)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    doc = source('485c',REV,'refine',extra=(*EXTRA,'capture485b.py','capture401b.py',
                 'seal485b.json','results485b.json','results401b.json'))
    denominators()
    refs = (doc['seal'],history(),reference('485b',PREVIOUS),reference('401b',RESPONSES))
    validate(doc,*refs)
    rejected = 0
    for src in DESIGN:
        for plan in PLANS:
            base = f'{src}/{plan}/joint'
            for tab,key,fields in (
                    ('totals',base+'/all',('missing','gain','harm','changed')),
                    ('blocks',base,('n','six','possible','possible_six','passed','pass_six'))):
                for f in fields:
                    altered = deepcopy(doc)
                    altered[tab][key][f] += 1
                    try:
                        validate(altered,*refs)
                    except ValueError:
                        rejected += 1
                    else:
                        raise ValueError((key,f))
    require(digest(doc)==FP,'summary checksum')
    print(rejected,'count alterations rejected. Joint gains, harm, routine gains, transition gains')
    for src in DESIGN:
        for plan in PLANS:
            rows = doc['totals']
            k = f'{src}/{plan}/joint/'
            print(k,*numbers(rows[k+'all'],'gain harm'),rows[k+'routine']['gain'],
                  rows[k+'transition']['gain'])


if __name__=='__main__':
    main()
