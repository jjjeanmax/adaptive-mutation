"""Cross-check the natural gaps with the prior time study and role audit."""
from collections import Counter, defaultdict
from copy import deepcopy
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify484c import DESIGN, VIEWS, FP as PREVIOUS, split
from verify485t import FP as PAIRED

REV = '53da7336db842f055d3335028c27bc1eea517ee0'
FP = '781f165d4b3678dcf5e7c80f9fbbfa6f359d63caeaa64980f1a16454953cf8dd'
RULES = ('event','simple','count','last','all','direct_all')
BOTH = RULES[:2]
PARTS = ('none','single','multi','empty')
FIELDS = 'n h e own strict allcost '+' '.join(x+'_'+m for x in BOTH
                                             for m in ('gain','loss','fixed','harm'))


def validate(d,ref,roles,paired):
    seal = d['seal']
    require(seal['legacy']==ref['seal']['observations'] and
            seal['training']==ref['seal']['training'] and seal['blocks']==324
            and seal['grids']==seal['training']['phase'] and seal['rules']==list(RULES),'fit')
    for t in (*VIEWS,'splits','roles','notices'):
        idx = 2 if t in ('splits','roles') else 1
        for key,row in d[t].items():
            parts = key.split('/')
            rule = parts[idx]
            require(rule in RULES,key)
            n,h,e,v,cost,own,strict = numbers(row,'n h e empty allcost own strict')
            size(row,('n' if v==n else FIELDS)+(' empty' if v else ''),key)
            require(n>0 and cost<=strict<=own<=h<=n-v-e,key)
            for base in BOTH:
                parts[idx] = base
                prev = d[t]['/'.join(parts)]
                require(numbers(prev,'n empty')==(n,v),key)
                g,l,f,k = (row.get(base+'_'+x,0) for x in ('gain','loss','fixed','harm'))
                require(h-g==prev.get('h',0)-l>=0 and h+l<=n-v,key)
                require(e-k==prev.get('e',0)-f>=0 and e+f<=n-v,key)
                require(-l<=strict-prev.get('strict',0)<=g,key)
                require(-l<=cost-prev.get('allcost',0)<=g,key)
                if base==rule or (t in ('splits','roles') and base=='event'
                        and rule!='simple' and parts[1]!='paired' and parts[-1]!='multi'):
                    require(not (g or l or f or k),key)
    for view in VIEWS:
        expected = {f'{s}/{m}/{q}' for s,_,q in map(lambda k:k.split('/'),ref[view])
                    for m in RULES}
        require(set(d[view])==expected,view)
        for key,row in d[view].items():
            src,m,q = key.split('/')
            merged = Counter()
            for group in PARTS:
                r = d['splits'].get(f'{src}/{view}/{m}/{q}/{group}',{})
                before = paired['splits'].get(
                    f'{src}/{view}/event/{q}/'+('unique' if group=='single' else group),{})
                require(numbers(r,'n empty')==numbers(before,'n empty'),key)
                if view=='by':
                    actors = [Counter(d['roles'].get(f'{src}/{a}/{m}/{q}/{group}',{}))
                              for a in ('legit','agent')]
                    require(sum(actors,Counter())==Counter(r),key)
                    if src=='r06' and group=='multi':
                        for role,a in zip(('legit','agent'),actors,strict=True):
                            old = roles['gaps'].get(f'{role}/{q}',{})
                            require(a['n']==old.get('n',0),key)
                            if m in BOTH:
                                require(a['e']==old.get(m,0),key)
                merged.update(r)
            require(Counter(row)==merged,key)
            if m in BOTH:
                require(numbers(row,'n h e empty')==numbers(ref[view][key],'n h e empty'),key)
    cohort = {}
    for key,r in d['sessions'].items():
        parts = key.split('/')
        tag = (parts[0],*parts[2:-1])
        require(cohort.setdefault(tag,r['n'])==r['n']<=DESIGN[parts[0]][0],key)
        require(0<=r['new']<=r['n'] and 0<=r['repaired']<=r['n'],key)
    for src,(_,n,start,gaps,_,_) in DESIGN.items():
        w = d['clock'][src]
        require(w['n']==n and w['multi']==gaps and w['receipts']==ref['clock'][src]['receipts'],src)
        for j,k in enumerate(('first_receipt','extra_receipt','work_multi','work_none','work_single')):
            a = d['timing'][src+'/'+k]
            require(a[0]==(n-start,w['receipts']-n+start,gaps,start,n-start-gaps)[j]
                    and sorted(a[1:])==a[1:],k)
        for m in RULES:
            k = f'{src}/{m}/q1'
            note = d['notices'][k]
            require(note['n']==ref['notices'][src+'/q1']['n'] and
                    (m=='simple' or note['h']==note['n']),k)
            for base in BOTH:
                key = f'{src}/{m}/{base}'
                r = d['sessions'][key]
                x = sum((Counter(v) for z,v in d['by'].items()
                         if z.startswith(f'{src}/{m}/')),Counter())
                require(r['n']==DESIGN[src][0] and r['better']<=r['repaired']<=x[base+'_fixed']
                        and r['worse']<=r['new']<=x[base+'_harm'] and
                        r['better']+r['worse']<=r['n'],key)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    doc = source('485g',REV,'gap',extra=('capture484c.py','capture484.py','capture467.py',
           'capture470.py','capture471.py','@phase_overlap484c.py','@phase_scope467.py',
           '@phase_notice484.py','@phase_preflight464e.py','@phase_finite464f.py'))
    ref = reference('484c',PREVIOUS)
    paired = reference('485t',PAIRED)
    roles = split(ref)
    validate(doc,ref,roles,paired)
    n = 0
    for t in (*VIEWS,'roles','splits','notices','clock','sessions'):
        for k in sorted(doc[t])[:3]:
            for col in (('n','multi') if t=='clock' else ('n',) if t=='sessions'
                        else ('n','h','event_gain','simple_harm')):
                copy = deepcopy(doc)
                copy[t][k][col] = copy[t][k].get(col,0)+1
                try:
                    validate(copy,ref,roles,paired)
                except ValueError:
                    n+=1
                else:
                    raise RuntimeError((t,k,col))
    require(digest(doc)==FP,'totals')
    print(n,'count alterations rejected. Equal baseline incidence and gap partitions.')


if __name__=='__main__':
    main()
