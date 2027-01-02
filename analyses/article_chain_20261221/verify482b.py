"""Verify the sealed 482B summary offline. No capture, traces or models.

The published margins constrain intersections and durations. They do not
reconstruct the individual messages, archive links or paired clock samples.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import re
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference
from verify482a import EXTRA, FP as PREVIOUS

REV = '7b52fd13f7b428d47737b7863c0ed6a1619c599f'
FP = 'd65483a95c2ab9986a6238b20b191ac0cc192e9409321f092c6752f7ecdccdd0'
PROGRAM = '5665bb1cc8c3f99fc22fe573703695815cff314c'
FAMILIES = ('base','ask','fixed','value','lost','late','reorder')
METHODS = ('base','plain') + tuple(f'{p}_{r}' for p,r in product(
    FAMILIES[1:],('phase','direct')))
KINDS = ('full','trim','same','different')
Q = tuple('q'+str(q) for q in range(6))
SINGLE = 'n h e before own strict'
PAIRED = 'n h e unequal own strict'
CHANGES = 'n '+' '.join(a+'_'+b for a,b in product(
    ('h','e','own','strict'),('plus','minus')))
LIMIT = 250_000_000


def total(rows):
    out = Counter()
    for row in rows:
        out.update(row)
    return out


def view(table,prefix):
    return total(x for k,x in table.items() if k.startswith(prefix+'/'))


def baseline(m):
    if m.startswith(('late_','lost_')):
        return 'base' if m.endswith('_phase') else 'plain'
    return m.replace('reorder_','value_')


def intersect(n,x,y,both,key):
    require(max(0,x+y-n)<=both<=min(x,y),key)


def times(x,n,key):
    h,e,b,o,s = numbers(x,'h e before own strict')
    require(h+e<=n and s<=o<=h and b<=n,key)
    intersect(n,h,b,o,key)


def design(d,seal):
    require(set(d)==set('by entry counts links paired contrast ns seal'.split()),'tables')
    require(d['seal']==seal and seal['program']==PROGRAM and
            seal['rules']==['open','copy',*METHODS],'seal')
    require(all(re.fullmatch('[a-f0-9]{64}',seal[k]) for k in ('clock','observations'))
            and seal['clock']!=seal['observations'],'commitments')
    require(set(d['counts'])=={'miss','solo',*KINDS},'strata')
    for k,row in d['counts'].items():
        size(row,'n',k)
    counts = {k:x['n'] for k,x in d['counts'].items()}
    require(numbers(counts,'miss solo full trim same different')==(686,106,1802,1802,540,268)
            and sum(counts.values())==seal['blocks'],'selection')
    require(set(d['entry'])=={m+'/'+q for m,q in product(METHODS,Q)},'entry')
    require(set(d['links'])==set(METHODS) and
            set(d['ns'])=={'control_local','control_route',*METHODS},'readers')
    labels = {}
    for kind in KINDS:
        active = [q for q in Q[1:] if f'{kind}/base/{q}' in d['by']]
        require(active and (kind not in ('full','trim') or active==list(Q[1:])),kind)
        labels[kind] = active
    for tab,methods in [('by',METHODS),('paired',METHODS),('contrast',FAMILIES)]:
        require(set(d[tab])=={f'{k}/{m}/{q}' for k in KINDS for m in methods
                             for q in (['q0'] if tab=='by' else [])+labels[k]},tab)
    return counts,labels


def entries(d,old,ref):
    for m,q in product(METHODS,Q):
        k = m+'/'+q
        x = d['entry'][k]
        a = ref['entry']['r06/'+baseline(m)+'/'+q]
        require(numbers(x,'n empty h e')==numbers(a,'n empty h e'),k)
        if q=='q0':
            require(x=={'n':678,'empty':678},k)
            continue
        size(x,SINGLE+' timed ahead asked received'+(' empty' if a.get('empty') else ''),k)
        n = x['n']-x.get('empty',0)
        times(x,n,k)
        intersect(x['own'],x['strict'],x['timed'],x['ahead'],k)
        policy = m.split('_')[0]
        if policy in ('lost','late','reorder'):
            policy='value'
        sig = ref['signal'].get(f'r06/entry/{policy}/{q}',{})
        asked = sig.get('received',0)
        require(x['asked']==asked and x['received']==(0 if m.startswith(('lost_','late_'))
                else asked),(k,'available'))
        # A full pair contributes its active side once. The additional
        # 106 unpaired positions all belong to q1.
        pair = d['by']['full/'+k]
        solo = old['counts'][q].get('new',0)
        require(n-pair['n']==solo,(k,'solo'))
        extra = {f:x[f]-pair[f] for f in SINGLE.split()}
        require(min(extra.values())>=0,(k,'subset'))
        times(extra,solo,k)


def delivery(d,counts):
    n = counts['solo']+2*sum(counts[k] for k in KINDS)
    for m,row in d['links'].items():
        size(row,'n asked received ignored reads',m)
        a,r,i = numbers(row,'asked received ignored')
        require(row['n']==row['reads']==n and a<=n,m)
        ref = view(d['entry'],m)
        require(ref['asked']<=a and ref['received']<=r,m)
        require(i==(3*a if m.startswith('reorder_') else 0),m)
        require(r==(0 if m.startswith(('late_','lost_')) else a),m)
        if m in ('base','plain'):
            require(a==0,m)
        if m.startswith(('late_','lost_','reorder_')):
            require(a==d['links']['value_phase']['asked'],m)
        require(a<=d['links']['fixed_phase']['asked'],m)
    for p in FAMILIES[1:]:
        require(d['links'][p+'_phase']==d['links'][p+'_direct'],p)
    # Fixed asks about every available predecessor. All selected overlaps
    # have a verified predecessor on each side.
    fixed = d['links']['fixed_phase']['asked']
    require(fixed>=2*(counts['same']+counts['different'])+
            view(d['entry'],'fixed_phase')['asked'],'fixed')
    return n


def outcomes(d,counts,labels,prior,old):
    by,paired = d['by'],d['paired']
    for kind,m in product(KINDS,METHODS):
        prefix = kind+'/'+m+'/'
        active = []
        left = by[prefix+'q0']
        for q in ('q0',*labels[kind]):
            key = prefix+q
            x = by[key]
            size(x,SINGLE,key)
            n = x['n']
            times(x,n,key)
            require(n==x['h']+x['e'] and n>0,key)
            require(numbers(x,'n h e')==numbers(by[f'{kind}/{baseline(m)}/{q}'],'n h e'),key)
            if m in ('base','plain') and kind in ('full','trim'):
                if kind=='full':
                    arm = 'defer' if m=='base' else 'direct9'
                    ref = prior['parts'][f'prior/{arm}/{q}']
                else:
                    arm = 'local' if m=='base' else 'local9'
                    ref = old['by'][arm+'/'+q]
                require(numbers(ref,'n h e')==numbers(x,'n h e'),(key,'archived role'))
            if q=='q0':
                continue
            active.append(x)
            z = paired[key]
            size(z,PAIRED,key)
            require(z['n']==n==z['h']+z['e'] and z['strict']<=z['own']<=z['h']
                    <=z['unequal']<=n and z['e']>=x['e'],key)
            require(z['h']==z['own'] and all(z[f]<=x[f] for f in ('h','own','strict')),key)
            require(numbers(z,'n h e unequal')==numbers(
                paired[f'{kind}/{baseline(m)}/{q}'],'n h e unequal'),(key,'delivery'))
            if kind in ('full','trim'):
                require(n==old['counts'][q]['prior'],key)
                if kind=='trim':
                    require(n-z['unequal']>=old['counts'][q]['empty'],key)
                if m in ('base','plain'):
                    ref = old['full' if kind=='full' else 'paired'][
                        ('local' if m=='base' else 'local9')+'/'+q]
                    require(numbers(z,'n h e')==numbers(ref,'n h e'),(key,'archived pair'))
            else:
                # Identical visible history on both sides. A difference
                # with a missing reply would expose inconsistent masking.
                require(n<=216,key)
                if kind=='same' or baseline(m) in ('base','plain'):
                    require(z['h']==z['unequal']==0,key)
                elif kind=='different':
                    expected = 180 if q=='q1' and not m.startswith('fixed_') else 0
                    require(z['h']==z['unequal']==expected,key)
        a = total(active)
        p = view(paired,kind+'/'+m)
        n = counts[kind]
        require(n==left['n']==a['n']==p['n'],prefix)
        for f in ('h','own','strict'):
            intersect(n,left[f],a[f],p[f],(prefix,f))
        require(max(a['e'],left['e'])<=p['e']<=left['e']+a['e'],prefix)


def changes(d,labels):
    for kind,family in product(KINDS,FAMILIES):
        phase,direct = (('base','plain') if family=='base' else
                        (family+'_phase',family+'_direct'))
        for q in labels[kind]:
            key = f'{kind}/{family}/{q}'
            x,y = (d['paired'][f'{kind}/{m}/{q}'] for m in (phase,direct))
            z = d['contrast'][key]
            size(z,CHANGES,key)
            require(z['n']==x['n']==y['n'],key)
            common = {}
            for f in ('h','e','own','strict'):
                common[f] = x[f]-z[f+'_plus']
                require(common[f]==y[f]-z[f+'_minus'],key)
                intersect(z['n'],x[f],y[f],common[f],key)
            require(common['strict']<=common['own']<=common['h'],key)
            require(numbers(z,'h_plus h_minus')==numbers(z,'e_minus e_plus')==
                    numbers(z,'own_plus own_minus'),key)
            ref = {'late':'base','lost':'base','reorder':'value'}.get(family,family)
            fields = 'h_plus h_minus e_plus e_minus'
            require(numbers(z,fields)==numbers(d['contrast'][f'{kind}/{ref}/{q}'],fields),key)


def ranks(sample):
    n,lo,med,p95,hi = sample
    return [(1,lo),((n+1)//2,med),((95*n+99)//100,p95),(n,hi)]


def timing(d,n):
    clocks = d['ns']
    for k,v in clocks.items():
        require(len(v)==5 and all(type(t) is int and t>=0 for t in v) and
                v[0]==n and v[1:]==sorted(v[1:]) and 0<v[1]<=v[-1]<LIMIT,k)
    require(all(x<=y for x,y in zip(clocks['control_local'],clocks['control_route'])),
            'control order')
    ties = 0
    for m in METHODS:
        # Add each physical read once. Full active roles also occur in entry.
        rows = [x for k,x in d['by'].items() if k.split('/')[1]==m and
                (not k.startswith('full/') or k.endswith('/q0'))]
        entry = view(d['entry'],m)
        require(numbers(entry,'n empty before')==(2594,686,1908),m)
        require(entry['timed']==entry['h'] and entry['ahead']==0,m)
        x = total([*rows,entry])
        require(x['n']-x['empty']==n and x['strict']==0,m)
        ties += n-x['before']
        # At most i-1 observations can be strictly below the i-th duration.
        # At most n-j controls can be larger than the j-th control duration.
        cap = min([n]+[i-1+n-j for i,a in ranks(clocks[m])
                       for j,b in ranks(clocks['control_route']) if a>=b])
        require(x['strict']<=cap<n*0.8,m)
    # With all elapsed maxima below the limit and issued <= edge in code,
    # failures of the strict own-read comparison imply equal clock stamps.
    require(ties==9,'own-read ties')


def validate(d,prior,old,ref,seal):
    counts,labels = design(d,seal)
    entries(d,old,ref)
    n = delivery(d,counts)
    outcomes(d,counts,labels,prior,old)
    changes(d,labels)
    timing(d,n)
    for group,expected in [('full',(18,14)),('trim',(18,13))]:
        require(numbers(view(d['contrast'],group+'/value'),'h_plus h_minus')==expected,group)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d = source('482b',REV,extra=(*EXTRA,'capture482a.py','capture481c.py',
        'capture480c.py','capture480b.py','@phase_mail482.py','@tests/test_phase_mail482.py'))
    prior = reference('481a','6fcb921cb8b977ba9f6fbcbf182a8888cc046085dec029b90d85b55dfabe6510')
    old = reference('481c','bc37a781757041080f8af6737a467d69a947c3c6c72d69f189a42c3204d3321e')
    ref = reference('482a',PREVIOUS)
    validate(d,prior,old,ref,d['seal'])
    edits = [('seal','blocks'),('counts','miss','n'),('counts','different','n'),
        ('entry','base/q0','empty'),('entry','value_phase/q1','h'),
        ('entry','ask_direct/q2','timed'),('entry','late_direct/q1','received'),
        ('entry','lost_phase/q1','asked'),('entry','fixed_phase/q1','ahead'),
        ('by','full/plain/q0','e'),('by','trim/base/q1','h'),('by','same/value_direct/q0','own'),
        ('paired','different/value_phase/q3','unequal'),('paired','same/ask_direct/q2','unequal'),
        ('paired','full/reorder_phase/q1','unequal'),('paired','trim/base/q1','own'),
        ('contrast','full/value/q2','h_plus'),('contrast','trim/ask/q1','e_minus'),
        ('contrast','different/value/q1','strict_plus'),('links','reorder_direct','ignored'),
        ('links','late_phase','received'),('links','lost_direct','received'),
        ('links','value_phase','reads'),('links','ask_phase','asked'),
        ('ns','value_direct',0),('ns','control_route',0)]
    checks = [[(path,1)] for path in edits]
    # Correlated edits preserve a local equality, a margin or quantile order.
    checks.extend([
        [(('ns','control_local',2),4800),(('ns','control_local',3),8300),
         (('ns','control_local',4),8900)],
        [(('ns','value_phase',4),LIMIT)],
        [(('by','trim/plain/q1','before'),1),(('by','trim/plain/q1','own'),1)],
        [(('contrast','same/value/q1',field),1) for field in
         ('h_plus','h_minus','own_plus','own_minus','e_plus','e_minus')],
        [(('paired','full/late_direct/q1','unequal'),-1)],
        [(('links','reorder_'+r,f),delta) for r in ('phase','direct')
         for f,delta in [('asked',-1),('received',-1),('ignored',-3)]],
        [(('links','lost_'+r,'received'),1) for r in ('phase','direct')],
        [(('entry','value_phase/q1','timed'),-1)],
    ])
    for edit in checks:
        bad = deepcopy(d)
        for path,inc in edit:
            row = bad
            for field in path[:-1]:
                row = row[field]
            row[path[-1]] += inc
        try:
            validate(bad,prior,old,ref,d['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration',edit))
    require(digest(d)==FP,'482b aggregate')
    print('482b 8930 assignments, 142880 reads, 9 timestamp ties,',len(checks),'alterations rejected.')
    print('method, entry timed/strict, full/trim/same/different H, ignored messages')
    for m in METHODS:
        print(m,*numbers(view(d['entry'],m),'timed ahead'),
              *(view(d['paired'],k+'/'+m)['h'] for k in KINDS),d['links'][m]['ignored'])


if __name__=='__main__':
    main()
