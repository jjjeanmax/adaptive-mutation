"""Reconcile 481C with 481A using only sealed code and aggregate tables.

Both mirror assignments share one history pair. Quantiles constrain the
counts but cannot reconstruct the sample clocks, tie order or archive rows.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, reference, size

REV = 'bada7558a75285b81f682e7cc02a28e3de43c26e'
PROGRAM = 'bcccc28723e127f4d1d4420629c67d785dff0ea5'
FP = 'bc37a781757041080f8af6737a467d69a947c3c6c72d69f189a42c3204d3321e'
BASE = '6fcb921cb8b977ba9f6fbcbf182a8888cc046085dec029b90d85b55dfabe6510'
OLD = {'local':'defer', 'local9':'direct9', 'local_joint':'joint'}
METHODS = ['first', *OLD]
TEST = ['local','local_joint']
Q = ['q'+str(i) for i in range(6)]
N = 1802
LIMIT = 250_000_000
HITS = 'n h e own local route strict'
PAIRS = HITS+' gain loss sg sl'
SINGLE = HITS+' before equal_local equal_route'
CLOCK = ['setup','archive_registration','control_local','control_route'] + [
    f'{field}_{m}' for field,m in product(('choice','elapsed'),METHODS)]


def total(rows):
    out = Counter()
    for row in rows:
        out.update(row)
    return out


def count_design(doc, old):
    require(set(doc)=={'counts','full','paired','by','contrast','ns','seal'},'sections')
    s = doc['seal']
    require(s['program']==PROGRAM and s['rules']==['open','copy']+METHODS
            and s['blocks']==2594, 'seal design')
    axes = {'full': (OLD,Q[1:]), 'by': (METHODS,Q), 'paired': (METHODS,Q[1:]),
            'contrast': (TEST,Q)}
    for name,(methods,labels) in axes.items():
        require(set(doc[name])=={f'{m}/{q}' for m,q in product(methods,labels)},name)
    rows = doc['counts']
    require(set(rows)==set(Q) and set(doc['ns'])==set(CLOCK),'axes')
    for q,c in rows.items():
        fields = 'prior equal longer shorter identical empty' if q!='q0' else 'miss'
        if q in ('q2','q3','q4'):
            fields += ' miss'
        if q=='q1':
            fields += ' new'
        size(c, fields, q)
        prior,new,miss = numbers(c,'prior new miss')
        for m,method in OLD.items():
            ref = old['entry'][f'r06/{method}/{q}']
            require(prior+new+miss==ref['n'] and miss==ref.get('empty',0), (m,q,'starts'))
            for kind,n in [('prior',prior),('new',new)]:
                require(n==old['matched'].get(f'{kind}/{method}/{q}',{}).get('n',0), (kind,m,q))
            if q!='q0':
                row = doc['full'][f'{m}/{q}']
                size(row,'n h e',(m,q))
                require(row==old['matched'][f'prior/{method}/{q}'] and
                        row['h']+row['e']==prior, (m,q,'untrimmed'))
        if q!='q0':
            require(c['longer']+c['shorter']+c['equal']==prior and
                    c['empty']<=c['identical']<=prior,q)
    counts = total(rows.values())
    require(numbers(counts,'prior new miss longer equal shorter empty identical') ==
            (1802,106,686,1602,10,190,2,2),'selection')
    require(rows['q0']=={'miss':678} and counts['prior']+counts['miss']+counts['new']==s['blocks'],
            'silent transitions')


def intersection(n, a, b, both, key):
    require(max(0,a+b-n)<=both<=min(a,b),key)


def paired_change(x, ref, z, key):
    n = z['n']
    require(x['n']==n==ref['n'],key)
    for field,g,l in [('h','gain','loss'),('strict','sg','sl')]:
        shared = x[field]-z[g]
        require(shared==ref[field]-z[l],key)
        intersection(n, x[field], ref[field], shared, key)
    require(x['strict']-z['sg']<=x['h']-z['gain'],key)
    require(z['sg']<=z['gain']+ref['h']-ref['strict'] and
            z['sl']<=z['loss']+x['h']-x['strict'],key)


def outcomes(d,old):
    by,paired,contrast = d['by'],d['paired'],d['contrast']
    summary = {}
    for m in METHODS:
        rows = [by[m+'/'+q] for q in Q]
        joint = [paired[m+'/'+q] for q in Q[1:]]
        for q,x in zip(Q,rows,strict=True):
            key = m+'/'+q
            n = N if q=='q0' else d['counts'][q]['prior']
            size(x,SINGLE,key)
            require(x['n']==n==x['before'] and x['h']+x['e']==n and x['own']==x['h'],key)
            intersection(x['own'],x['local'],x['route'],x['strict'],key)
            for tag in ('local','route'):
                require(x[tag]+x['equal_'+tag]<=n, (key,tag,'ties'))
            if m in TEST:
                z = contrast[key]
                size(z,'n gain loss fixed harm sg sl',key)
                paired_change(x,by['local9/'+q],z,key)
                require(z['gain']==z['fixed'] and z['loss']==z['harm'],key)
            if m in OLD and q!='q0':
                # Observed equality of margins, not proof of identical records.
                base = old['parts'][f'prior/{OLD[m]}/{q}']
                require(numbers(x,'n h e')==numbers(base,'n h e'),(key,'active margin'))
        for q,x,p in zip(Q[1:],rows[1:],joint,strict=True):
            key = m+'/'+q
            size(p,PAIRS,key)
            require(p['n']==p['h']+p['e']==x['n'] and p['h']==p['own'],key)
            require(p['e']>=d['counts'][q]['identical'] and p['e']>=x['e'],key)
            intersection(p['own'],p['local'],p['route'],p['strict'],key)
            paired_change(p,paired['local9/'+q],p,key)
            if m=='local9':
                require(not any(numbers(p,'gain loss sg sl')),key)
            # For each comparison, an active-side change can be hidden
            # by failure of the routine side. It cannot explain every gain.
            if m in TEST:
                z=contrast[key]
                for f,g,l in [('h','gain','loss'),('strict','sg','sl')]:
                    ref=by['local9/'+q]
                    refpair=paired['local9/'+q]
                    require(z[g] <= p[g]+x[f]-p[f] and
                            z[l] <= p[l]+ref[f]-refpair[f],(key,'handoff'))
            if m=='first':
                require(p['h']<=by['local/'+q]['e'], (key,'reversed active mask'))
                require(p['h']+paired['local/'+q]['h']<=p['n'],(key,'swap'))
        zero, active, both = rows[0],total(rows[1:]),total(joint)
        for field in ('h','own','local','route','strict'):
            for q,x,p in zip(Q[1:],rows[1:],joint,strict=True):
                require(p[field]<=x[field],(m,q,field))
            intersection(N,zero[field],active[field],both[field],(m,field))
        require(max(zero['e'],active['e'])<=both['e']<=zero['e']+active['e'],m)
        if m in TEST:
            for f in ('gain','loss','sg','sl'):
                require(sum(max(0,p[f]-contrast[m+'/'+q][f]) for q,p in
                            zip(Q[1:],joint,strict=True)) <= contrast[m+'/q0'][f],(m,f))
        summary[m] = both
    # first uses the other role's local mask in the mirrored execution.
    # A correct swapped prediction requires that other mask to be incorrect.
    require(by['first/q0']['h']<=sum(by['local/'+q]['e'] for q in Q[1:]) and
            sum(by['first/'+q]['h'] for q in Q[1:])<=by['local/q0']['e'], 'crossed masks')
    require(summary['first']['h']<=sum(by['local/'+q]['e'] for q in Q)-summary['local']['e'],
            'swapped pair requires two original errors')
    for q in Q:
        for col in ('gain','loss'):
            require(contrast['local_joint/'+q][col]<=contrast['local/'+q][col], (q,col,'joint subset'))
    return summary


def ranks(ns):
    n,lo,median,p95,hi=ns
    return [(1,lo),((n+1)//2,median),((95*n+99)//100,p95),(n,hi)]


def timing(doc):
    ns=doc['ns']
    for k,v in ns.items():
        n=N if k in ('archive_registration','setup') else 2*N
        require(len(v)==5 and all(type(t) is int and t>=0 for t in v) and
                v[0]==n and v[1:]==sorted(v[1:]),k)
        require(v[-1]<LIMIT,(k,'observed maximum'))
    require(all(a<=b for a,b in zip(ns['control_local'],ns['control_route'])),'control order')
    for m in METHODS:
        require(all(a<=b for a,b in zip(ns['choice_'+m],ns['elapsed_'+m])),m)
        sums=total(doc['by'][m+'/'+q] for q in Q)
        for clock,rule in [('choice','local'),('elapsed','route')]:
            # A duration strictly below both controls is a time win.
            # Only wins accompanied by H are counted in local/route.
            ties=sums['equal_'+rule]
            lower,upper=sums[rule],min(2*N-ties,sums[rule]+sums['e'])
            for i,a in ranks(ns[clock+'_'+m]):
                for j,b in ranks(ns['control_'+rule]):
                    if a<b:
                        lower=max(lower,i-j+1)
                    else:
                        upper=min(upper,2*N+i-j-1)
            require(lower<=upper,(m,clock,'quantile bounds'))


def validate(doc,old):
    count_design(doc,old)
    summary=outcomes(doc,old)
    timing(doc)
    expected={'first':(1,1,1,1,1,313),'local':(1741,1164,354,296,221,238),
              'local9':(1751,1166,374,313,0,0),'local_joint':(1743,1156,360,309,230,234)}
    for m,want in expected.items():
        require(numbers(summary[m],'h local route strict sg sl')==want,m)
    require(all(5*x['strict']<4*x['n'] for table in ('paired','by')
                for x in doc[table].values()),'strict threshold')
    return summary


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=source('481c',REV,'slot',extra=('capture481a.py','capture470.py','capture471.py',
             'capture480c.py','capture480b.py','@phase_cross481a.py','@phase_recency480c.py',
             '@phase_handoff469.py','@phase_pending467b.py','@phase_scope467.py'))
    old=reference('481a',BASE)
    summary=validate(d,old)
    edits=[('counts','q0','miss'),('counts','q1','new'),('counts','q1','identical'),
           ('counts','q2','prior'),('counts','q3','longer'),('full','local/q1','h'),
           ('full','local9/q2','e'),('by','local/q0','own'),('by','local9/q3','before'),
           ('by','local_joint/q5','e'),('paired','first/q1','h'),('paired','local/q2','gain'),
           ('paired','local9/q3','sg'),('paired','local_joint/q1','sl'),
           ('contrast','local/q0','harm'),('contrast','local_joint/q5','sg'),
           ('ns','setup',0),('ns','control_local',0),('ns','archive_registration',0)]
    shifts=[('ns','archive_registration',4,LIMIT),('ns','choice_local',2,800),
            ('ns','elapsed_local9',1,1),('by','local/q3','equal_route',293),
            ('paired','local/q4','local',0)]
    for section,key,field in edits:
        bad=deepcopy(d)
        bad[section][key][field]+=1
        try:
            validate(bad,old)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    for section,key,field,replacement in shifts:
        bad=deepcopy(d)
        bad[section][key][field]=replacement
        try:
            validate(bad,old)
        except ValueError:
            continue
        raise ValueError(('accepted time alteration',section,key,field))
    require(digest(d)==FP,'481c aggregate')
    print('481c: 15/15 full-history cells matched 481a;',len(edits)+len(shifts),'alterations rejected.')
    print('1802 mirrored pairs, 3604 tasks, 21624 reads. 678 empty q0 windows still excluded from pairs.')
    for m in METHODS:
        print(m,'both H local route strict wins losses',*numbers(summary[m],'h local route strict sg sl'))
    print('Strict threshold: 0/24 role cells and 0/20 paired cells. Archive and replay clocks are distinct.')


if __name__=='__main__':
    main()
