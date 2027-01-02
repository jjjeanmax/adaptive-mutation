"""Offline check of the committed 482A tables. No models or traces are loaded.

The margins constrain paired changes but cannot identify individual records,
verify the archive's task binding or establish a real response latency.
"""
from collections import Counter
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import size, digest, reference

REV = '80c6fc0adafeb1228438537fc85d55e02beb6652'
FP = 'abcb205577302f2db28faf8916ad81aa40eacb65300df5d3f5be3f21723fd7a3'
EXTRA = ('@phase_bit482.py','@tests/test_phase_bit482.py','capture470.py',
         'capture471.py','capture481a.py','capture479c.py','capture476.py',
         '@phase_recency480c.py','@phase_probe479c.py','@phase_forward464c.py',
         '@phase_preflight464e.py','@phase_scope467.py','@phase_finite464f.py',
         '@phase_pending467b.py')
QUESTIONS = ('ask','fixed','value')
RULES = ['base','plain'] + [p+'_'+r for p,r in product(
    QUESTIONS,('phase','direct','consensus'))] + ['missing_consensus']
# Sessions, positions, first positions, nonunique gaps, transitions, empty.
DESIGN = {'r04': (36,14187,66,75,141,29),
          'r05': (72,48783,132,576,864,224),
          'r06': (216,168686,396,1778,2594,686)}
MOVE = 'gain loss fixed harm'


def total(table,prefix):
    out = Counter()
    for k,row in table.items():
        if k.startswith(prefix+'/'):
            out.update(row)
    return out


def pairs(before,after,moves,n,key):
    """Two 2 x 2 tables, respectively for a singleton hit and exclusion."""
    cells = []
    for field,up,down in [('h','gain','loss'),('e','harm','fixed')]:
        add,drop = numbers(moves,up+' '+down)
        stay = before.get(field,0)-drop
        require(stay+add == after.get(field,0),key)
        cells.extend((stay,add,drop,n-stay-add-drop))
    require(min(cells)>=0 and cells[0]+cells[4]<=n,key)
    for row in (before,after):
        require(sum(numbers(row,'h e'))<=n,key)
    return cells


def group(d,old,s,q,section):
    entry = section=='entry'
    part = 'entry' if entry else 'all'
    rows = {r:d[section][f'{s}/{r}/q{q}'] for r in RULES}
    ref = old[section][f'{s}/defer/q{q}']
    raw,empty = numbers(ref,'n empty')
    n = raw-empty
    fields = 'n'+(' empty' if empty else '')+(' h e '+MOVE if n else '')
    checks = {}
    for r,x in rows.items():
        key = (s,q,section,r)
        size(x,fields,key)
        require(numbers(x,'n empty')==(raw,empty),key)
        baseline = 'plain' if r=='plain' or r.endswith('_direct') else 'base'
        if r==baseline or r=='missing_consensus':
            prior = 'direct9' if baseline=='plain' else 'defer'
            y = old[section][f'{s}/{prior}/q{q}']
            require(numbers(x,'h e')==numbers(y,'h e') and not any(numbers(x,MOVE)),key)
        if baseline=='base':
            require(sum(numbers(x,'h e'))==n,key)
        checks[r] = pairs(rows[baseline],x,x,n,key)
    if not n:
        require(entry and q==0,(s,q))
        return checks
    fixed = d['signal'][f'{s}/{part}/fixed/q{q}']
    previous = old[section][f'{s}/direct9/q{q}']
    checks['previous'] = pairs(rows['base'],rows['plain'],previous,n,(s,q,section))
    for p in QUESTIONS:
        k = f'{s}/{part}/{p}/q{q}'
        sig,delta = d['signal'][k],d['comparisons'][k]
        size(sig,'n asked absent received yes',k)
        size(delta,'n '+MOVE,k)
        a,g,b,y = numbers(sig,'asked absent received yes')
        require(sig['n']==delta['n']==n and y<=b and b+g==a<=n,k)
        require(b<=fixed['received'] and g<=fixed['absent'],k)
        checks[p+'_answers'] = [n-a,g,b-y,y,
            fixed['received']-b,fixed['absent']-g]
        phase,direct = p+'_phase',p+'_direct'
        for r in (phase,direct,p+'_consensus'):
            x = checks[r]
            require(max(x[1]+x[2],x[5]+x[6])<=b,(k,r))
            checks[r].extend([b-x[1]-x[2],b-x[5]-x[6]])
        checks[p] = pairs(rows[direct],rows[phase],delta,n,k)
        # A reversal between two arms is possible only when at least one
        # arm changed. On each binary outcome the four distances form a cycle.
        for i in (1,5):
            ds = [sum(checks[r][i:i+2]) for r in ('previous',phase,direct,p)]
            require(not sum(ds)%2 and 2*max(ds)<=sum(ds) and
                    abs(ds[0]-ds[3])<=b,k)
    return checks


def validate(d,old,seal):
    require(set(d)==set('by entry sessions links signal comparisons seal'.split()),'tables')
    require(d['seal']==seal and seal['blocks']==324 and seal['rules']==RULES,'design')
    for tab,n in [('by',216),('entry',216),('sessions',36),('links',3),
                  ('signal',99),('comparisons',99)]:
        require(len(d[tab])==n,tab)
    for s,(count,n,first,gap,trans,empty) in DESIGN.items():
        links = d['links'][s]
        size(links,'n first gap verified',s)
        require(numbers(links,'n first gap verified')==(n,first,gap,n-first-gap),s)
        all_fixed = total(d['signal'],s+'/all/fixed')
        require(numbers(all_fixed,'n asked absent received')==(n,n-first,gap,n-first-gap),s)
        for q in range(6):
            whole = group(d,old,s,q,'by')
            part = group(d,old,s,q,'entry')
            for k,sub in part.items():
                # Empty q0 windows have no positions, hence no paired changes.
                require(all(x<=y for x,y in zip(sub,whole[k][:len(sub)],strict=True)),
                        (s,q,k,'subset'))
        for r in RULES:
            k = s+'/'+r
            all_rows = total(d['by'],k)
            windows = total(d['entry'],k)
            require(all_rows['n']==n and numbers(windows,'n empty')==(trans,empty),k)
            sessions = d['sessions'][k]
            size(sessions,'n worse improved new',k)
            m,w,i,a = numbers(sessions,'n worse improved new')
            f,h = numbers(all_rows,'fixed harm')
            require(m==count and w+i<=m and w<=a<=min(m,h) and bool(a)==bool(h),k)
            require(a-w+i<=f and (w or h+i<=f) and (i or f+w<=h),k)
    for tab,arm,expected in [('by','value_phase',(168686,167925,761,171,17)),
                             ('by','value_direct',(168686,168341,318,87,6)),
                             ('entry','value_phase',(2594,1883,25,24,4)),
                             ('entry','value_direct',(2594,1866,42,6,0))]:
        require(numbers(total(d[tab],'r06/'+arm),'n h e fixed harm')==expected,arm)
    for part,expected in [('all',(168686,110,526,96,539)),('entry',(1908,21,4,21,4))]:
        require(numbers(total(d['comparisons'],'r06/'+part+'/value'),'n '+MOVE)==expected,part)
    for q,net in enumerate((-445,17,10,0,0,2)):
        x = d['comparisons'][f'r06/all/value/q{q}']
        require(x['gain']-x['loss']==net,('R06 paired H',q))
    for p,asked,received in [('fixed',1905,1840),('value',498,449)]:
        x = total(d['signal'],'r06/entry/'+p)
        require(numbers(x,'n asked received')==(1908,asked,received),p)
        require(numbers(total(d['entry'],'r06/'+p+'_phase'),'h e harm')==(1883,25,4),p)
    for r in RULES:
        require(d['entry'][f'r06/{r}/q0']==dict(n=678,empty=678),r)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d = source('482a',REV,extra=EXTRA)
    old = reference('481a','6fcb921cb8b977ba9f6fbcbf182a8888cc046085dec029b90d85b55dfabe6510')
    validate(d,old,d['seal'])
    edits = [('seal','blocks'),('links','r04','first'),('links','r06','gap'),
             ('by','r05/plain/q0','h'),('by','r06/base/q1','e'),
             ('by','r04/missing_consensus/q3','gain'),('by','r06/value_phase/q0','harm'),
             ('entry','r04/fixed_direct/q0','empty'),('entry','r06/base/q4','empty'),
             ('entry','r06/value_direct/q1','loss'),('entry','r05/ask_phase/q1','h'),
             ('signal','r06/all/fixed/q0','received'),('signal','r04/entry/ask/q1','asked'),
             ('signal','r05/all/value/q2','absent'),('comparisons','r06/entry/value/q1','fixed'),
             ('comparisons','r04/all/ask/q1','gain'),('sessions','r06/value_consensus','new'),
             ('sessions','r05/base','worse'),('sessions','r04/value_phase','n')]
    for path in edits:
        bad = deepcopy(d)
        row = bad
        for part in path[:-1]:
            row = row[part]
        row[path[-1]] += 1
        try:
            validate(bad,old,d['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration',path))
    require(digest(d)==FP,'482a aggregate')
    print('482a 324 sessions, 231656 positions, 3599 transitions, 939 empty,',
          len(edits),'alterations rejected.')
    print('R06 H E fixed harm, transition H E fixed harm, sessions new worse')
    for r in RULES:
        print(r,*(numbers(total(d[tab],'r06/'+r),'h e fixed harm') for tab in ('by','entry')),
              numbers(d['sessions']['r06/'+r],'new worse'))


if __name__=='__main__':
    main()
