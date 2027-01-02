"""Audit 484B using only the published design, seal and aggregates.

Closed-form indicators replace both the SQL query and the partition algorithm.
The deterministic design reconstructs the logical commitment including the
outcome of every write. Individual clock readings are unavailable here.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
from random import Random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, require
from verify470 import size, digest

REV = '4df09f1ffad28582499035ddd85651ab8d357507'
PROGRAM = '91ce2af288d9ea286196adecc2f56ec7c7538858'
FP = '76a412ce4edf2ba90af2ec31c16b1c864784f2304e9b7c34fa40c62ac41a3f42'
ARMS = ['open','mirror','raw','one','moving','first','all','direct']
MODES = ('stable','before','after','hidden','lost')
STYLES = ('aligned','reverse','both','neither')
KINDS = ('shift','fixed','rotate')
X = range(4)


def response(kind,r,x,e):
    if kind=='copy':
        return x
    # Lists of the selected column in each row, and a cyclic permutation.
    if kind=='rotate':
        z = (r+x) % 4
    else:
        z = int(x=={'equal':(0,1,2,3),'fixed':(0,0,0,0),'shift':(1,2,3,0)}[kind][r])
    return (z + (0,1,r,r+1)[e]) % 4


def indicators(visible,initial,r,e):
    if visible is None:
        return [None]*6
    # Under either rotation the four outputs remain distinct. A shift
    # singles out the next symbol. A fixed handler selects r only at r=0.
    raw = visible not in ('copy','fixed') or (visible=='fixed' and e>=2)
    one = visible=='equal' or (visible=='fixed' and r==0)
    moving = visible in ('equal','shift')
    target = visible=='equal'
    return [raw,one,moving,initial=='equal',target,target]


def logical():
    by,pair,feat = (defaultdict(Counter) for _ in range(3))
    groups = {mode+key:[Counter(),Counter()] for mode in MODES
              for key in ('/current','/both')}
    rng = Random(484027)
    agenda = list(product(KINDS,STYLES,MODES,X,X,X))
    rng.shuffle(agenda)
    pins = []
    for alt,style,mode,r,x,e in agenda:
        work = list(product((0,1),ARMS))
        rng.shuffle(work)
        slot = rng.randrange(2)
        kinds = (('equal' if style in ('reverse','both') else alt),
                 ('equal' if style in ('aligned','both') else alt))
        messages = {}
        for side,actual in enumerate(kinds):
            other = alt if actual=='equal' else 'equal'
            first,seen = {'stable':(actual,actual),'before':(other,actual),
                          'after':(other,other),'hidden':('copy','copy'),
                          'lost':(None,None)}[mode]
            grid = None if seen is None else tuple(
                response(seen,i,j,e) for i in X for j in X)
            matrix = None if first is None else tuple(
                response(first,i,j,e) for i in X for j in X)
            groups[mode+'/current'][side][r,grid] += 1
            groups[mode+'/both'][side][r,grid,matrix] += 1
            flags = [None,None,*indicators(seen,first,r,e)]
            z = response(actual,r,x,e)
            for arm,flag in zip(ARMS,flags,strict=True):
                mask = 63 if flag is None else (8 if flag else 1)
                messages[side,arm] = (flag,mask,r,x,3*side,z)
                if arm in ARMS[:2]:
                    continue
                correct = flag==(actual=='equal')
                feat[f'{mode}/{alt}/{arm}'].update(
                    n=1,right=int(correct),unknown=int(flag is None),
                    wrong=int(flag is not None and not correct))
                by[f'{mode}/{style}/{arm}/q{side*3}'].update(
                    n=1,h=int(flag==side),e=int(flag==1-side))
        for arm in ARMS[2:]:
            a,b = (messages[s,arm][1] for s in (0,1))
            pair[f'{mode}/{style}/{arm}'].update(
                n=1,h=int((a,b)==(1,8)),e=int(a==8 or b==1))
        pins.append(digest((alt,style,mode,r,x,e,slot,kinds,
                            [messages[k] for k in work],work)))
    return dict(by=by,features=feat,paired=pair),digest(pins),groups


def bound(hist):
    # For equal visible inputs both roles have identical multiplicity.
    # A singleton hit costs as many opposite exclusions. A non-singleton
    # can always be widened to both classes at no cost in singleton hits.
    a,b = hist
    require(a==b and sum(a.values())==768,'balanced incidence')
    cap = sum(a.values())//20
    feasible = {(0,0)}
    for n in a.values():
        feasible = {(u+p,v+q) for u,v in feasible for p,q in ((n,0),(0,n),(0,0))
                    if u+p<=cap and v+q<=cap}
    return len(a),cap,max(min(u,v) for u,v in feasible)


def validate(d,ref,seal):
    require(set(d)==set(ref)|{'seal','timing'} and d['seal']==seal,'schema')
    require(seal['program']==PROGRAM and seal['blocks']==3840 and seal['rules']==ARMS,'plan')
    fields = {'by':'own strict','paired':'strict','features':'timed'}
    for t,table in ref.items():
        require(set(d[t])==set(table),t)
        for k,expected in table.items():
            row = d[t][k]
            size(row,' '.join([*expected,fields[t]]),k)
            require(all(row[f]==n for f,n in expected.items()),k)
            if t=='features':
                require(row['timed']<=row['right'],k)
            elif t=='by':
                require(row['strict']<=row['own']<=row['h'],k)
            else:
                u,v = [d['by'][k+'/q'+q]['strict'] for q in '03']
                require(max(0,u+v-row['n'])<=row['strict']<=min(row['h'],u,v),k)
    require(set(d['timing'])==set(ARMS)|{'start'},'clock')
    for k,row in d['timing'].items():
        require(len(row)==5 and all(type(v) is int and v>0 for v in row)
                and row[0]==(61440 if k=='start' else 7680)
                and sorted(row[1:])==row[1:],k)


def challenge(d,ref):
    cases = []
    for tab,table in ref.items():
        for key in sorted(table)[:3]:
            for field in table[key]:
                cases.append((tab,key,field,table[key][field]+1))
    for k in ('stable/aligned/all','after/reverse/direct'):
        cases.extend([('paired',k,'strict',193),('by',k+'/q0','own',193),
                      ('by',k+'/q3','strict',193)])
    cases.append(('features','lost/rotate/one','timed',1))
    for k in d['timing']:
        cases.append(('timing',k,0,d['timing'][k][0]+1))
    for t,k,f,bad in cases:
        tmp = deepcopy(d)
        tmp[t][k][f] = bad
        try:
            validate(tmp,ref,d['seal'])
        except ValueError:
            continue
        raise RuntimeError((t,k,f))
    return len(cases)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d = source('484b',REV,'partition',extra=('capture483.py','capture482a.py',
               'channel368.py','waiter367.py','erased363.py'))
    ref,fp,groups = logical()
    require(d['seal']['observations']==fp,'logical commitment')
    validate(d,ref,d['seal'])
    n = challenge(d,ref)
    require(digest(d)==FP,'altered result')
    print('3840 pairs, 61440 reads and logical commitment match,',n,'alterations rejected')
    print('Input, unique groups, exclusion cap, exact common singleton hits per role')
    for key,hist in groups.items():
        print(key,*bound(hist))


if __name__=='__main__':
    main()
