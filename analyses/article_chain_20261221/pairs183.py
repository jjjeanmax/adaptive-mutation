"""Audit exposure and pair composition on the frozen r08b catalog, offline only."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import score182 as s
from score138 import LIMIT, UNIT

SCORE = 'c879580046d0b41959fbf1b62a72273df142bb73372d3a4636cdc86def5747db'
VIEWS = ('legacy','entry','inside','near')


def strata(refs, view):
    """Only legacy uses a response status and size. One archive per call."""
    cells = defaultdict(lambda: ([], []))
    for pos, ref in enumerate(refs):
        _,_,actor,q,_,edge,state,j,sig,_ = ref
        if not state or (view in ('inside','near') and edge):
            continue
        if view=='legacy' and sig[2:4] != ('GET',200):
            continue
        key = sig if view=='legacy' else sig[:3]
        side = int(actor=='agent')
        s.check(q==(state if side else 0))
        cells[state,j,key][side].append(pos)
    return cells


def align(refs, left, right, near):
    # The earlier item cannot match any later partner when outside the span.
    i = j = 0
    while i<len(left) and j<len(right):
        x,y = left[i],right[j]
        if near and abs(refs[x][0]-refs[y][0])>LIMIT*UNIT:
            if refs[x][0]<refs[y][0]:
                i += 1
            else:
                j += 1
            continue
        yield x,y
        i += 1
        j += 1


def flags(groups, tape, refs, arm):
    values = []
    for (_,items),(_,arms) in zip(groups,tape,strict=True):
        rows, masks = arms[arm][0][1],arms[arm][2]
        for j,((pos,x,_),r,v) in enumerate(zip(items,rows,masks,strict=True)):
            s.check(pos==len(values) and x.query.method==refs[pos][8][2])
            bit = 1<<refs[pos][3]
            # Same strict deadline as score182, evaluated independently.
            first = arms[0][0][1][j][7]
            ok = r[11]==1 and r[10]==bit and r[1]<r[2]<min(first,LIMIT,r[4],r[7])
            s.check(not ok or v==bit)
            values.append((v==bit,ok,not v&bit))
    s.check(len(values)==len(refs))
    return values


def matched(refs, view, matches):
    pairs,groups = [],[]
    for (q,_,_), (left,right) in strata(refs,view).items():
        if left and right:
            group = list(align(refs,left,right,view=='near'))
            pairs.extend((q,x,y) for x,y in group)
            groups.append((q,left,right,group))
    if view=='legacy':
        s.check(pairs==matches)
    s.check(len({v for _,x,y in pairs for v in (x,y)})==len(pairs)*2)
    return groups


def measure(cells, view, groups, refs, results, lost):
    for q,left,right,pairs in groups:
        if not pairs:
            continue
        cell = cells[f'{view}/q{q}']
        cell.update(n=len(pairs),blocks=1)
        for x,y in pairs:
            a,b = results[x],results[y]
            both = a[0] and b[0]
            strict = a[1] and b[1]
            see = not lost[x] and not lost[y]
            cell.update(left=int(a[0]),right=int(b[0]),joint=int(both),timely=int(strict),
                        excluded=int(a[2] or b[2]),edge=int(refs[x][5] or refs[y][5]),
                        target_edge=int(refs[y][5]),same_time=int(refs[x][0]==refs[y][0]),
                        post=int(refs[y][8][2]=='POST'),http200_401=int((refs[x][8][3],refs[y][8][3])==(200,401)),
                        identical_outcome=int(refs[x][8][3:]==refs[y][8][3:]),
                        visible=int(see),visible_joint=int(see and both),visible_timely=int(see and strict))
        if view=='inside':
            # All maximum-cardinality pairings inside one unrestricted stratum.
            for k,name in enumerate(('joint','timely')):
                n,m = sum(results[x][k] for x in left),sum(results[y][k] for y in right)
                cell[name+'_min'] += max(0,n+m-max(len(left),len(right)))
                cell[name+'_max'] += min(n,m)


def audit(root):
    s.check(s.digest(s.HERE/'score182.json')==SCORE)
    prev = s.c.read('score182')
    totals, runs = defaultdict(Counter), {}
    support, sign = defaultdict(Counter), defaultdict(set)
    for i,tag,batches,tape,refs,matches,lost in s.verified(root):
        if not tag.endswith('/256'):
            continue
        s.check(all(x[0]<=y[0] for x,y in zip(refs,refs[1:])))
        if tag=='clean/256':
            for row in refs:
                if row[3] and not row[5]:
                    support['q'+str(row[3])].update(interior=1)
        by_view = {view:matched(refs,view,matches) for view in VIEWS}
        if tag=='clean/256':
            for q,_,_,pairs in by_view['inside']:
                for _,y in pairs:
                    sign[f'q{q}'].add(refs[y][8][:3])
        for k in s.LIVE:
            result = flags(batches,tape,refs,k)
            name = tag+'/'+s.NAMES[k]
            cells = defaultdict(Counter)
            for view in VIEWS:
                measure(cells,view,by_view[view],refs,result,lost)
            for suffix,row in cells.items():
                target = name+'/'+suffix
                totals[target].update(row)
                totals[target]['runs'] += 1
            runs[f'{name}/{i}'] = cells
    for q,keys in sign.items():
        support[q]['distinct_entry_keys'] = len(keys)
    s.check(len(runs)==12*3*4)
    for tag in ('clean','single','bursts'):
        for method in s.LIVE:
            key = tag+'/256/'+s.NAMES[method]
            for q in range(1,6):
                legacy = totals.get(key+f'/legacy/q{q}',Counter())
                prior = prev['joint'].get(key+f'/q{q}',Counter())
                s.check((legacy['n'],legacy['timely'])==(prior['n'],prior['primary']))
                z = totals[key+f'/inside/q{q}']
                s.check(z['edge']==0 and z['n']<=support['q'+str(q)]['interior'])
                for field in ('joint','timely'):
                    s.check(z[field+'_min']<=z[field]<=z[field+'_max']<=z['n'])
    return dict(pins=dict(score=SCORE,time=s.TIME,script=s.digest(Path(__file__))),
                tally=totals,by_run=runs,support=support,corporate_validation=None)


if __name__=='__main__':
    s.save('pairs183',audit(Path(sys.argv[1])),sys.argv[2:])
