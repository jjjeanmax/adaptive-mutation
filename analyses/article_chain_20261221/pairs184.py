"""Cross-check matched pair deadlines and inspect timely exclusions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score184 as s
from pairs183 import VIEWS, matched, measure
from score138 import LIMIT

SCORE = 'b5b54a3d1e971a24299cc82979b93769f88c016e156e4d7a59c280cf391d6606'


def flags(groups, tape, refs, arm, errors, lost):
    values = []
    for (_,items),(_,arms) in zip(groups,tape,strict=True):
        rows, masks = arms[arm][0][1],arms[arm][2]
        for j,((pos,x,_),r,v) in enumerate(zip(items,rows,masks,strict=True)):
            s.check(pos==len(values) and x.query.method==refs[pos][8][2])
            bit = 1<<refs[pos][3]
            first = arms[0 if arm==1 else 4][0][1][j][7]
            live = r[11]==1 and r[1]<r[2]<min(LIMIT,r[4],r[7])
            ontime = live and r[2]<first
            s.check(not r[11] or r[10]==v)
            if not v&bit:
                kind = 'boundary' if refs[pos][5] else 'interior'
                key = f'q{refs[pos][3]}/{kind}/mask{v}'
                errors[key].update(issued=1,live=int(live),timely=int(ontime),
                                   missing=int(lost[pos]),first=int(j==0))
            values.append((v==bit,ontime and v==bit,not v&bit))
    s.check(len(values)==len(refs))
    return values


def audit(root):
    s.check(s.digest(s.HERE/'score184.json')==SCORE)
    prev = s.c.read('score184')
    totals, errors = defaultdict(Counter), defaultdict(lambda:defaultdict(Counter))
    for i,tag,batches,tape,refs,matches,lost in s.verified(root):
        if not tag.endswith('/256'):
            continue
        by_view = {view:matched(refs,view,matches) for view in VIEWS}
        for k in s.LIVE:
            name = tag+'/'+s.NAMES[k]
            result = flags(batches,tape,refs,k,errors[name],lost)
            cells = defaultdict(Counter)
            for view in VIEWS:
                measure(cells,view,by_view[view],refs,result,lost)
            for suffix,row in cells.items():
                target = name+'/'+suffix
                totals[target].update(row)
                totals[target]['runs'] += 1
    for tag in ('clean','single','bursts'):
        for method in s.LIVE:
            key = tag+'/256/'+s.NAMES[method]
            for q in range(1,6):
                legacy = totals.get(key+f'/legacy/q{q}',Counter())
                prior = prev['joint'].get(key+f'/q{q}',Counter())
                s.check((legacy['n'],legacy['timely'])==(prior['n'],prior['primary']))
            before = prev['scores'][key+'/all']
            for field,prior in (('issued','issue_excluded'),('timely','timely_exclusions')):
                s.check(sum(z[field] for z in errors[key].values())==before[prior])
    return dict(pins=dict(score=SCORE,time=s.TIME,script=s.digest(Path(__file__)),
                          matching=s.digest(s.HERE/'pairs183.py')),
                tally=totals,errors=errors,corporate_validation=None)


if __name__=='__main__':
    s.save('pairs184',audit(Path(sys.argv[1])),sys.argv[2:])
