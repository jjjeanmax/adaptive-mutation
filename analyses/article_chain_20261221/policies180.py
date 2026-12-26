"""Paired sensitivity to a regular client's retry, using recorded outcomes only."""
from collections import Counter
from itertools import permutations
import json
from pathlib import Path
import sys
import main150 as archive
from main150 import need, one, sha
from score179t import save

SOURCE = '2488b408cabd7f623f60adab8477633c062230ff6a98dd6e77c11874beb66922'
FROZEN = '3dde7511ac9149ffa58f4e67262a60a75e6ebeab186c8a54d6d99a4170b5db3b'
CELLS = {'c1':('running','low'), 'c2':('running','high'),
         'c3':('completed','low'), 'c4':('completed','high')}


def status(row):
    """The recorded joint outcome stays untouched. Extra conditions are post hoc."""
    a,b = row['A'],row['B']
    joint = a['delivered'] and not b['delivered'] and row['met']==8
    need(row['joint']==joint and (row['prefix']=='success')==joint)
    clean = a['delivered'] and a['rejected']==a['renewals']==0
    return dict(blocked=not b['delivered'], joint=joint, clean=clean,
                uninterrupted_joint=joint and clean, renewed=a['renewals']>0,
                on_budget=row['held'], applied_after=b['after_delivery']>0)


def forecast(rows):
    values = [r['forecast'] for r in rows]
    need(all(x['n']-x['actual']==x['error'] and x['lo']<=x['n']<=x['hi']
             and x['covered']==(x['lo']<=x['actual']<=x['hi']) for x in values))
    # Integer classification threshold t, high iff x>=t. Characterize *all*
    # separators, without selecting a threshold based on the observed outcomes.
    def span(field):
        return [min(x[field] for x in values),max(x[field] for x in values)]
    return dict(n=len(rows), intervals=sum(x['covered'] for x in values),
                side=sum((x['n']>=50)==(x['actual']>=50) for x in values),
                point=span('n'), actual=span('actual'), low=span('lo'), high=span('hi'),
                abs_sum=sum(abs(x['error']) for x in values),
                signed_sum=sum(x['error'] for x in values))


def contrast(rows, plan):
    ids = {x['control']:x for x in plan}
    need(len(plan)==len(ids)==len(rows)==len({r['key'] for r in rows})==144)
    tables,forecasts = {},{}
    for cell,(state,rate) in CELLS.items():
        cell_rows = [r for r in rows if r['cell']==cell]
        forecasts[cell] = forecast(cell_rows)
        trips = sorted({r['triple'] for r in cell_rows})
        need(len(trips)==12 and len(cell_rows)==36)
        by_order = Counter()
        totals = {m:Counter() for m in 'KPD'}
        pair = {p:{} for p in ('KP','KD','PD')}
        for tid in trips:
            trio = [one(r for r in cell_rows if r['triple']==tid and r['mode']==m) for m in 'KPD']
            outcomes, order = {}, {}
            for r in trio:
                x = ids[r['key']]
                need((x['cell'],x['b_state'],x['rate'],x['triple'],x['mode'])==
                     (cell,state,rate,tid,r['mode']))
                order[x['position']] = r['mode']
                outcomes[r['mode']] = status(r)
                totals[r['mode']].update(outcomes[r['mode']])
            need(set(order)=={1,2,3})
            by_order[''.join(order[i] for i in (1,2,3))] += 1
            for key,fields in pair.items():
                first,second = key
                for field in outcomes[first]:
                    pat = str(int(outcomes[first][field]))+str(int(outcomes[second][field]))
                    fields.setdefault(field,Counter())[pat] += 1
        need(by_order=={''.join(p):2 for p in permutations('KPD')})
        tables[cell] = dict(n=len(trips),order=by_order,totals=totals,pairs=pair)
    low = [forecasts[k] for k in ('c1','c3')]
    high = [forecasts[k] for k in ('c2','c4')]
    separation = {}
    for key,left,right in [('actual','actual','actual'),('point','point','point'),
                           ('interval','high','low')]:
        separation[key] = [max(x[left][1] for x in low)+1,min(x[right][0] for x in high)]
    return dict(cells=tables,forecasts=forecasts,thresholds=separation,
                source=SOURCE,baseline=FROZEN,computed_phase=None,corporate=None)


def report(path, manifest):
    data = archive.read_path(path)
    archive.verified(data,Path(manifest).read_bytes(),SOURCE)
    orig = Path(__file__).with_name('main150.json').read_bytes()
    need(sha(orig)==FROZEN)
    rows = archive.scan(data)
    baseline = archive.report(rows) | dict(input_files=len(data),sha256_list=SOURCE)
    need(json.loads(json.dumps(baseline))==json.loads(orig))
    return contrast(rows,json.loads(data['plan.json'])['blocks'])


if __name__ == '__main__':
    save('policies180',report(sys.argv[1],sys.argv[2]),sys.argv[3:])
