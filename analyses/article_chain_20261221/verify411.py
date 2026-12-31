"""Reconcile aggregate denominators, earlier baselines, memberships and timing."""
from pathlib import Path
import json

D = Path(__file__).resolve().parent


def read(name):
    return json.loads((D/name).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('incompatible audit rows')


def reconcile(tag, parts, groups):
    for arm, fields in groups[tag].items():
        for key, n in fields.items():
            check(sum(groups[p][arm][key] for p in parts) == n)


def verify(suffix, width):
    r = read(f'results411{suffix}.json')
    seal = read(f'seal411{suffix}.json')
    check(r['summary'] == seal['summary'] and seal['blocks']==276)
    check(r['summary']['forecasts']==seal['observations'])
    check(seal['program'].startswith('c71b718f' if suffix else '3fee679b'))
    g = r['groups']
    check(r['summary']['pairs']==41295)
    check(r['summary']['reads']==3*width*41295)
    check(r['summary']['use_events']==4*width*41295)
    reconcile('all', ['kept','revoke','switch','add'], g)
    reconcile('all', ['r04','r05','r06'], g)
    reconcile('all', ['individual','dual'], g)
    reconcile('individual', ['line0','line1'], g)
    reconcile('individual', ['q'+str(q) for q in range(6)], g)
    reconcile('dual_diff', ['dual_q'+str(q) for q in range(1,6)], g)
    for tag,group in g.items():
        ref = read('results411.json')['groups'][tag]
        for name, row in group.items():
            check(row['n']==group['full']['n'])
            check(0<=row['correct']<=row['roster']<=row['n'])
            check(0<=row['incompatible']<=row['excluded']<=row['n']-row['correct'])
            if 'strict' not in row:
                continue
            check(row['room'] >= row['strict'] >= row['plus50us'] >= 0)
            check(row['correct'] >= row['own'] >= row['start'] >= row['change']
                  >= row['sent'] >= row['strict'] >= row['confirmed'] >= 0)
            check(row['incompatible']==0 and row['roster']==row['n'])
            prior = ref['loss' if name.startswith('loss') else 'full']
            check((row['correct'],row['excluded'])==(prior['correct'],prior['excluded']))
        if suffix:
            now, old = group['full'], group['previous']
            check(now['gain']-now['lost'] == now['strict']-old['strict'])
            check(now['gain']<=now['strict'] and now['lost']<=old['strict'])
        else:
            check(group['first']==group['stale_pair'])
            for name in ('open','lost_stamp','lost_both'):
                check(group[name]['roster']==group[name]['excluded']==0)
    if suffix:
        # Fixed delivery times. Relabelling cannot recover a missed deadline.
        for q, expected in enumerate([
            (33744, 2903, 30841, 2983, 30761),
            (18412, 1588, 16824, 1615, 16797),
            (9909, 894, 9015, 924, 8985),
            (218, 24, 194, 28, 190),
            (3744, 311, 3433, 326, 3418),
            (48, 5, 43, 7, 41),
        ]):
            group = g['q'+str(q)]
            need = (4*group['full']['n']+4)//5
            rooms = [group[arm]['room'] for arm in ('full', 'loss')]
            check((need, *(v for n in rooms for v in (n, max(0, need-n)))) == expected)
    if not suffix:
        check(g['all']['lost_change']['roster']==g['kept']['full']['n']+g['add']['full']['n'])
        check(g['all']['first']['incompatible']==2*41295)
        check(g['all']['single']['incompatible']==41295)
        check(r['pair_count']['same_diff']==r['pair_count']['exact_diff']==0)
    for tag,old_tag in [('dual','pairs'),('dual_diff','diff'),('individual','paired_calls')]:
        old = read('results403c.json')['results'][old_tag]['closure']
        ref = read('results403b.json')
        earlier = (ref['calls']['full/all'] if tag=='individual' else
                   ref['pairs']['full/diff' if tag=='dual_diff' else 'full/all'])
        for k in ('n','excluded','correct'):
            check(g[tag]['loss'][k]==old[k] and g[tag]['full'][k]==earlier[k])
    for arm,quantiles in r['ns'].items():
        for vals in quantiles.values():
            check(len(vals)==3 and sorted(vals)==vals)
    print('411'+suffix, len(g), 'groups,', r['summary']['reads'], 'reads, checks OK')


if __name__ == '__main__':
    verify('',3)
    verify('b',5)
