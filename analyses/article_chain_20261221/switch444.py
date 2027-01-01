"""Continuity check before registry accesses on the pinned, assigned lines."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require


def audit():
    totals = Counter()
    groups = defaultdict(Counter)
    for name, _, row, rec in c.inputs(False):
        totals['records'] += 1
        totals['assigned'] += len(rec['rows'])
        truth = row['truth']
        stamps = [u['time_s'] for u in truth]
        episodes = row.get('episodes', [])
        starts = [u['started_s'] for u in episodes]
        mutations = row['mutations']
        require(len(mutations) <= 1)
        notice = mutations[0]['received_s'] if mutations else float('inf')
        for role in c.ref.ACTORS:
            lane = [z for z in rec['rows'] if z[5] == role]
            returns = sorted(x['time_s'] for x in row['clients'] if x['actor'] == role)
            agent = role == 'agent'
            if lane and c.a.operation(lane[0]) == 'G':
                totals['without_previous'] += 1
            for x, y in zip(lane, lane[1:]):
                if c.a.operation(y) != 'G':
                    continue
                totals['with_previous'] += 1
                previous, now = x[7], y[7]
                lo, hi = bisect_right(returns, previous), bisect_right(returns, now)
                require(lo < hi)
                returned = returns[lo]
                require(previous < returned < now)
                # All partitions are fixed by the observed ordering and the 250 ms deadline.
                adjacent = hi-lo == 1
                prefix = 'adjacent' if adjacent else 'gap'
                op = c.a.operation(x)
                period = ('before' if notice <= previous else
                          'before_return' if notice <= returned else
                          'between' if notice <= now else 'not_yet')
                long = now-returned > .25
                late = now-previous > .25
                labels = [prefix, prefix+'_'+period]
                if op == 'C':
                    labels.extend([prefix+'_C', prefix+'_C_'+name, prefix+'_C_'+period,
                                   prefix+'_C_'+('long' if long else 'short')])

                # Ground truth and episode markers are only used in this audit.
                ia, ib, ic = [bisect_right(stamps, t)-1 for t in (previous, returned, now)]
                qa, qb, qc = [truth[j]['state'] if agent else 0 for j in (ia, ib, ic)]
                require(qa == x[6] and qc == y[6])
                changed = qb != qc
                if changed:
                    require(qc == 0 and truth[ic]['reason'] == 'agent_stopped')
                    k = bisect_right(starts, now)-1
                    require(k >= 0 and returned < stamps[ic] <= starts[k] <= now < episodes[k]['ended_s'])
                for label in labels:
                    z = groups[label]
                    z['n'] += 1
                    z[f'q{qb}_q{qc}'] += 1
                    z['prior_label_different_at_return'] += qa != qb
                    z['changed'] += changed
                    z['changed_with_long_gap'] += changed and long
                    z['changed_after_deadline'] += changed and now >= stamps[ic]+.25
                    z['long_from_registration'] += late
                    z['long_from_return'] += long
                    z['long_routine'] += long and not agent
                    z['long_active'] += long and qc != 0
                    z['routine'] += not agent
                    z['invisible_other_phase'] += agent and qb == qc and ic != ib
                    z['clock_disagreement'] += long != late

    require(totals['records'] == 276 and totals['assigned'] == 202466)
    for suffix in ('', '_C'):
        for prefix in ('adjacent', 'gap'):
            key = prefix+suffix
            for category in ('n', 'routine', 'changed', 'long_from_registration'):
                require(groups[key][category] == sum(groups.get(key+'_'+part, {}).get(category, 0)
                    for part in ('before', 'before_return', 'between', 'not_yet')))
    require(groups['adjacent']['n']+groups['gap']['n'] == totals['with_previous'])
    require(groups['adjacent']['changed']+groups['gap']['changed'] == 739)
    return dict(sample=totals, groups=groups)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--verify'], ['--calculate']))
    doc = audit()
    path = HERE/'switch444.json'
    if sys.argv[1:] == ['--verify']:
        require(json.loads(path.read_bytes()) == doc)
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, indent=2)
            f.write('\n')
    print(doc['sample'], doc['groups']['adjacent_C'])
