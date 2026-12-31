"""Cross-check published aggregate counts. No logs or third-party packages."""
from collections import Counter
import json
from pathlib import Path


def check(ok):
    if not ok:
        raise ValueError('inconsistent joint counts')


def read(name):
    return json.loads(Path(__file__).with_name(name+'.json').read_bytes())


def verify():
    seal = read('seal406')
    r = read('results406')
    check(seal['summary'] == r['summary'])
    check(seal['program'] == 'fd18d21e6e8b2e5de9057eaa46ac2ccf7bb92299')
    check(seal['blocks'] == r['counts']['total']['records'] == 276)
    check(r['summary']['checks']['operations'] == 204786)
    archives = r['archives']
    total = archives['total']
    for group, data in total.items():
        for arm, v in data.items():
            subtotal = Counter()
            for a in ('r04','r05','r06'):
                subtotal.update(archives[a].get(group, {}).get(arm, {}))
            check(dict(subtotal) == v)
            if group.startswith('actual'):
                check(v['n'] >= v['observed'] >= v['window'] >= v['anonymous'])
                if 'conditional' in v:
                    check(v['window'] >= v['conditional'] >= v['linked'] >=
                          v['before'] >= v['clean'])
                continue
            loss = arm.startswith('loss_')
            anon = arm in ('joint','loss_joint')
            ref = data['loss_graph' if loss else 'prev']
            path = data['loss_paths' if loss else 'paths']
            ok = 'anonymous' if anon else 'correct'
            ex = 'anonymous_ex' if anon else 'excluded'
            check(0 <= v['correct'] + v['excluded'] <= v['n'] == ref['n'])
            check(v['correct'] == ref[ok]+v['gain']-v['loss'])
            check(v['excluded'] == ref[ex]+v['added']-v['removed'])
            check(v['correct'] == path[ok]+v['paths_gain']-v['paths_loss'])
            if arm.endswith(('safe','rank')):
                check(v['excluded'] == path['excluded']+v['paths_added'])
            if not anon:
                check(not v['wrong_lane'] and v['anonymous'] <= v['correct'])
            else:
                check(v['wrong_lane'] + v['unique_lane'] <= v['n'])
    for arm in r['summary']['arms']:
        for tag, parts in (('all', ['q'+str(i) for i in range(6)]),
                           ('transition', ['to_q'+str(i) for i in range(6)]),
                           ('actual', ['actual_q'+str(i) for i in range(6)]),
                           ('after_gap', ['gap_routine','gap_other'])):
            sums = Counter()
            for p in parts:
                sums.update(total.get(p, {}).get(arm, {}))
            check(Counter(total[tag][arm]) == sums)
    for name in ('safe','loss_safe'):
        check(not total['routine'][name]['paths_added'])
    print('Verified', seal['blocks'], 'records,', len(total), 'groups')


if __name__ == '__main__':
    verify()
