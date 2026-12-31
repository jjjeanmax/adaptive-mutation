"""Cross-check published aggregate results, independent of the raw archives."""
from collections import Counter
import json
from pathlib import Path


def check(ok):
    if not ok:
        raise ValueError('inconsistent counts')


def read(name):
    return json.loads(Path(__file__).with_name(name+'.json').read_bytes())


def verify():
    first = read('results407')
    second = read('results407b')
    for ext, data, sha in (('', first, '2a24e4fb988cb6b2dcd03f407d31b134e7fd60ac'),
                           ('b', second, '633a6eac210ff47b1713b68d9df9ec408b7c281f')):
        s = read('seal407'+ext)
        check(data['summary'] == s['summary'] and s['program'] == sha)
        check(s['blocks'] == 276 and s['observations'] == s['summary']['forecasts'])
    check(first['summary']['forecasts'] == second['summary']['original'])
    totals = first['archives']['total']
    for group, methods in totals.items():
        joined = {**methods, **second['archives']['total'][group]}
        for name, row in joined.items():
            src = first if name in methods else second
            counts = Counter()
            for a in ('r04','r05','r06'):
                counts.update(src['archives'][a].get(group, {}).get(name, {}))
            check(counts == Counter(row))
            if group == 'unbound':
                check(row['n'] == 2320 and max(row['unique'], row['singleton']) <= 2320)
                continue
            prefix = 'loss_' if name.startswith('loss_') else ''
            ctrl = methods[prefix+'joint']
            one = methods[prefix+'step']
            check(0 <= row['lucky'] <= min(row['wrong'], row['phase']-row['strict']))
            check(row['strict'] <= row['unique'] <= row['n'])
            check(row['n'] == ctrl['n'] and row['phase']+row['excluded'] <= row['n'])
            check(row['strict'] == ctrl['strict']+row['strict_gain']-row['strict_loss'])
            check(row['strict'] == one['strict']+row['step_gain']-row['step_loss'])
            if group.startswith('actual'):
                check(row['clean'] <= row['strict'] <= row['window'] <= row['observed'])
                check(row['phase']+row['excluded'] <= row['window'])
            if group in ('actual','all','transition'):
                stem = {'all':'q','transition':'to_q','actual':'actual_q'}[group]
                phases = Counter()
                for q in range(6):
                    phases.update(src['archives']['total'].get(stem+str(q),{}).get(name,{}))
                check(phases == Counter(row))
    for group, by_arm in first['reliability']['total'].items():
        for arm, bins in by_arm.items():
            n = sum(b['n'] for b in bins)
            check(n == (202466 if group == 'all' else 80822))
            check(sum(b['sum_true'] for b in bins) == (133181 if group == 'all' else 40411))
            for i, b in enumerate(bins):
                for f, x in b.items():
                    check(abs(x - sum(first['reliability'][a][group][arm][i][f]
                                      for a in ('r04','r05','r06'))) < 1e-7)
                check(i*b['n']-1e-6 <= 10*b['sum_prob'] <= (i+1)*b['n']+1e-6)
            print(group, arm, 'Brier', round(sum(b['squared'] for b in bins)/n,6))
    for ext in ('','loss_'):
        name = ext+'no0'
        a = second['archives']['total']
        check(not a['all'][name]['new_wrong'] and not a['routine'][name]['added'])
        for group, gain in [('actual', 3), ('diff', 6)]:
            check(a[group][name]['strict_gain'] == gain and not a[group][name]['strict_loss'])
            check(second['archives']['r06'][group][name]['strict_gain'] == gain)
        check(totals['all'][ext+'pick']['new_wrong'] ==
              totals['to_q0'][ext+'pick']['new_wrong'] == 508)
    limits = read('bounds407')
    for key, value in limits['total'].items():
        check(sum(limits[a][key] for a in ('r04','r05','r06')) == value)
    for name, data in limits.items():
        for prefix in ('','loss_'):
            for metric in ('base_wrong','test_wrong','new_wrong','new_routine_exclusion',
                           'delta_wrong','base_right','test_right','delta_right',
                           'base_first','test_first','new_wrong_first','delta_first'):
                check(data[prefix+metric+'_min'] <= data[prefix+metric+'_max'])
            for src, arm, side in ((first, 'joint', 'base'), (second, 'no0', 'test')):
                g = src['archives'][name]
                b = g['all'][prefix+arm]
                missing = g['unbound'][prefix+arm]['unique']
                check(b['wrong'] <= data[prefix+side+'_wrong_min'])
                check(data[prefix+side+'_wrong_max'] <= b['wrong']+missing)
                check(g['actual'][prefix+arm]['clean'] <= data[prefix+side+'_first_min'])
            check(data[prefix+'new_wrong_first_max'] == 0)
    print('Verified', len(totals), 'groups and unassigned-call bounds')


if __name__ == '__main__':
    verify()
