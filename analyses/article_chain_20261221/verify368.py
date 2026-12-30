"""Audit the two sealed timing summaries without access to any local archive."""
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def audit(suffix):
    report = load('results'+suffix)
    check(report['seal'] == load('seal'+suffix))
    check(load('equality'+suffix)['archives'] == load('equality367'))
    blocks = report['records']
    check(len(blocks) == 24 and sum(x['group']=='paired' for x in blocks) == 20)
    variants = tuple(blocks[0]['arms'])
    check(len(variants) == 4)
    check(all(report['blocks'][name]['first'] == 6 for name in variants))
    for group in ('paired', 'single'):
        chosen = [b for b in blocks if b['group']==group]
        for name in variants:
            if name == 'control':
                continue
            arm = [b['arms'][name] for b in chosen]
            for view in arm[0]['phases']:
                prefix = name+'/'+view+'/'+group+'/'
                data = [v['phases'][view] for v in arm]
                total = Counter()
                for q in set().union(*data):
                    parts = Counter()
                    for row in data:
                        if q in row:
                            parts.update(dict(zip(report['fields'],row[q],strict=True)))
                    check(all(report['live'][prefix+'q'+q][k]==v for k,v in parts.items()))
                    total.update(parts)
                expected = report['live'][prefix+'all']
                check(all(expected[k]==v for k,v in total.items()))
                if view == 'stale':
                    continue
                check(total['wrong_owner']==0)
                check(total['before_read'] <= total['possible'] <= total['n'])
                check(total['exact']+total['excluded']<=total['n'])
                if view=='executor' and suffix=='368b':
                    check(total['possible'] <= expected['arrival_bound'])
                if suffix=='368b' and name != 'channel':
                    def good(b, arm):
                        return sum(v[4] for v in b['arms'][arm]['phases'][view].values())
                    change = [good(b,name)-good(b,'channel') for b in chosen]
                    check(change==report['diff'][prefix[:-1]]['per_block'])
            ratios = [b['arms'][name]['block']/b['arms']['control']['block'] for b in chosen]
            print(suffix, group, name, len(ratios), round(min(ratios),3), round(max(ratios),3))
    return report


if __name__ == '__main__':
    first, second = map(audit, ('368','368b'))
    check(first['totals']==second['totals'])
    for k in first['live'].keys() & second['live'].keys():
        if k.startswith('channel/') and '/slot' not in k:
            for field in ('n','exact','excluded','wrong_owner'):
                check(first['live'][k][field] == second['live'][k][field])
    for name in ('channel', 'factor', 'fused'):
        for view in ('admit','executor'):
            data = second['paired'][name+'/'+view]
            check(data['n']==2432 and data['exact']==2396)
            if view=='executor':
                check(data['before_read']==data['arrival_bound']==0)
    print('Both seals, archive mask summaries, operation totals, block differences and pairs OK')
