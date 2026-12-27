"""После сбора. Отделяем совпадающие отсчёты часов от поздней доставки."""
from collections import defaultdict
from statistics import median
import json
import sys
import zlib
from base64 import b64decode

import live245b as x
import score245b as s

OUT = x.HERE / 'timing245b.json'


def audit():
    reference = s.result()
    x.require(reference == json.loads(s.OUT.read_bytes()))
    data = json.loads(zlib.decompress(b64decode(x.DEST.read_bytes())))['rows']
    by_group = defaultdict(list)
    for r in data:
        if r['state'] == 0:
            for label in ('direct','remote'):
                by_group[r['n'],label,r['rep']].append(r['arms'])
    groups = {}
    for (n,label,rep), batches in by_group.items():
        x.require(len(batches) == 50)
        counts = defaultdict(int)
        costs = []
        for batch in batches:
            a = batch[label]
            ctl = batch['control']
            baseline = ctl['use']-ctl['start']
            msg = a['reply']
            t = msg['got']
            x.require(t-a['start'] < x.LIMIT)
            counts['n'] += 1
            counts['emitted_before_read'] += int(msg['issued'] < a['begin'])
            counts['before_read'] += int(t < a['begin'])
            counts['tie_read'] += int(t == a['begin'])
            counts['before_use'] += int(t < a['use'])
            counts['tie_use'] += int(t == a['use'])
            counts['after_use'] += int(t > a['use'])
            counts['after_finish_poll'] += int(msg['polled'] is False)
            counts['fits_control'] += int(t-a['start'] < baseline)
            costs.append(a['use']-a['start']-baseline)
        groups[f'{n}_{label}_{rep}'] = dict(counts, median_added_ns=median(costs))
    for n in x.SIZES:
        for label in ('direct','remote'):
            pair = [groups[f'{n}_{label}_{rep}'] for rep in range(2)]
            ref = reference['timely'][f'{n}_{label}_0']
            x.require(sum(q['before_use'] for q in pair) == ref['timely_both'])
            x.require(sum(q['fits_control'] for q in pair) == ref['fit_both'])
    return dict(archive=reference['archive'], groups=groups)


if __name__ == '__main__':
    x.require(sys.argv[1:] in ([], ['--write']))
    result = audit()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write('\n')
    else:
        x.require(result == json.loads(OUT.read_bytes()))
    print('Проверено групп', len(result['groups']), 'SHA-256', x.digest(OUT))
