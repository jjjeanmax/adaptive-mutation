"""Post-hoc control. Preserve the two answers as issued, even when later evidence helps."""
from collections import Counter
import json
from pathlib import Path
import sys

import scope137b as base


def endpoints(mode, records, index):
    count = {name:Counter() for name in ('changed', 'unchanged')}
    for row in base.rows(mode, 'truth', index):
        for i, task in enumerate(row['tasks']):
            old, new = row['bits'][i], row['bits'][i+2]
            group = count['changed' if old != new else 'unchanged']
            first, second = [records[row['session'], task, v] for v in (1, 2)]
            base.check(first[6] < second[6])
            left = first[3].session
            right = second[3].session
            base.check(left & (1 << old) and right & (1 << new))
            ok_left = left == 1 << old
            ok_right = right == 1 << new
            group['n'] += 1
            group[{(True, True):'both', (False, True):'new_only',
                   (True, False):'old_only', (False, False):'neither'}[ok_left,ok_right]] += 1
    base.check(count['changed']['n'] == 108 and count['unchanged']['n'] == 54)
    return count


def main(flags):
    initial = base.read('scope137b_result')
    raw = (base.v.ROOT / 'index.json').read_bytes()
    base.check(base.v.sha256(raw).hexdigest() == base.v.INDEX == initial['index'])
    base.check(initial['method'] == base.digest(base.LAB / 'phase_request_scope.py'))
    base.check(initial['script'] == base.digest(Path(base.__file__)))
    index = json.loads(raw)
    doc = dict(source=base.digest(base.HERE / 'scope137b_result.json'),
               script=base.digest(Path(__file__)), by_mode={})
    for mode in base.v.MODES:
        records = base.capture(mode, index)
        sealed = base.v.sha256(base.pack([r[2:4] for r in records.values()])).hexdigest()
        base.check(initial['sealed'][mode] == sealed)
        counts = endpoints(mode, records, index)
        changed = counts['changed']
        base.check(changed['both'] + changed['new_only'] ==
                   initial['by_mode'][mode]['session/transition'].get('ok',0))
        doc['by_mode'][mode] = counts
        print(mode, counts)
    base.save('endpoints137b_result', doc, flags)


if __name__ == '__main__':
    main(sys.argv[1:])
