"""Aggregate only disjoint dependency classes of the checked choice106 replay."""
from itertools import combinations
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
KINDS = ('address', 'key', 'path')


def summarize(rows):
    groups = {'+'.join(c): set(c) for size in (1, 2, 3) for c in combinations(KINDS, size)}
    if set(rows) != set(groups) | {'all', 'no_address'}:
        raise ValueError('unexpected classes')

    def total(ids, key):
        return [sum(rows[i][key][j] for i in ids) for j in range(4)]

    if sum(rows[i]['n'] for i in groups) != 1152:
        raise ValueError('incomplete coverage')
    for key in ('none', *KINDS, 'by_phase', 'by_outlet'):
        if total(groups, key) != rows['all'][key]:
            raise ValueError('bad control total')
    result = {}
    for kind in KINDS:
        result[kind] = {}
        for present in (False, True):
            ids = [g for g, members in groups.items() if (kind in members) == present]
            n = sum(rows[g]['n'] for g in ids)
            c, m = total(ids, 'none'), total(ids, kind)
            if c[1] != n or c[2] != 0 or c[3] != m[3] or not 0 <= m[0] <= m[1] <= n:
                raise ValueError('denominators')
            if kind == 'address' and not present and m != rows['no_address'][kind]:
                raise ValueError('address subset')
            result[kind]['present' if present else 'absent'] = {
                'n': n, 'control': c, 'change': m, 'difference_pp': round(100*(m[0]-c[0])/n, 3),
                'unconfirmed_at_end': n-m[1]}
    return result


if __name__ == '__main__':
    data = json.loads((HERE / 'kt_scope.json').read_bytes())
    print(json.dumps(summarize(data), indent=2))
