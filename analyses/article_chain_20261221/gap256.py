"""Necessary timing condition by run, using reference intervals only for evaluation."""
from collections import Counter
import json
from pathlib import Path
import sys

from score256 import HERE, a, check, s, verify_or_write

DEST = HERE/'gap256.json'


def measure(root):
    seal = HERE/'score256.json'
    check(a.c.digest(seal) == '0a84b6db35ff2aec889bcf89e621c3f2f7688abdc69140496ab2f513bae434f2')
    expected = json.loads(seal.read_bytes())['measures']['r08b/clean/base81']['cells']
    runs, total = [], {f'q{i}':Counter() for i in range(6)}
    for rec in a.ARCH.m.source(root):
        counts = {key: Counter() for key in total}
        for at, until, _, q, _, _, _, _, _, received in s.reference(rec):
            check(until >= at)
            counts[f'q{q}'].update(n=1, positive=int(at < until), tied=int(at == received))
        for key, row in counts.items():
            n = row['n']
            check(row['positive'] + row['tied'] == n)
            need = (4*n+4)//5
            check(5*need >= 4*n > 5*(need-1))
            row.update(need=need, missing=max(0, need-row['positive']),
                       eligible=int(n > 0), short=int(row['positive'] < need))
            total[key].update(row)
        runs.append(counts)
    for k, row in total.items():
        check(all(row[field] == expected[k][field] for field in ('n', 'positive')))
    complete = [r for r in runs if all(x['eligible'] for x in r.values())]
    check(len(runs) == 12 and len(complete) == 4)
    return dict(runs=runs, total=total,
                complete={k:sum((r[k] for r in complete), Counter()) for k in total},
                source=a.c.digest(seal), script=a.c.digest(Path(__file__)),
                delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, measure(Path(sys.argv[1])), len(sys.argv)==3))
