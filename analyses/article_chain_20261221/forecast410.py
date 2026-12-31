"""Only fact-section codes. No disposition or clinical text is loaded."""
from collections import Counter
import csv
from datetime import date
import json
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from phase_basis410 import (Basis, Census, Key, Scope, Span, SUPPORTED, UNSUPPORTED,
                            UNCERTAIN, coverage, project)
from source410 import KNOWN, load, numbers

# Dates are from the single previously read example. The report's cutoff is
# inclusive, so the first day outside this basis is used as exclusive stop.
DAYS = ('2020-11-24', '2020-12-09', '2020-12-17', '2020-12-29',
        '2021-01-20', '2021-06-09', '2021-07-15', '2021-08-20')
SC = Scope(Key(1, 1, 1, 1), 1, 1)


def require(ok):
    if not ok:
        raise ValueError('inconsistent docket projection')


def pin(path):
    return sha256((HERE/path).read_bytes()).hexdigest()


def rows():
    with (HERE/'features410.csv').open(encoding='utf8') as f:
        items = list(csv.DictReader(f))
    require([x['id'] for x in items] == numbers())
    for row in items:
        require(row['link'] in ('Y', 'N', '?') and row['task'] in ('Y', 'N', '?'))
        require(row['kind'] in ('CURRENT', 'OTHER', 'REVIEW', 'CONFLICT',
                                'UNKNOWN', 'EXPIRED', 'MISTAKE'))
        require(len(row['section_sha256']) == 64)
        if row['section_sha256'] == sha256(b'').hexdigest():
            require(row['link'] == row['task'] == '?' and row['kind'] == 'UNKNOWN')
    return items


def point(n):
    return Span(n, n)


def project_day(text):
    """Known retrospective case. Surrogate receipt times are stress scenarios."""
    day = date.fromisoformat(text).toordinal()
    start = date(2020, 11, 21).toordinal()
    end = date(2021, 5, 21).toordinal()
    g = Basis(SC, point(start), point(end), start-1)
    c = Census(SC, point(day), start-1, (g,), True, 1)

    def cut(snapshot):
        return coverage(SC, point(day), day, snapshot)

    # In a partial snapshot the old deadline is no longer certified. A
    # reportedly active, stale ledger is deliberately included as a failure.
    lost_stop = g._replace(stop=Span(start+1, day+1))
    return dict(strict=cut(None), relation=SUPPORTED, only_current=UNSUPPORTED,
                single_window=cut(c), open=cut(c._replace(exhaustive=False)),
                no_basis=cut(c._replace(alternatives=())),
                delayed_end=cut(c._replace(alternatives=(lost_stop,))),
                stale_end=cut(c._replace(alternatives=(g._replace(stop=point(day+1)),))))


def case(item):
    """Retrospective scenarios, not time measurements or legal decisions.

    The interval [1,3) just denotes 'in force during action 2', never a
    reconstructed wall clock. An explicit wrong-record account is the
    only hard negative besides an explicit expiry. Unknown inventory has
    no negative meaning. Never put this hypothetical in the strict arm.
    """
    linked = {'Y': SUPPORTED, 'N': UNSUPPORTED, '?': UNCERTAIN}[item['link']]
    role = item['kind']
    claimed = item['task'] == 'Y' and role in ('CURRENT', 'REVIEW', 'OTHER')
    denied = role in ('MISTAKE', 'EXPIRED') and item['task'] == 'N'
    current = Basis(SC, point(1), point(3), 1)
    old = current._replace(start=point(0), stop=point(2))
    basis = (current,) if claimed else (old,) if denied else ()
    scope = Census(SC, point(2), 1, basis, denied, len(basis))
    withheld = scope._replace(alternatives=())
    late = scope._replace(received=2)
    open_scope = scope._replace(exhaustive=False)
    read = point(2)

    def cut(snapshot):
        return coverage(SC, read, 2, snapshot)

    for q in range(6):
        result = project(SC, read, 2, None, 63, 1 << q)
        require(result.phases == 63 and not result.automatic_defender_action_authorized)
    return dict(strict=cut(None), relation=linked, task=cut(scope),
                open=cut(open_scope), lost=cut(withheld), late=cut(late))


def forecasts():
    keys = ('features410.csv', 'source410.py', 'forecast410.py', 'PLAN410.md',
            '../../experiments/article2-attack-state-lab-v02/phase_basis410.py')
    return dict(inputs={k: pin(k) for k in keys},
                docket={r['id']: case(r) for r in rows() if r['id'] != KNOWN},
                seen=[project_day(x) for x in DAYS])


def main():
    data = forecasts()
    path = HERE/'forecasts410.json'
    if path.exists():
        require(json.loads(path.read_bytes()) == data)
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(data, f, sort_keys=True, indent=1)
            f.write('\n')
    print(len(data['docket']), len(data['seen']), pin(path))
    for k in ('strict', 'relation', 'task', 'open', 'lost', 'late'):
        print(k, dict(Counter(x[k] for x in data['docket'].values())))
    if '--source' in sys.argv:
        for record, (k, h, _) in zip(rows(), load(), strict=True):
            require(k == record['id'] and h == record['section_sha256'])
        print('43 public section hashes verified')


if __name__ == '__main__':
    main()
