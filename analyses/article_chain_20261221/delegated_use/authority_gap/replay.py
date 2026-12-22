"""Counterfactual only. Replay synthetic archived snapshots in an in-memory database."""
from collections import Counter
import itertools
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
TERMINAL = HERE.parent / 'terminal'
sys.path.insert(0, str(TERMINAL))
import audit

INDEX = '97fb35814f18dd7e55d42d70f0878483817d07c4122154c90061fbe71d65e5b7'
CHANNELS = ('current', 'silent', 'missing')
POLICIES = {
    'local': '1',
    'generation': 's.op=l.op AND s.generation=l.generation',
    'joint': 's.op=l.op AND s.generation=l.generation AND s.active=1 AND s.purpose=l.purpose',
}
INSERT = """WITH l(op,active,generation,purpose) AS (VALUES (?,?,?,?)),
                 s(op,active,generation,purpose) AS (VALUES (?,?,?,?))
            INSERT INTO delivered(payload)
            SELECT ? FROM l,s WHERE ? AND l.op=? AND l.active=1 AND l.generation=1
            AND l.purpose=? AND ({guard})"""


def checked_archive():
    if audit.PIN != INDEX:
        raise ValueError('unexpected terminal archive')
    data = audit.archive(TERMINAL / 'records')
    if audit.summarize(*data) != json.loads((TERMINAL / 'result.json').read_bytes()):
        raise ValueError('archived outcomes disagree')
    return data[2]


def snapshot(mode, original, current):
    # A missing read is detectable even if the permission never changed.
    return {'current': current, 'silent': original, 'missing': (None,) * 4}[mode]


def transfer(db, request, local, source, policy):
    # The statement sees only the two snapshots for this operation. Neither
    # the scheduled scenario nor any reference label reaches the guard.
    params = (*local, *source, request['payload'], request['selected'], request['op'], request['actual'])
    db.execute(INSERT.format(guard=POLICIES[policy]), params)
    return db.execute('SELECT changes()').fetchone()[0] == 1


def replay(journals):
    cells = {}
    denied = Counter()
    permitted = total = 0
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE delivered(payload)')
        for entry in journals:
            request = entry['request']
            outcomes = entry['reply']['outcomes']
            original = (request['op'], *outcomes['active']['state'])
            for case, outcome in outcomes.items():
                current = (request['op'], *outcome['state'])
                allowed = case == 'active' and request['actual'] == request['permission']
                permitted += allowed
                total += 1
                for left, right in itertools.product(CHANNELS, repeat=2):
                    local, source = (snapshot(mode, original, current) for mode in (left, right))
                    for policy in POLICIES:
                        key = f'{left}/{right}'
                        cell = cells.setdefault(key, {}).setdefault(policy, [0, 0, 0])
                        written = transfer(db, request, local, source, policy)
                        if left == right == 'current' and written != ('local' in outcome['seen']):
                            raise ValueError('clean replay changed the archived local outcome')
                        if allowed:
                            cell[0 if written else 1] += 1
                        elif written:
                            cell[2] += 1
                            if left == right == 'silent' and policy == 'joint':
                                denied[case] += 1
        db.commit()
        count = db.execute('SELECT COUNT(*) FROM delivered').fetchone()[0]
        if count != sum(c[0] + c[2] for row in cells.values() for c in row.values()):
            raise ValueError('inconsistent counterfactual writes')
    finally:
        db.close()
    return dict(counterfactual=True, terminal_index_sha256=INDEX, original_operations=len(journals),
                permitted=permitted, forbidden=total - permitted, channel_order=['local', 'source'],
                columns=['permitted_written', 'permitted_lost', 'forbidden_written'],
                comparisons=cells, joint_forbidden_both_silent=dict(denied))


if __name__ == '__main__':
    result = replay(checked_archive())
    if '--check' in sys.argv:
        if result != json.loads((HERE / 'result.json').read_bytes()):
            raise SystemExit('counterfactual totals differ')
        print('Counterfactual totals match.')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
