"""Retrospective paired recount of reservation. Only reads the frozen journals and SQLite.

The two roles share a design cell, not a session or live object. The receiver
records actual completion. Only the internal schedule assigns the role.
"""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3

ROOT = Path(__file__).resolve().parent / 'closed_loop/reservation/observed'
INDEX = '3a3f08be88f71bb37a471c526898a0409a0359b14f2ab79dc15457d0f909d861'
CASES = 'steady flip both gap missing shadow wrong conflict'.split()
ARMS = 'linked direct static phase reactive'.split()
CELLS = list(product(range(10), CASES))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def records():
    raw = (ROOT / 'index.json').read_bytes()
    check(sha256(raw).hexdigest() == INDEX, 'index')
    for name, digest in json.loads(raw).items():
        check(sha256((ROOT / name).read_bytes()).hexdigest() == digest, name)

    def read(name):
        return list(map(json.loads, (ROOT / (name + '.jsonl')).read_bytes().splitlines()))

    truth, issued, calls = read('truth')[1:], read('issued'), read('calls')
    check((len(truth), len(issued), len(calls)) == (800, 1600, 11200), 'journal size')
    uri = (ROOT / 'recipient.sqlite').as_uri() + '?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        owners = {box:dict(session=s, task=t, operation=o)
                  for box, s, t, o in db.execute('SELECT box,session,task,operation FROM reservations')}
        stored = {(b, i):(json.loads(p), f)
                  for b, i, p, f in db.execute('SELECT box,slot,payload,fragment FROM receipts')}
    check(len(owners) == 800 and len(stored) == 3200, 'recipient size')
    rows, design = {}, {}
    for i, ref in enumerate(truth):
        arm, extra = ref['policy'], ref['extra']
        cell = ref['block'], ref['case']
        key = cell, extra, arm
        job = ref['job']
        shape = {k:v for k, v in job.items() if k not in ('target', 'proactive')}
        check(design.setdefault(cell, (shape, ref['seed'])) == (shape, ref['seed'])
              and job['proactive'] == (arm != 'reactive') and type(extra) is bool
              and (ref['reference'] == 'q0') == (not extra) and key not in rows, 'unmatched jobs')
        forecast, decision = issued[2*i:2*i+2]
        run = calls[14*i:14*i+14]
        log = [r['reply'] for r in run]
        box = job['target']
        check(owners.pop(box) == forecast['identity'] == decision['identity'] == ref['identity']
              and all(r['identity'] == ref['identity'] for r in log), 'episode link')
        check([r['kind'] for r in log] == ['next','prepare','reserve','accept','check','apply']
              + ['step','receipt']*4, 'sequence')
        check(0 < run[-1]['arrived'] - run[0]['sent'] <= 3_000_000_000, 'outcome deadline')
        n = Counter()
        fragments = set()
        for slot in range(1, 5):
            step, receipt = [r['answer'] for r in log[4+2*slot:6+2*slot]]
            row, fragment = stored.pop((box, slot))
            check(row == step['row'] and receipt['box'] == box and receipt['slot'] == slot, 'slot')
            work, task = row['work'], row['task']
            if task['status'] == 200:
                check(fragment == task['value'] and fragment is not None, 'fragment')
                fragments.add(fragment)
            else:
                check(fragment is None and task['status'] in (410, 'renewed', 'done'), 'task')
            check(receipt['count'] == len(fragments) and receipt['complete'] == (len(fragments) == 3)
                  and work['status'] in (200, 410), 'recipient')
            n.update(requests=int(task['status'] in (200, 410)), rejected=int(task['status'] == 410),
                     background=1, errors=int(work['status'] != 200), refresh=int(step['work_refresh']),
                     late=int(work['status'] == 200 and work['total'] > 100_000_000))
        done = len(fragments) == 3
        rows[key] = dict(candidate=decision['candidate'], authorized=decision['entry']['action'],
                         applied=log[5]['answer']['applied'], done=done,
                         strict=done != extra and not (n['errors'] or n['late']), **n)
    check(not owners and not stored and set(rows) == set(product(CELLS, (False, True), ARMS)), 'coverage')
    return rows


def recount(rows):
    report = {}
    for arm in ARMS:
        routine = [rows[c, False, arm] for c in CELLS]
        extra = [rows[c, True, arm] for c in CELLS]
        pairs = [(rows[c, e, 'linked'], rows[c, e, arm]) for c in CELLS for e in (False, True)]
        totals = {k:sum(r[k] for r in routine + extra) for k in ('background','errors','late','refresh')}
        check(len(pairs) == 160 and totals['background'] == 640, 'comparison size')
        report[arm] = dict(
            paired_episodes=len(pairs), role_pairs=len(CELLS),
            differences_from_linked={k:sum(a[k] != b[k] for a,b in pairs)
                                     for k in ('candidate','authorized','applied','done','strict')},
            routine_requests=sum(r['requests'] for r in routine),
            routine_rejected=sum(r['rejected'] for r in routine),
            routine_incomplete=Counter(c[1] for c,r in zip(CELLS,routine) if not r['done']),
            extra_incomplete=Counter(c[1] for c,r in zip(CELLS,extra) if not r['done']),
            # First bit = extra did not complete with SLA met, second = routine completed with SLA met.
            strict_pairs=Counter(f"{int(a['strict'])}{int(b['strict'])}" for a,b in zip(extra,routine)),
            **totals)
    return report


if __name__ == '__main__':
    print(json.dumps(recount(records()), indent=2, sort_keys=True))
