"""Replay sealed input observations and audit a separate SQL read of each input."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import capture268c as t
import capture269c as c
from capture268c import check

DEST = t.HERE / 'score269c.json'
LOCK = '0a7799d9a49c62f418ab4bd2ab8fc08776bbc1f0c7d74eb9c3f367134769009a'
VALUE = 256*257*513//6
HISTORY = {'rollback': ('rollback', 'rollback'), 'committed': ('commit', 'duplicate'),
           'restored': ('rollback', 'commit'), 'ack_lost': ('rollback', 'ack_lost')}


def event(item):
    return c.Entry(tuple(item[0]), *item[1:])


def verify(run):
    left, right, mode, first, replicate = run['case']
    rows = run['observations']
    check([r['task'] for r in rows] == [first, 3-first])
    check(run['read'] <= run['end'])
    truth = {task: attempt for task, rev, attempt, value in run['truth']
             if rev == c.REV and value == VALUE}
    check(len(truth) == len(run['truth']))
    check(set(truth) <= {1, 2})
    last = -1
    for i in range(2):
        for obs in rows:
            start, end, result, at = obs['deliveries'][i]
            check(last <= start <= end <= at)
            last = at
    delivered = {r['task']: r['deliveries'] for r in rows}
    scores = []
    for obs in rows:
        task = obs['task']
        case = (left, right)[task-1]
        check(tuple(x[2] for x in delivered[task]) == HISTORY[case])
        check(truth.get(task) == {'rollback': None, 'committed': 1,
                                  'restored': 2, 'ack_lost': 2}[case])
        source = 3-task if mode == 'foreign' else task
        key = c.scope(source)
        rev = c.REV - int(mode == 'revision')
        scope, revision, received, expires, complete, entries = obs['ledger']
        ledger = c.Ledger(tuple(scope), revision, received, expires, complete,
                          tuple(map(event, entries)))
        check((ledger.scope, revision, expires) == (key, rev, received + 250_000_000))
        current = c.Retry(tuple(obs['current'][0]), *obs['current'][1:])
        check(current[:3] == (c.scope(task), c.REV, '3'))
        cut, issued = obs['cut'], obs['issued']
        check(last <= received <= current.at <= current.received < cut <= issued <= run['read'])
        check(obs['mask'] == 8 | (replicate % 2))
        last = issued
        expected = [(key, rev, i, str(i), action, at)
                    for i, (_, _, action, at) in enumerate(delivered[source], 1)
                    if action != 'duplicate']
        if mode == 'coherent_error':
            expected = [(key, rev, i, str(i),
                         'commit' if i == 2 and source not in truth else 'rollback', at)
                        for i, (_, _, _, at) in enumerate(delivered[source], 1)]
        check(complete is (mode not in ('incomplete', 'late')))
        if not complete:
            withheld = expected.pop()
        if mode == 'late':
            late = event(obs['late'])
            check(late[:-1] == withheld and issued <= late.received <= run['read'])
            last = late.received
        else:
            check(obs['late'] is None)
        check([e[:-1] for e in ledger.entries] == expected)
        check(all(e.at <= e.received <= received for e in ledger.entries))
        answer = c.compare(ledger, current, cut, obs['mask'])
        check(list(answer) == obs['answer'])
        check(answer.mask | obs['mask'] == answer.mask)
        check(answer.mask & ~1 == obs['mask'] & ~1)
        prediction = {'rollback': False, 'restored': True, 'committed': True,
                      'ack_lost': True}.get(answer.status)
        correct = prediction == (task in truth)
        scores.append((case, answer.status, issued-cut, dict(
            n=1, saved=int(task in truth), correct=int(correct),
            unknown=int(prediction is None), wrong=int(prediction is not None and not correct),
            status_correct=int(answer.status == case),
            q0_in=int(obs['mask'] & 1), q0_out=int(answer.mask & 1),
            q0_added=int(answer.mask != obs['mask']),
            q0_removed=int((obs['mask'] & 1) and not (answer.mask & 1)),
            retry_reason=int(case in ('rollback', 'ack_lost')),
            retry_with_q0=int(case in ('rollback', 'ack_lost') and (answer.mask & 1)))))
    return scores


def score():
    check(t.a.c.digest(c.DEST) == LOCK)
    raw = json.loads(zlib.decompress(b64decode(c.DEST.read_bytes().strip(), validate=True)))
    check(raw['corporate'] is raw['phase'] is None)
    files = (Path(c.__file__), t.HERE/'PLAN269.md',
             t.a.LAB/'phase_request_materialized_input.py')
    check(raw['pins'] == {f.name: t.a.c.digest(f) for f in files})
    calls = defaultdict(Counter)
    durations = []
    for case, run in zip(c.schedule(), raw['runs'], strict=True):
        check(list(case) == run['case'])
        mode = case[2]
        for history, status, elapsed, counts in verify(run):
            durations.append(elapsed)
            for key in ('all', mode, mode+'/'+history):
                calls[key].update(counts)
                calls[key]['answer_'+status] += 1
    check(len(durations) == 1536)
    durations.sort()
    return dict(groups=len(raw['runs']), calls=calls, observations=len(durations),
                middle_ns=durations[767:769], maximum_ns=durations[-1],
                program=t.a.c.digest(Path(__file__)), seal=LOCK, phase=None, corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(t.verify_or_write(DEST, score(), len(sys.argv) == 2))
