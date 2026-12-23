"""Post-hoc incremental value of updates, directly from the sealed local journals.

No estimator code or live endpoints. This audit complements the registered
score. The last row of each private service journal is never a feature.
"""
from collections import Counter, defaultdict
import gzip
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent / 'columns64'


def check(ok):
    if not ok:
        raise ValueError('inconsistent record')


def read():
    hashes = json.loads((HERE / 'hashes.json').read_bytes())['full']

    def raw(name):
        data = gzip.decompress((HERE / 'full' / (name + '.gz')).read_bytes())
        check(sha256(data).hexdigest() == hashes[name])
        return data

    plan = json.loads(raw('plan.json'))
    observed = raw('observed.jsonl')
    check(json.loads(raw('finish.json'))['observed'] == sha256(observed).hexdigest())
    owners, receiver = [[json.loads(r) for r in raw(k + '.jsonl').splitlines()]
                        for k in ('owner', 'receiver')]
    check(len(owners) == len(receiver) == 3600 and len(observed.splitlines()) == 1800)
    for n, line in enumerate(observed.splitlines()):
        evt = json.loads(line)
        i = plan['lanes'][n]
        idx = n * 2 + i
        report, owner = receiver[idx], owners[idx]
        snapshot, msg = evt['input'][i], evt['updates'][i]
        check(report['attempt'] == snapshot['attempt'] == owner['attempt'])
        # Infer the actual operation from the change in committed rows.
        growth = [len(t) - p for t, p in zip(report['rows'], report['prior']['after'])]
        length = sum(growth)
        check(sorted(growth) == [0, 0, 0, 0, length] and length in (1, 32))
        check(sorted(report['units']) == [0, 0, 1])
        same = snapshot['accounts'][report['units'].index(1)] == owner['chain'][-1]
        q = 'q0' if same else 'q' + str(1 + growth.index(length))
        early = evt['outputs']['strict']
        check(early['received'] < report['start'] < report['committing'] <= report['finish'])
        check(early['answers'][i]['attempt'] == report['attempt'])
        prior = early['answers'][i]['lab']['phases']
        check(bool(msg) == (plan['plan'][n][4] != 'missing'))
        if msg:
            check(report['attempt'] == msg['message']['attempt'])
            check(report['start'] <= msg['message']['at'] < msg['receipt'] <= msg['received'])
        for method in ('fixed', 'portable'):
            update = msg and msg['answers'][method]['lab']['phases']
            t = msg and msg['received']
            check((t or early['received']) - report['opened'] < 250_000_000)
            yield method, plan['plan'][n][4], length, q, prior, update, t, report


def count():
    totals = defaultdict(Counter)
    for method, condition, length, q, early, update, t, report in read():
        new = bool(update)
        before = new and t < report['committing']
        on_time = new and t < report['finish']
        already = early == [q]
        hit = on_time and update == [q]
        outcome = dict(n=1, early=already, missing=not new, retained=not new and already,
                       fresh=new, before=before, committing=on_time and not before,
                       too_late=new and not on_time, timely=on_time, timely_hit=hit,
                       early_commit_hit=before and hit, repeat_hit=hit and already,
                       gain=hit and not already, precommit_gain=before and hit and not already,
                       expired_repeat=new and not on_time and already and update == [q],
                       any_hit=already or hit, final_hit=hit or (not new and already),
                       excluded=q not in (update or early),
                       introduced=q in early and q not in (update or early),
                       timely_introduced=on_time and q in early and q not in update)
        for group in ('all', condition, str(length), q, condition+'_'+q):
            totals[method, group].update(outcome)
    plan = json.loads((HERE / 'result.json').read_bytes())['full']['selected']['total']
    for method in ('fixed', 'portable'):
        c = totals[method, 'all']
        target = plan[method]
        check(c['final_hit'] == target['timely'] and c['excluded'] == target['excluded'])
        check(c['retained'] + c['early_commit_hit'] == target['before_commit_hit'])
        check(c['timely'] == target['updated_timely'])
        check(c['missing'] + c['timely'] + c['too_late'] == c['n'])
        check(c['before'] + c['committing'] == c['timely'])
        check(c['any_hit'] == c['early'] + c['gain'])
    return totals


if __name__ == '__main__':
    data = count()
    for arm in ('fixed', 'portable'):
        check(data[arm, 'all']['gain'] == data[arm, 'q2']['gain'] == 81)
        check(data[arm, 'all']['precommit_gain'] == 78)
        check(data[arm, 'all']['introduced'] == (180 if arm == 'fixed' else 0))
        for name in ('all', 'base', 'alternate', 'shared', 'missing', '1', '32',
                     'q0', 'q1', 'q2', 'q3', 'q4', 'q5'):
            print(arm, name, json.dumps(data[arm, name], sort_keys=True))
