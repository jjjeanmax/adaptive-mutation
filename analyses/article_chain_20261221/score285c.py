"""Reproduce all masks first, compare with the SQLite ledger second."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import sqlite3
import sys
import zlib

import capture285c as x
from capture285c import (a, check, HERE, Call, Result, Decision, Seen, Note, QueueEvent,
                         Comparison, ARMS)
from phase_request_two_lines import ALL, GAP

OBS = '7f207a5dd91cb29cbca377f7ef928d5c9712decd3742abb51855de1866841c60'
OUT = '7eb22e48d22ef03d38de6f8e6349840b083b68871eb4838e4b7943a2f05ce8ff'
DEST = HERE / 'scores285c.json'


def load(path, digest):
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    check(a.pin(raw) == digest)
    return json.loads(zlib.decompress(b64decode(raw.strip(), validate=True)))


def replay(data, setup, fault=None):
    """No engine code, future role, duration or order in the forecast."""
    m = Comparison(setup)
    notes = receipts = ()
    previous = -1
    counts = Counter()
    for k, row in enumerate(data['rows']):
        q = Call(*row['q'])
        opening = q.method == 'POST'
        at, closed = row['at'], row['closed']
        check(previous < row['posted'] <= at <= row['issued'] <= row['got'] < closed)
        e = row['evidence']
        claims = () if opening else (QueueEvent(Call(*e[0]), *e[1:]),)
        new = m.estimate(at, q, receipts, notes, claims)
        masks = m.compare(at, q, receipts, notes, claims, new)
        if fault is None:
            check([list(new[0]), new[1]] == row['answer'])
            check(list(masks) == row['masks'])
        elif k and fault != 'flip':
            check(new[1] == ALL)
            counts['unknown_after_loss'] += 1
        # The response and the callback only enter after the four masks.
        r = Result(*row['result'])
        bit = r.status == 200 if opening else None
        batch = ()
        if opening:
            d = Decision(Call(*e[0]), *e[1:])
            batch = (d,)
            if not k:
                if fault == 'missing':
                    batch = ()
                elif fault == 'duplicate':
                    batch = (d, d)
                elif fault == 'late':
                    batch = (d._replace(received=closed),)
                elif fault == 'foreign':
                    batch = (d._replace(call=q._replace(token='foreign')),)
            if fault == 'flip' and not bit:
                batch = (d._replace(allowed=not d.allowed),)
            if data['client']:
                receipts = (Seen(q.token, r.after, closed),)
                notes = (Note(q.token, q.before, r.after, closed, closed, bit),)
        cause = m.close(r, bit, batch, closed)
        if fault is None:
            check(cause == row['cause'])
        elif fault == 'flip':
            if opening and not bit:
                check({cause, row['cause']} == {'busy', 'policy'})
                counts['wrong_cause'] += 1
            counts['n'] += 1
            counts['excluded'] += int(not new[1] & 1)
            counts['correct'] += int(new[1] == 1)
        elif not k:
            check(cause is None and m.admission.unknown)
            counts['rejected'] += 1
        previous = closed
    return counts


def count(table, row, exposure, timing):
    for arm, mask in zip(ARMS, row['masks'], strict=True):
        t = table[exposure][arm]
        t['n'] += 1
        t['correct'] += int(mask == 1)
        t['uncertain'] += int(mask != 1 and mask & 1)
        t['excluded'] += int(not mask & 1)
        if arm == 'guarded':
            t.update(timing)
            t['correct_received'] += int(mask == 1 and timing['received'])
            t['correct_issued'] += int(mask == 1 and timing['issued'])


def compare(obs, ledger):
    table = defaultdict(lambda: defaultdict(Counter))
    causes = Counter()
    codes = {'B':sqlite3.SQLITE_BUSY, 'D':sqlite3.SQLITE_AUTH, 'X':sqlite3.SQLITE_AUTH,
             'S':sqlite3.SQLITE_OK}
    expected = {'B':'busy', 'D':'policy', 'X':'policy', 'S':'success'}
    previous = -1
    for sample, truth, plan in zip(obs, ledger, x.schedule(), strict=True):
        block, n, client, order, calls = truth
        check((block, n, client, order) == plan and client is sample['client'])
        for k, (row, t, mode) in enumerate(zip(sample['rows'], calls, order+'SR', strict=True)):
            begin, end, first, last, actual, left, right = t
            q, r = Call(*row['q']), Result(*row['result'])
            post, at, got, closed = row['posted'], row['at'], row['got'], row['closed']
            check(previous <= first[0] < first[1] <= post <= begin < end <= closed
                  <= last[0] < last[1])
            check(left == actual == right)
            previous = last[1]
            e = row['evidence']
            check(Call(*e[0]) == q)
            if mode != 'R':
                check(q == Call('r'+str(k), 'pending', 'POST', 0, x.c.OPEN))
                check(got <= begin <= e[2] <= end <= e[3] < closed)
                check(codes[mode] == actual and expected[mode] == row['cause'])
                ok = mode == 'S'
                check(r == Result(q.token, 'current' if ok else 'pending', 200 if ok else 401, False))
                causes[mode] += 1
            else:
                check(q == Call('read', 'current', 'GET', 0, x.c.CATALOG))
                check(e[1:3] == ['claimed', 'r'+str(k-1)] and post <= e[3] <= begin)
                check(e[3] <= e[4] < at and actual == n*(n+1)//2)
                check(r == Result(q.token, 'current', 200, False))
            fast = min(first[1]-first[0], last[1]-last[0])

            def ontime(t):
                return t - post <= GAP and t < end and t - post < fast

            timing = dict(issued=int(ontime(row['issued'])), received=int(ontime(got)),
                          received_before_end=int(got < end), received_by_gap=int(got-post <= GAP))
            kind = 'read' if mode == 'R' else 'repeat' if k else 'first'
            for group in ('all', kind, f'{kind}_client_{int(client)}', f'{kind}_size_{n}',
                          f'{kind}_order_{order or "empty"}', f'{kind}_client_{int(client)}_order_{order or "empty"}'):
                count(table, row, group, timing)
    for group in table.values():
        for arm, t in group.items():
            check(t['n'] == t['correct'] + t['uncertain'] + t['excluded'])
            if arm == 'guarded':
                t['pass'] = int(5*t['correct_received'] >= 4*t['n'] and 20*t['excluded'] <= t['n'])
    check(table['all']['guarded']['n'] == 1312)
    return table, causes


def report():
    data = load(x.OBS, OBS)
    check(x.pins() == data['pins'] and len(data['rows']) == 320)
    setup = x.f.model()
    for sample in data['rows']:
        replay(sample, setup)
    damaged = {}
    for fault in ('missing', 'duplicate', 'late', 'foreign', 'flip'):
        total = Counter()
        for sample in data['rows']:
            total.update(replay(sample, setup, fault))
        damaged[fault] = total
    truth = load(x.OUT, OUT)
    check(truth['observations'] == OBS)
    table, causes = compare(data['rows'], truth['ledger'])
    return dict(observations=OBS, outcomes=OUT, sqlite=data['sqlite'], causes=causes,
                damaged=damaged, groups=table)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(x.c.verify_or_write(DEST, report(), sys.argv[1:] == ['--write']))
