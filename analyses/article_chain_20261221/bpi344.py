"""Passive prefix replay, BPI 2020. Prints counts only. No output files.

python -I -B bpi344.py [G:/.../lab02-bpi2020-129]
"""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import combinations, groupby
from pathlib import Path
from typing import NamedTuple
import gzip
import json
import sys
import xml.etree.ElementTree as ET


DEFAULT = Path('G:/dissertation/Lab02/archive-20261229/evidence/lab02-bpi2020-129')
PINS = {
    'PermitLog': '9e23befe5394c13caff4428c00a6cee08647b1749f270a78cd05d99f861c5a8b',
    'InternationalDeclarations': 'b527c8d06255f4312c6ce8f36f7f4110243d84fd6ca48583cd9b80896c601494',
    'PrepaidTravelCost': 'd2b0f458fe33b808d7134fd464c051364280e2a56c1ee2136419947f103f26f7',
    'DomesticDeclarations': '0bc3312acf0b9ee5ae6f4ebe9df204005ef11665d62f2d21dd04995161d7532b',
}
USE, DONE = 'Request Payment', 'Payment Handled'
DOC = {'InternationalDeclarations': 'Declaration', 'PrepaidTravelCost': 'Request For Payment'}
ISSUE = {v + ' SUBMITTED by EMPLOYEE': v for v in DOC.values()}
WEEK = timedelta(days=7)


def check(ok):
    if not ok:
        raise ValueError('inconsistent BPI archive or totals')


class Event(NamedTuple):
    t: datetime
    key: str
    op: str
    who: str
    role: str


def traces(folder, name):
    buf = (folder / (name + '.gz')).read_bytes()
    check(sha256(buf).hexdigest() == PINS[name])
    root = ET.fromstring(gzip.decompress(buf))
    for node in root.findall('{*}trace'):
        case = {x.get('key'): x.get('value') for x in node if x.get('key')}
        rows = []
        for element in node.findall('{*}event'):
            fields = {a.get('key'): a.get('value') for a in element}
            check(len(fields) == len(element) == 5)
            t = datetime.fromisoformat(fields['time:timestamp'])
            check(t.tzinfo is not None and not t.microsecond)
            rows.append(Event(t, fields['id'], fields['concept:name'],
                              fields['org:resource'], fields['org:role']))
        yield case, sorted(rows, key=lambda x: x.t)


class Estimate(NamedTuple):
    request: Event
    scope: str
    submission: Event | None
    approval_kind: str | None
    balance: int
    once: Event | None


def before(folder):
    # Assign all same-second requests before updating the state for that second.
    # No label, client document, current completion or case-level final fields.
    idx = {}
    seen = set()
    issued = {}
    for case, rows in traces(folder, 'PermitLog'):
        scope = case['id']
        check(scope and scope not in seen)
        seen.add(scope)
        last_sub = last_auth = None
        balance = 0
        unused = []
        for _, seq in groupby(rows, key=lambda e: e.t):
            group = list(seq)
            # Greedy single-use control. Simultaneous requests cannot
            # reserve or order each other, hence both see the same prefix.
            once = unused[-1] if unused and (len(unused) == 1 or unused[-2].t < unused[-1].t) else None
            for q in group:
                if q.op == USE:
                    check(q.who == 'SYSTEM' and q.key not in issued)
                    issued[q.key] = Estimate(q, scope, last_sub, last_auth, balance, once)
            if any(q.op == USE for q in group):
                if sum(q.op == USE for q in group) == 1 and once:
                    unused.pop()
                else:
                    unused.clear()
            sub, auth = [], []
            for e in group:
                check(e.key not in idx)
                idx[e.key] = scope, e
                balance += int(e.op == USE) - int(e.op == DONE)
                if e.who != 'STAFF MEMBER':
                    continue
                if e.op in ISSUE:
                    sub.append(e)
                for kind in DOC.values():
                    if e.op.startswith(kind + ' FINAL_APPROVED by '):
                        auth.append(kind)
            if sub:
                last_sub = sub[0] if len(sub) == 1 else None
                unused.extend(sub)
            if auth:
                last_auth = auth[0] if len(auth) == 1 else None
    return issued, idx


class Case(NamedTuple):
    prediction: Estimate
    kind: str
    submission: Event
    result: Event | None


def reference(folder, issued, idx):
    # Use the document grouping for verification only. It is not a second
    # independent holder. A completion is not inferred from its list position.
    refs = {}
    for name, kind in DOC.items():
        for case, rows in traces(folder, name):
            requests = [r for r in rows if r.op == USE]
            check(len(requests) <= 1)
            if not requests or requests[0].key not in issued:
                continue
            q, = requests
            p = issued[q.key]
            check(q.key not in refs and p.request == q and p.scope == case['Permit id'])
            sub = [v for v in rows if v.t <= q.t and v.op == kind + ' SUBMITTED by EMPLOYEE']
            check(sub and sub[-1].t < q.t and (len(sub) == 1 or sub[-2].t != sub[-1].t))
            latest = sub[-1]
            check(latest.who == 'STAFF MEMBER' and idx[latest.key] == (p.scope, latest))
            check(not any(latest.t <= e.t <= q.t and e.op.startswith(kind + ' REJECTED by ')
                          for e in rows))
            done = [e for e in rows if e.op == DONE]
            check(len(done) <= 1)
            result = None
            if done and done[0].t > q.t and idx.get(done[0].key) == (p.scope, done[0]):
                result = done[0]
            refs[q.key] = Case(p, kind, latest, result)
    check(refs.keys() == issued.keys())
    return refs.values()


def score(block, group):
    block['n'] += 1
    block['kind_from_submission'] += all(x.prediction.submission and
        ISSUE[x.prediction.submission.op] == x.kind for x in group)
    block['kind_from_approval'] += all(x.prediction.approval_kind == x.kind for x in group)
    block['exact_submission'] += all(x.prediction.submission == x.submission for x in group)
    block['kind_from_once'] += all(x.prediction.once and
        ISSUE[x.prediction.once.op] == x.kind for x in group)
    block['exact_once'] += all(x.prediction.once == x.submission for x in group)
    block['unanswered_once'] += any(x.prediction.once is None for x in group)
    block['confirmed'] += all(x.result for x in group)
    if len(group) == 2 and all(x.result for x in group):
        a, b = group
        block['both_submitted_before_first'] += b.submission.t < a.prediction.request.t
        block['same_earlier_submission'] += (
            a.prediction.submission is not None and
            a.prediction.submission == b.prediction.submission)
        block['same_result_second'] += a.result.t == b.result.t
        block['reversed_results'] += a.result.t > b.result.t
        block['later_request_before_result'] += b.prediction.request.t < a.result.t


def compare(cases):
    permits = defaultdict(list)
    singles, pairs = defaultdict(Counter), defaultdict(Counter)
    statuses = set()
    for x in cases:
        permits[x.prediction.scope].append(x)
        score(singles['all'], [x])
        score(singles[x.kind], [x])
        p = x.prediction
        score(singles['open' if p.balance > 0 else 'zero' if p.balance == 0 else 'negative'], [x])
        if x.result:
            statuses.add((x.result.who, x.result.role))
    for entries in permits.values():
        for a, b in combinations(sorted(entries, key=lambda x: x.prediction.request.t), 2):
            if a.kind == b.kind:
                continue
            u, v = a.prediction, b.prediction
            check(u.request.t < v.request.t and u.request[2:] == v.request[2:])
            score(pairs['all'], [a, b])
            score(pairs[a.kind + '_first'], [a, b])
            check(v.balance >= 0)
            score(pairs['open' if v.balance > 0 else 'zero'], [a, b])
            if a.result and b.result and v.request.t < a.result.t:
                # This is a retrospective subgroup, unavailable to the predictor.
                score(pairs['overlap_verified_afterwards'], [a, b])
    totals = dict(permits=len(permits), result_role_types=len(statuses),
                  mixed_permits=sum(len({x.kind for x in e}) == 2 for e in permits.values()))
    return dict(singles=singles, pairs=pairs, totals=totals)


def deadlines(folder):
    # Separate exploratory analysis. At request time, only the calendar
    # and a strictly previous approval are available. No final amounts.
    split = datetime(2018, 1, 1, tzinfo=timezone(timedelta(hours=1)))
    counts = Counter()
    training, test = [], []
    for _, rows in traces(folder, 'DomesticDeclarations'):
        requests = [r for r in rows if r.op == USE]
        outcomes = [r for r in rows if r.op == DONE]
        check(len(requests) <= 1 and len(outcomes) <= 1)
        if not requests:
            continue
        r, = requests
        counts['requests'] += 1
        check(r.who == 'SYSTEM')
        priors = [e.t for e in rows if e.t < r.t and e.who == 'STAFF MEMBER'
                  and e.op.startswith('Declaration FINAL_APPROVED by ')]
        status = (priors[-1].date() == r.t.date()) if priors else None
        features = ((), (r.t.weekday(),), (r.t.weekday(), status))
        if outcomes:
            check(outcomes[0].t > r.t)
            counts['over_7d'] += outcomes[0].t > r.t + WEEK
        else:
            counts['missing'] += 1
            check(r.t.year == 2017)
        if r.t.year == 2017:
            if r.t + WEEK < split:
                # Only test for a registration within the already closed window.
                # Absence here is not evidence that the actual payment failed.
                training.append((features, int(not any(e.t <= r.t + WEEK for e in outcomes))))
                counts['train_without_outcome'] += not outcomes
            else:
                counts['border'] += 1
        elif r.t.year == 2018:
            test.append((features, int(not any(e.t <= r.t + WEEK for e in outcomes))))
        else:
            check(r.t.year == 2019)
            counts['outside'] += 1
    counts.update(train=len(training), train_late=sum(y for _, y in training),
                  test=len(test), test_late=sum(y for _, y in test))
    models = {}
    for j, name in enumerate(('constant', 'weekday', 'weekday_and_prior')):
        groups, late = Counter(), Counter()
        for x, y in training:
            groups[x[j]] += 1
            late[x[j]] += y
        base = counts['train_late'] / counts['train']
        guesses = [(late[x[j]] + 20*base) / (groups[x[j]] + 20) for x, _ in test]
        errors = [(p-y)**2 for p, (_, y) in zip(guesses, test, strict=True)]
        models[name] = dict(mean=round(sum(guesses)/len(test), 6),
                            brier=round(sum(errors)/len(test), 6),
                            unseen=sum(x[j] not in groups for x, _ in test))
    return dict(counts=counts, models=models)


def main(folder):
    directory = folder.resolve(strict=True)
    check(directory.drive.upper() == 'G:')
    predictions, index = before(directory)
    linked = compare(reference(directory, predictions, index))
    return dict(sha256=PINS, linkage=linked, deadlines=deadlines(directory))


if __name__ == '__main__':
    check(len(sys.argv) <= 2)
    result = main(Path(sys.argv[1]) if len(sys.argv) == 2 else DEFAULT)
    print(json.dumps(result, indent=2, sort_keys=True))
