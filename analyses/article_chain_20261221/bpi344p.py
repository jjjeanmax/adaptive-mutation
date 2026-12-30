"""Passive two-stage BPI check. Run python -I -B bpi344p.py [G:/archive-directory]."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import combinations, groupby
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
PLAN = '9ed36a5b56070ff75dcd07e05a1632cc159550797d37dc957bb8668d31514cdc'
READER = '65c5ea9b700a2f5062598f30ec3e4abb3871c2558f0432a3d1aa6a3f9b7aecf5'


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate, source, or method')


def digest(name):
    return sha256((HERE / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


check(digest('BPI344P.md') == PLAN and digest('bpi344.py') == READER)
sys.path.insert(0, str(HERE))
import bpi344 as base

TYPES = tuple(base.DOC.values())
EMPTY = (None, None)
SPLIT = datetime(2018, 1, 1, tzinfo=timezone(timedelta(hours=1)))
ORDERS = ('FF', 'FL', 'LF', 'LL')
METHODS = ('last', 'once', 'approval', *ORDERS, 'agree')


def common(xs):
    items = set(xs)
    return items.pop() if len(items) == 1 else None


def consensus(xs):
    items = list(xs)
    kind = common(a for a, _ in items)
    return kind, common(p for _, p in items) if kind else None


class Queue:
    """Only time buckets have order. A unit here is a local submission slot."""
    def __init__(self, early):
        self.early = early
        self.groups = []

    def put(self, items):
        if items:
            self.groups.append([consensus(items), len(items)])

    def peek(self):
        return self.groups[0 if self.early else -1][0] if self.groups else EMPTY

    def take(self):
        if not self.groups:
            return EMPTY
        i = 0 if self.early else -1
        value, count = self.groups[i]
        if count == 1:
            self.groups.pop(i)
        else:
            self.groups[i][1] -= 1
        return value


class Model:
    def __init__(self, variant):
        self.pending = {kind: Queue(variant[0] == 'F') for kind in TYPES}
        self.ready = Queue(variant[1] == 'F')

    def advance(self, rejected, submitted, approvals, uses):
        ready = []
        for kind, q in self.pending.items():
            for _ in range(rejected[kind]):
                q.take()
            q.put(submitted[kind])
            for _ in range(approvals[kind]):
                _, slot = q.take()
                ready.append((kind, slot))
        self.ready.put(ready)
        for _ in range(uses):
            self.ready.take()


def replay(history):
    # Input per second: only frequencies of operation / staff categories.
    # No event identifiers or time gaps are provided. Slots start at 1.
    models = {k: Model(k) for k in ORDERS}
    latest = {k: EMPTY for k in TYPES}
    previous = None
    single = EMPTY
    unused = []
    waiting = 0
    for moment, calls in enumerate(history, 1):
        choices = {k: v.ready.peek() for k, v in models.items()}
        guesses = dict(last=single, once=unused[-1] if unused else EMPTY,
                       approval=latest.get(previous, (previous, None)),
                       agree=consensus(choices.values()), **choices)
        # A missing submission does not cancel the known type of the grant.
        if previous is not None:
            guesses['approval'] = (previous, guesses['approval'][1])
        yield waiting, guesses
        # The current second is consumed only after the answer was returned.
        uses = calls[base.USE]
        waiting += uses - calls[base.DONE]
        if uses == 1 and unused and unused[-1] != EMPTY:
            unused.pop()
        elif uses:
            unused.clear()
        rejected, accepted = Counter(), Counter()
        new = defaultdict(list)
        for code, n in calls.items():
            if code in base.ISSUE:
                kind = base.ISSUE[code]
                slot = moment if n == 1 else None
                new[kind].extend([(kind, slot)] * n)
                latest[kind] = kind, slot
            else:
                for kind in TYPES:
                    if code.startswith(kind + ' FINAL_APPROVED by '):
                        accepted[kind] += n
                    if code.startswith(kind + ' REJECTED by '):
                        rejected[kind] += n
        if accepted:
            previous = next(iter(accepted)) if sum(accepted.values()) == 1 else None
        total = sum(map(len, new.values()))
        if total:
            single = next(iter(new.values()))[0] if total == 1 else EMPTY
            unused.extend([single] * total)
        for model in models.values():
            model.advance(rejected, new, accepted, uses)


def predict(folder):
    issued, idx = base.before(folder)
    answers = {}
    slots = {}
    periods = {}
    for case, rows in base.traces(folder, 'PermitLog'):
        scope = case['id']
        periods[scope] = 'late' if rows[0].t >= SPLIT else 'early'
        blocks = [list(seq) for _, seq in groupby(rows, key=lambda x: x.t)]
        counts = (Counter(e.op for e in events if e.who == 'STAFF MEMBER'
                          or e.op in (base.USE, base.DONE)) for events in blocks)
        for i, (events, (waiting, predictions)) in enumerate(zip(blocks, replay(counts), strict=True), 1):
            for e in events:
                if e.op in base.ISSUE:
                    slots[e.key] = i
                if e.op != base.USE:
                    continue
                # Keys reappear only to validate and grade an already issued answer.
                old = issued[e.key]
                check(old.balance == waiting)
                for k, ref in [('last', old.submission), ('once', old.once)]:
                    gold = (base.ISSUE[ref.op], slots[ref.key]) if ref else EMPTY
                    check(gold == predictions[k])
                check(old.approval_kind == predictions['approval'][0])
                answers[e.key] = predictions
    check(issued.keys() == answers.keys())
    return issued, idx, slots, answers, periods


def grade(group, slots, answers, counts):
    counts['n'] += 1
    for axis, keys in [('kind', 1), ('slot', 2), ('pointer_only', 2)]:
        def outcome(method):
            ok = True
            for case in group:
                view = answers[case.prediction.request.key][method][:keys]
                target = (case.kind, slots[case.submission.key])[:keys]
                # The planned strict measure flags any explicit error. The extra
                # pointer-only measure treats a withheld pointer as unknown.
                if axis == 'pointer_only' and None in view:
                    ok = False
                    continue
                if any(v is not None and v != y for v, y in zip(view, target)):
                    return 1
                if None in view:
                    ok = False
            return 0 if ok else 2
        for method in METHODS:
            position = outcome(method)
            counts[axis][method][position] += 1
        for key in ORDERS:
            counts[axis]['once_to_' + key][outcome('once')][outcome(key)] += 1


def blank():
    def axis():
        matrices = {'once_to_' + k: [[0]*3 for _ in range(3)] for k in ORDERS}
        return dict(matrices, **{k: [0]*3 for k in METHODS})
    return dict(n=0, kind=axis(), slot=axis(), pointer_only=axis())


def evaluate(folder):
    issued, index, slots, answers, periods = predict(folder)
    by_permit = defaultdict(list)
    result = defaultdict(blank)
    def score(key, cases):
        grade(cases, slots, answers, result[key])
    for case in base.reference(folder, issued, index):
        p = case.prediction
        by_permit[p.scope].append(case)
        score('all', [case])
        score(periods[p.scope], [case])
        if p.balance > 0:
            score('outstanding', [case])
    for scope, cases in by_permit.items():
        for a, b in combinations(sorted(cases, key=lambda x: x.prediction.request.t), 2):
            if a.kind == b.kind:
                continue
            check(a.prediction.request.t < b.prediction.request.t)
            score('pairs', [a, b])
            score('pairs_' + periods[scope], [a, b])
            if b.prediction.balance > 0:
                score('pairs_outstanding', [a, b])
            if a.result and b.result and b.prediction.request.t < a.result.t:
                score('pairs_overlap', [a, b])
    for key, n, last, once in [('all', 7541, 7135, 7158), ('pairs', 1656, 1313, 1355),
                               ('outstanding', 313, 108, 158), ('pairs_outstanding', 106, 28, 27),
                               ('pairs_overlap', 34, 0, 6)]:
        group = result[key]
        check([group['n'], group['slot']['last'][0], group['slot']['once'][0]] == [n, last, once])
    for group in result.values():
        for axis in ['kind', 'slot', 'pointer_only']:
            check(all(sum(group[axis][k]) == group['n'] for k in METHODS))
    return dict(plan=PLAN, reader=READER, ordering=['right','wrong','abstain'], results=result)


def tests():
    claim, advance = TYPES
    sub = lambda k: k + ' SUBMITTED by EMPLOYEE'
    approved = lambda k: k + ' FINAL_APPROVED by SUPERVISOR'
    rejected = lambda k: k + ' REJECTED by EMPLOYEE'
    def last(*ops):
        return list(replay(Counter(seq) for seq in ops))[-1][1]
    history = [[sub(advance)], [sub(claim)], [approved(claim)], [approved(advance)]]
    x = last(*history, [base.USE])
    check(x['FF'] == (claim, 2) and x['FL'] == (advance, 1) and x['agree'] == EMPTY)
    check(x == last(*history, [base.USE, base.USE, sub(claim), approved(advance), base.DONE]))
    check(last(*history, [base.USE], [base.USE])['FF'] == (advance, 1))
    check(last([sub(claim), sub(claim)], [approved(claim)], [base.USE])['FF'] == (claim, None))
    check(last([sub(advance)], [rejected(advance)], [sub(advance)], [approved(advance)],
               [base.USE])['FF'] == (advance, 3))
    check(last([sub(claim), sub(advance)], [approved(claim), approved(advance)],
               [base.USE])['FF'] == EMPTY)
    check(last([approved(advance)], [base.USE])['FF'] == (advance, None))


if __name__ == '__main__':
    check(len(sys.argv) <= 2)
    root = (Path(sys.argv[1]) if len(sys.argv) == 2 else base.DEFAULT).resolve(strict=True)
    check(root.drive.upper() == 'G:')
    tests()
    print(json.dumps(evaluate(root), indent=2, sort_keys=True))
