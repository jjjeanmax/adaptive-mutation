"""Cross-check per-event answers by enumerating sets of unused IDs.

Use a separate streaming XES reader. Do not rank same-second requests.
Individual predictions and identifiers never leave this process.
"""
from collections import Counter
from itertools import combinations, groupby
from pathlib import Path
import sys

from check129 import DOCUMENTS, REQUEST, check, final, read_traces, second
import bpi131

HANDLED = 'Payment Handled'


class Enumerate:
    def __init__(self):
        self.possible = {frozenset()}
        self.values = {}

    def classes(self):
        keys = set().union(*self.possible)
        if not all(self.values[k] for k in keys):
            return ()
        return tuple(sorted({v for k in keys for v in self.values[k]}))

    def advance(self, incoming, n, gap):
        if gap or (incoming and n):
            self.possible.clear()
        if incoming:
            self.possible = {s.union(incoming) for s in self.possible}
            self.values.update(incoming)
        if not n:
            return None, ()
        keys = set().union(*self.possible)
        attrs = self.classes()
        self.possible = {s.difference(chosen) for s in self.possible
                         for chosen in combinations(s, n)}
        if not self.possible:
            return None, ()
        return next(iter(keys)) if len(keys) == 1 else None, attrs


def verify_cases(events, mode):
    first, second_step = Enumerate(), Enumerate()
    grant_history = []
    request_history = []
    taken = False
    for _, batch in groupby(sorted(events, key=second), key=second):
        rows = list(batch)
        grants = {e.identifier: ('claim' if kind == 'Declaration' else 'advance',)
                  for kind in DOCUMENTS.values() for e in rows if final(e, kind)}
        gap = bool(grants) and mode != 'clean' and not taken
        if gap:
            del grants[min(grants)]
            taken = True
        req = [e for e in rows if e.activity == REQUEST]
        done = [e for e in rows if e.activity == HANDLED]
        prior_a = first.classes()
        prior_b = second_step.classes()
        a, aset = first.advance(grants, len(req), gap and mode == 'reported')
        b, bset = second_step.advance({r.identifier: aset for r in req}, len(done), False)
        last_grant = grant_history[-1] if grant_history else None
        last_request = request_history[-1] if request_history else None
        for e in req:
            yield e, (last_grant, prior_a, a, aset)
        for e in done:
            yield e, (last_request, prior_b, b, bset)
        if grants:
            grant_history.append(next(iter(grants.values()))[0] if len(grants) == 1 else None)
        if req:
            request_history.append(last_grant if len(req) == 1 else None)


def run(folder):
    expected = bpi131.predict(folder)
    seen = set()
    for scope, rows in read_traces(folder / 'PermitLog.gz', 'id'):
        for mode in ('clean', 'lost', 'reported'):
            for e, independent in verify_cases(rows, mode):
                ref = e.identifier
                check((ref, mode) not in seen, 'reused event')
                seen.add((ref, mode))
                own, _, pred = expected[ref]
                g = pred[mode]
                check(own == scope and independent ==
                      (g.latest, g.before.classes, g.closed.basis, g.closed.classes),
                      'enumeration disagreement')
    check(len(seen) == 3 * len(expected), 'unverified decisions')
    verified = set()
    pairs = Counter()
    for name in DOCUMENTS:
        target = 'claim' if name == 'InternationalDeclarations' else 'advance'
        for scope, rows in read_traces(folder / (name + '.gz'), 'Permit id'):
            seq = {}
            for e in rows:
                if e.activity not in (REQUEST, HANDLED) or e.identifier not in expected:
                    continue
                own, original, pred = expected[e.identifier]
                check(own == scope and original.activity == e.activity and
                      original.at == int(e.instant.timestamp()), 'projection mismatch')
                check(e.identifier not in verified and e.activity not in seq, 'duplicate')
                verified.add(e.identifier)
                guess = pred['clean']
                check(guess.closed.unanimous in (None, target), 'class mismatch')
                seq[e.activity] = e, guess
            if (REQUEST in seq and HANDLED in seq and
                    second(seq[REQUEST][0]) < second(seq[HANDLED][0])):
                a, b = seq[REQUEST][1], seq[HANDLED][1]
                for k, x, y in (('latest', a.latest, b.latest),
                                ('before', a.before.unanimous, b.before.unanimous),
                                ('closed', a.closed.unanimous, b.closed.unanimous)):
                    flag = lambda v: 'unknown' if v is None else 'correct' if v == target else 'wrong'
                    pairs[k + '/' + flag(x) + '/' + flag(y)] += 1
                if a.closed.unanimous == b.closed.unanimous == target:
                    check(b.closed.basis in (None, seq[REQUEST][0].identifier),
                          'incorrect request')
                    pairs['both_correct_and_linked' if b.closed.basis
                          else 'both_correct_without_link'] += 1
    check(verified == set(expected), 'incomplete comparison')
    check(dict(pairs) == dict(bpi131.report(folder)['paired']), 'paired mismatch')
    return len(verified), len(seen)


if __name__ == '__main__':
    print(run(Path(sys.argv[1])))
