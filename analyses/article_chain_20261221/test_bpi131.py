"""Only constructed events and aggregate counts. No private inputs."""
from datetime import datetime, timezone
from itertools import product
from pathlib import Path
import json
import unittest

import bpi131 as run
from bpi131_check import Enumerate, verify_cases
from check129 import Event as Other
from prepare129 import Event
from phase_obligation_projection import ProjectedObligations


def grant(at, ref, prefix='Declaration'):
    return Event(at, ref, prefix + ' FINAL_APPROVED by EMPLOYEE', 'STAFF MEMBER', 'EMPLOYEE')


def system(at, ref, activity=run.USE):
    return Event(at, ref, activity, 'SYSTEM', 'UNDEFINED')


class Cases(unittest.TestCase):
    def test_same_class_not_same_reference(self):
        p = ProjectedObligations('parent')
        p.settle('parent', 1, (('a', ('first',)), ('b', ('first',))), complete=True)
        a = p.settle('parent', 2, (), ('x',), complete=True)
        self.assertEqual((a.basis, a.unanimous), (None, 'first'))
        b = p.settle('parent', 3, (), ('y',), complete=True)
        self.assertEqual((b.basis, b.unanimous), (None, 'first'))
        self.assertIsNone(p.before('parent', 4).unanimous)

    def test_unknown_candidate_and_other_scope(self):
        p = ProjectedObligations('parent')
        p.settle('parent', 1, (('a', ('first',)), ('b', ())), complete=True)
        self.assertEqual(p.before('parent', 2).reason, 'unknown_class')
        self.assertIsNone(p.before('other', 2).unanimous)
        self.assertIsNone(p.settle('other', 2, (), ('x',), complete=True).unanimous)
        self.assertIsNone(p.before('parent', 3).unanimous)

    def test_no_hidden_backfill(self):
        rows = [grant(1, 'a'), system(2, 'x'), system(3, 'y', run.DONE)]
        later = rows + [grant(4, 'b', 'Request For Payment'), system(5, 'z')]
        self.assertEqual(list(run.infer('p', later, 'clean'))[:2],
                         list(run.infer('p', rows, 'clean')))
        for e, guess in run.infer('p', rows, 'reported'):
            self.assertIsNone(guess.closed.unanimous)
        rows = [grant(1, 'a'), grant(2, 'b', 'Request For Payment'), system(2, 'x')]
        guess = next(run.infer('p', rows, 'clean'))[1]
        self.assertEqual(guess.before.unanimous, 'claim')
        self.assertIsNone(guess.closed.unanimous)
        self.assertEqual(guess.latest, 'claim')

    def test_partial_group_malformed_and_repeated_ids(self):
        for bad in ((('b', ('',)),), [('b', ('claim',))], (('a', ('claim',)),)):
            p = ProjectedObligations('p')
            p.settle('p', 0, (('a', ('advance',)),), complete=True)
            p.settle('p', 1, bad, complete=True)
            self.assertIsNone(p.before('p', 2).unanimous)
        p = ProjectedObligations('p')
        p.settle('p', 0, (('a', ('advance',)),), complete=True)
        self.assertIsNone(p.settle('p', 1, (), ('b',), complete=False).unanimous)
        self.assertIsNone(p.before('p', 2).unanimous)

    def test_unanimity_matches_explicit_remaining_sets(self):
        # Exhaustive short sequences with one, two or no uses at one time.
        for states in product(range(5), repeat=5):
            p, q = ProjectedObligations('p'), Enumerate()
            for at, mode in enumerate(states):
                name = str(at)
                labels = ((), ('x',), ('y',))
                incoming = {name: labels[mode]} if mode < 3 else {}
                uses = () if incoming else tuple(name + str(i) for i in range(mode - 2))
                self.assertEqual(p.before('p', at).classes, q.classes())
                predicted = p.settle('p', at, tuple(incoming.items()), uses, complete=True)
                self.assertEqual((predicted.basis, predicted.classes),
                                 q.advance(incoming, len(uses), False))

    def test_two_stage_prefixes(self):
        for t1, t2, t3 in product(range(1, 5), repeat=3):
            rows = sorted([grant(1, 'a'), grant(t1, 'b', 'Request For Payment'),
                           system(2, 'x'), system(t2, 'y'),
                           system(3, 'm', run.DONE), system(t3, 'n', run.DONE)])
            other = [Other(e.ref, datetime.fromtimestamp(e.at, timezone.utc),
                           e.activity, e.source, e.role) for e in reversed(rows)]
            for mode in run.MODES:
                expected = {e.identifier: value for e, value in verify_cases(other, mode)}
                result = {e.ref: (g.latest, g.before.classes, g.closed.basis, g.closed.classes)
                          for e, g in run.infer('p', rows, mode)}
                self.assertEqual(result, expected)

    def test_aggregate_conservation(self):
        data = json.loads(Path(run.__file__).with_name('bpi131_result.json').read_bytes())
        self.assertFalse(data['incident_labels'])
        for key, counts in data['counts'].items():
            self.assertEqual(counts['n'], sum(counts.get(k, 0)
                             for k in ('correct', 'unknown', 'wrong')), key)
        h = data['detail']['handled']
        for k in run.RULES:
            self.assertEqual(h['request_strictly_earlier'],
                             sum(n for name, n in data['paired'].items() if name.startswith(k + '/')))
        self.assertEqual(h['request_strictly_earlier'] + h['request_later']
                         + h['no_reference_request'], h['n'])


if __name__ == '__main__':
    unittest.main()
