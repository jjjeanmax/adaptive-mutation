"""Only synthetic local messages. A passive forecast cannot authorize a change."""
import unittest
from .task_preference import ALL, RULES, estimate


class Preference(unittest.TestCase):
    def setUp(self):
        k = ['g', 'h', 'i', 'j', 'e', 'l', 'm']
        self.original = dict(attempt=k, slot='sa', version=2)
        self.preview = dict(attempt=k, at=10, version=2, base=1, bits=[True, True, False, False],
                            page=['e', 'from_a_to_b'])
        self.p = dict(attempt=k, destination='a', accounts=list('abc'), eligible=list('ab'),
                      mapping=[['sa', 'a'], ['sb', 'b'], ['sc', 'c']], route=list('ac'),
                      budget=list('ab'), request=self.original.copy(), received=5)

    def get(self, *, end=10, exercise=True):
        out = estimate(self.p, self.original, self.preview, 8, end, exercise=exercise)
        self.assertEqual(set(out), set(RULES))
        self.assertTrue(all(v['automatic_defender_action_authorized'] is False for v in out.values()))
        return {r: v['phases'] for r, v in out.items()}

    def test_outside(self):
        self.assertTrue(all(v == list(ALL) for v in self.get(exercise=False).values()))

    def test_all_phases(self):
        self.assertEqual(self.get()['three'], ['q0'])
        self.p['destination'] = 'c'
        for i, mask in enumerate(('0100', '0001', '1100', '0000', '0011'), 1):
            self.preview.update(bits=[x == '1' for x in mask], base=1 if i < 4 else 'from_a_to_b')
            self.assertTrue(all(v == ['q' + str(i)] for v in self.get().values()))

    def test_missing_is_not_hostile(self):
        self.p['request'] = None
        self.original = None
        for r in ('boundary', 'delivered', 'initial', 'three', 'joint', 'initial_paper'):
            self.assertEqual(self.get()[r], ['q0', 'q3'])

    def test_foreign_or_stale(self):
        for change in (dict(attempt=['other']), dict(version=1), dict(slot='sc'), dict(version=2.0)):
            self.p['request'] = dict(self.original, **change)
            self.assertEqual(self.get()['joint'], ['q0', 'q3'])
            self.assertEqual(self.get()['initial'], ['q0'])

    def test_reassignment(self):
        self.p['request']['slot'] = 'sb'
        self.assertEqual(self.get()['three'], ['q0', 'q3'])
        self.assertEqual(self.get()['delivered'], ['q3'])
        self.assertEqual(self.get()['initial_paper'], ['q0'])

    def test_no_future_or_expired(self):
        for t in (9, 250000008):
            self.assertTrue(all(v == list(ALL) for v in self.get(end=t).values()))

    def test_malformed_preview(self):
        for change in (dict(bits=[1, 1, 0, 0]), dict(attempt=[]), dict(base='unrelated'),
                       dict(page=['z', 'from_a_to_b']), dict(at=7), dict(version=2.0)):
            saved = self.preview
            self.preview = dict(saved, **change)
            self.assertTrue(all(v == list(ALL) for v in self.get().values()))
            self.preview = saved

    def test_relabelling_and_order(self):
        before = self.get()
        self.p['mapping'].reverse()
        self.p['accounts'].reverse()
        self.p['eligible'].reverse()
        self.assertEqual(before, self.get())
        self.p['mapping'][0][0] = 'sa'
        self.assertTrue(all(v == list(ALL) for v in self.get().values()))
