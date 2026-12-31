from itertools import product
import unittest

from phase_group_open421 import Opening, answers


def replay(stream, bad_index=None, bad_rank=None):
    observer = Opening()
    issued = []
    for symbol in stream:
        if symbol == '(':
            observer.pause()
        elif symbol == ')':
            observer.resume()
        elif symbol == '!':
            observer.revoke()
        else:
            i = len(issued)
            hit = observer.issue(bad_rank if i == bad_index else i, symbol)
            if type(hit) is not bool:
                raise AssertionError('issue must return bool')
            issued.append(hit)
    return issued


class TestOpening(unittest.TestCase):
    def test_exact_minimum_with_all_read_types_and_optional_registry_calls(self):
        for a, b, c in product('DCX', repeat=3):
            for lead, first, second in product(('', '()'), ('', 'G'), ('', 'G')):
                s = lead+'G'+a+first+'()'+b+second+'()'+c+'G()O'
                observed = replay(s)
                self.assertEqual(observed, [False]*(len(observed)-1)+[True], s)

    def test_longer_prefix_and_consumed_first_opening(self):
        s = 'GD()XG()CG()D()XG()OO()GD()D()DG()O'
        self.assertEqual([i for i, ok in enumerate(replay(s)) if ok], [9])
        self.assertFalse(any(replay('GD()D()DG()D()O')))
        self.assertFalse(any(replay('GD()D()DG()DGO')))

    def test_full_start_and_group_boundaries(self):
        for stream in (
                'D()C()XG()O', 'G()D()C()XG()O', 'GGD()C()XG()O',
                'GD()CG()O', 'GD()C()X()O', 'GD()C()XGO', 'GD()C()X()GO',
                'GD()C()GXG()O', 'GD()DC()XG()O', 'GD()CGG()XG()O',
                '()()GD()C()XG()O', 'GD()()C()XG()O', 'GD((()C()XG()O',
                'GD(C)()XG()O', 'GD)C()XG()O', 'GD()C()XG(O', 'GD()C()XG())O',
                'O', 'GO', 'GD()C()XG()!O'):
            # A second valid suffix must not resurrect a revoked job.
            with self.subTest(stream=stream):
                self.assertFalse(any(replay(stream+'()GD()C()XG()O')))

    def test_revocation_and_incompatible_calls_at_each_boundary(self):
        good = '()GD()C()XG()O'
        for j in range(len(good)):
            for bad in ('!', 'H', 'J', 'R', '?', None, 'DC', 0):
                stream = [*good[:j], bad, *good[j:]]
                self.assertFalse(any(replay(stream)), (j, bad))

    def test_discontinuous_ranks_never_restart(self):
        good = 'GD()C()XG()O'
        for i in range(len(replay(good))):
            for bad in (i+1, i-1, float(i), True, None):
                self.assertFalse(any(replay(good, i, bad)), (i, bad))

    def test_masks_and_routine_twin(self):
        for base in range(1, 64):
            self.assertEqual(answers(base, False), (base,)*3)
            expected = base if base & 4 else base | 5
            self.assertEqual(answers(base, True), (base, expected, 4))
        same = 'GD()C()XG()O'
        routine = answers(1, replay(same)[-1])
        incident = answers(1, replay(same)[-1])
        self.assertEqual(routine, incident)
        self.assertEqual(routine, (1, 5, 4))
        self.assertFalse(routine[2] & 1)
        self.assertTrue(incident[2] & 4)

    def test_invalid_masks(self):
        for args in ((0, False), (64, True), (-1, False), (True, True), (1, 1)):
            with self.assertRaises(ValueError):
                answers(*args)
