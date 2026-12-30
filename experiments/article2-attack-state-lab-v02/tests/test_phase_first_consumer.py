import itertools
import random
import unittest

import phase_first_consumer as m


def brute(pred, needs):
    found = set()
    for seq in itertools.permutations(range(len(pred))):
        seen = 0
        ready = set()
        for i in seq:
            if pred[i] & ~seen:
                break
            seen |= 1 << i
            if not ready:
                ready = {v.slot for v in needs if (seen & v.requires).bit_count() >= v.threshold}
        else:
            found |= ready
    return tuple(sorted(found))


class Tests(unittest.TestCase):
    def setUp(self):
        self.scope = m.Scope(7, 1, 2, 8, 3, 5, 6)
        self.view = m.View(self.scope, 0, 100, 300_000_000, True, (0, 1, 2),
                           (m.Need(211, 3, 2), m.Need(3, 5, 2)), True)

    def solve(self, view):
        return m.candidates(view, self.scope, 200)

    def test_strict_order(self):
        self.assertEqual(self.solve(self.view), (211,))
        self.assertEqual(self.solve(self.view._replace(before=(0, 4, 1))), (3,))

    def test_shared_last(self):
        self.assertEqual(self.solve(self.view._replace(before=(6, 0, 0))), (3, 211))
        self.assertEqual(self.solve(self.view._replace(before=(0, 1, 1))), (3, 211))

    def test_unordered_but_forced(self):
        needs = (m.Need(1, 3, 1), m.Need(2, 7, 3))
        self.assertEqual(self.solve(self.view._replace(before=(0, 0, 0), needs=needs)), (1,))

    def test_joint_competition(self):
        # Either one rival wins first. No individual rival forces the answer.
        three = (m.Need(1, 1, 1), m.Need(2, 2, 1), m.Need(3, 3, 2))
        self.assertEqual(self.solve(self.view._replace(before=(0, 0), needs=three)), (1, 2))
        for rival in three[:2]:
            self.assertIn(3, self.solve(self.view._replace(before=(0, 0), needs=(three[2], rival))))

    def test_effect_projection(self):
        self.assertEqual(m.projected((8, 2), {2: 5, 8: 5}), (5,))
        self.assertEqual(m.projected((8, 2), {2: 0, 8: 5}), (0, 5))
        for d in (None, {}, {2: True}, {True: 1}, {2: 5}):
            self.assertEqual(m.projected((1, 2), d), ())

    def test_scope_and_missing(self):
        for i in range(len(self.scope)):
            fields = list(self.scope)
            fields[i] += 1
            self.assertEqual(m.candidates(self.view, m.Scope(*fields), 250), ())
            fields[i] = True
            invalid = m.Scope(*fields)
            self.assertEqual(m.candidates(self.view._replace(scope=invalid), invalid, 250), ())
        for d in (dict(closed=1), dict(closed=False), dict(arrived=201), dict(expires=200),
                  dict(born=120), dict(arrived=-1), dict(scope=()), dict(born=False)):
            self.assertEqual(self.solve(self.view._replace(**d)), ())

    def test_limits(self):
        self.assertEqual(m.candidates(self.view, self.scope, m.LIMIT_NS), (211,))
        self.assertEqual(m.candidates(self.view, self.scope, m.LIMIT_NS+1), ())

    def test_bad_predecessors(self):
        for edges in ((), (1,), (2, 1), (4, 1, 2), (0, 0, 8), (0, 1, True), (0,) * 15, [0]):
            self.assertEqual(self.solve(self.view._replace(before=edges)), ())

    def test_bad_demands(self):
        for demands in ((m.Need(2, 3, 3),), (m.Need(2, 8, 1),), (m.Need(True, 2, 1),),
                        (m.Need(2, 1, 0),), (m.Need(1, 1, True),), self.view.needs*2,
                        (), (0,), None, tuple(m.Need(k+1, 1, 1) for k in range(9))):
            self.assertEqual(self.solve(self.view._replace(needs=demands)), ())

    def test_complete_order_oracle(self):
        rng = random.Random(343)
        for n in range(1, 7):
            for _ in range(40):
                shuffle = rng.sample(range(n), n)
                edges = [0]*n
                for j, k in enumerate(shuffle):
                    edges[k] = sum(1 << x for x in shuffle[:j] if rng.randrange(3) == 1)
                masks = [rng.randrange(1, 1 << n) for _ in range(4)]
                needs = tuple(m.Need(i+1, mask, rng.randint(1, mask.bit_count()))
                              for i, mask in enumerate(masks))
                view = self.view._replace(needs=needs, before=tuple(edges))
                self.assertEqual(self.solve(view), brute(edges, needs))
                self.assertEqual(self.solve(view), self.solve(view._replace(needs=needs[::-1])))

    def test_batch_and_issue_expiry(self):
        for flag in (1, False, None):
            self.assertEqual(self.solve(self.view._replace(serial=flag)), ())
        answer = self.solve(self.view)
        self.assertEqual(m.register(self.view, self.scope, answer, 500), answer)
        self.assertEqual(m.register(self.view, self.scope, answer, m.LIMIT_NS+1), ())
        self.assertEqual(m.register(self.view, self.scope._replace(version=8), answer, 500), ())

    def test_maximal_width(self):
        req = tuple(m.Need(i+1, 16383, 7) for i in range(7)) + (m.Need(8, 16383, 1),)
        v = self.view._replace(needs=req, before=(0,)*14)
        self.assertEqual(self.solve(v), (8,))
        req = tuple(m.Need(i+1, 16383, 14) for i in range(8))
        self.assertEqual(self.solve(v._replace(needs=req)), tuple(range(1, 9)))
