import unittest

import phase_party_binding as m


class BindingTest(unittest.TestCase):
    def setUp(self):
        self.key = (7, 6, 5, 4, 3, 2, 1)
        self.s = m.Snapshot(self.key, (1, 2, 3), *(
            m.Witness(role, n, True, m.info.Observation(
                self.key, 10, 20, 100, ((0, 7), (0, 9))))
            for n, role in enumerate(m.ROLES, 1)))

    def route(self, data, complete=True):
        return self.s._replace(routing=self.s.routing._replace(
            observation=self.s.routing.observation._replace(data=data),
            complete=complete))

    def test_exact_and_default(self):
        self.assertEqual(m.assess(self.s, 0, 30, 40),
                         m.Report(m.WITHIN, m.WITHIN, 63, 100))
        self.assertEqual(m.assess(self.s, 0, 30, 40, teaching=True).compatible, 1)
        self.assertEqual(m.assess(self.route(((0, 9),)), 0, 30, 40).owner, m.WITHIN)

    def test_swaps_preserve_both_projections(self):
        owner = self.s.owner
        other = owner._replace(observation=owner.observation._replace(
            data=((2, 7), (0, 9))))
        s = self.s._replace(owner=other)
        self.assertEqual(m.assess(s, 0, 30, 40, teaching=True), m.Report(1, 2, 8, 100))
        self.assertEqual(m.assess(s, 0, 30, 40).compatible, 63)
        self.assertEqual(m.assess(self.route(((2, 7),)), 2, 30, 40,
                                  teaching=True).compatible, 32)
        self.assertEqual(m.assess(self.route(((0, 8), (0, 9))), 0, 30, 40).owner, 2)

    def test_incomplete(self):
        self.assertEqual(m.assess(self.route(((0, 7),), False), 0, 30, 40).owner, 3)
        self.assertEqual(m.assess(self.route(((0, 8),), False), 0, 30, 40).owner, 2)
        s = self.s._replace(owner=self.s.owner._replace(complete=False))
        self.assertEqual(m.assess(s, 0, 30, 40, teaching=True), m.Report(1, 3, 63, 100))

    def test_malformed_inputs(self):
        for data in [(), ((0, True),), ((1, 7),), ((0, 7), (0, 7)), [[0, 2]],
                     ((0, 0),), ((0, -1),), (None,)]:
            self.assertIs(m.assess(self.route(data), 0, 30, 40), m.EMPTY)
        for field in [None, False, -1, 5]:
            self.assertIs(m.assess(self.s, field, 30, 40), m.EMPTY)
        for d in [None, self.s.owner, self.s.instruction._replace(revision=True)]:
            self.assertIs(m.assess(self.s._replace(instruction=d), 0, 30, 40), m.EMPTY)

    def test_boundaries(self):
        for i in range(7):
            key = list(self.key)
            key[i] += 1
            self.assertIs(m.assess(self.s._replace(key=tuple(key)), 0, 30, 40), m.EMPTY)
        for cut in (10, 20, 100, 101):
            self.assertIs(m.assess(self.s, 0, 1, cut), m.EMPTY)
        for rev in ((True, 2, 3), (2, 2, 3), (1, 3, 3), (1, 2, 4)):
            self.assertIs(m.assess(self.s._replace(revisions=rev), 0, 30, 40), m.EMPTY)

    def test_use(self):
        a = m.assess(self.s, 0, 30, 40)
        def use(s, now=70, ans=a):
            return m.at_use(ans, self.s, s, 0, 30, 40, 50, 60, now)
        self.assertEqual(use(self.s), a)
        for now in (60, 100, 120):
            self.assertIs(use(self.s, now), m.EMPTY)
        self.assertIs(use(self.s, ans=a._replace(compatible=1)), m.EMPTY)
        self.assertIs(use(self.s._replace(revisions=(1, 8, 3),
                                         owner=self.s.owner._replace(revision=8))), m.EMPTY)
        self.assertIs(use(self.route(((0, 7),))), m.EMPTY)

    def test_numeric_fields(self):
        def obs(data):
            return self.s.routing.observation._replace(data=data)
        route = self.s.routing._replace(observation=obs((7, 9)))
        raw = self.s._replace(routing=route)
        rows = obs(((8, 4, 5, 4, 4), (5, 4, 8, 4, 4)))
        spec = m.bind_numeric(raw, rows, obs((4, -1, -12)), 30, 40)
        self.assertEqual(spec, (self.s, 0))
        swap = m.bind_numeric(raw, rows, obs((-1, 4, -12)), 30, 40)
        self.assertEqual(swap[1], 2)
        self.assertEqual(m.assess(*swap, 30, 40).owner, m.OVER)
        for coeff in ((1, 0, 0), (0, 0, 0), None):
            self.assertIsNone(m.bind_numeric(raw, rows, obs(coeff), 30, 40))
        self.assertIsNone(m.bind_numeric(raw, rows._replace(end=39),
                                         obs((4, -1, -12)), 30, 40))
