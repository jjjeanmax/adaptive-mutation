import unittest

from phase_request_graph402 import ALL, Parallel, Training, refine


def learn():
    t = Training()
    u = t.add(None, (0, 'G', 200), initial=True)
    v = t.add(u, (1, 'G', 200))
    t.add(v, (1, 'C', 200))
    t.add(u, (0, 'C', 200))
    w = t.add(None, (2, 'O', 200), initial=True)
    t.add(w, (3, 'C', 200))
    w = t.add(None, (2, 'O', 401), initial=True)
    t.add(w, (2, 'C', 401))
    return t


def step(s, op, left, right, lane=0):
    masks = s.issue(op)
    s.observe(left)
    s.returned(lane, right)
    return masks


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.t = learn()
        self.m = Parallel(self.t.freeze())

    def test_phase_memory(self):
        flat = Parallel(self.t.freeze(phase_memory=False))
        for s in (flat, self.m):
            self.assertEqual(step(s, 'G', 200, 200), (1, 1))
            self.assertEqual(step(s, 'G', 200, 200), (2, 1))
        self.assertEqual(flat.issue('C'), (3, ALL))
        self.assertEqual(self.m.issue('C'), (2, ALL))

    def test_only_on_previous(self):
        for a,b,expected in [(401,401,4),(None,401,4),(200,None,8),(None,None,12)]:
            s = Parallel(self.t.freeze())
            self.assertEqual(step(s, 'O', a, b), (4, 4))
            self.assertEqual(s.issue('C')[0], expected)

    def test_two_pending(self):
        s = self.m
        s.issue('O')
        s.observe(401)
        s.issue('G')
        s.observe(200)
        s.returned(0,200)
        self.assertEqual(s.issue('C'), (1,0))
        s.observe(200)
        s.returned(1,401)
        self.assertEqual(s.issue('C'), (0,4))

    def test_unresolved(self):
        self.m.issue('O')
        self.m.observe(200)
        self.m.issue('G')
        self.m.observe(200)
        self.m.returned(0,200)
        self.m.returned(1,200)
        self.assertEqual(self.m.issue('C'), (9,9))

    def test_switch_same_previous(self):
        step(self.m, 'G', 200, 200)
        self.assertEqual(self.m.issue('G', starts=(True,False)), (1,1))

    def test_gap_is_not_start(self):
        v = (0,'R',200)
        self.t.add(None,v)
        s = Parallel(self.t.freeze())
        self.assertEqual(step(s,'R',200,200), (ALL,ALL))
        self.assertEqual(s.recovered,1)
        self.assertEqual(s.issue('G'),(ALL,1))

    def test_bad_trace(self):
        s = self.m
        with self.assertRaises(ValueError):
            s.observe(200)
        with self.assertRaises(ValueError):
            s.issue('O', starts=(0,True))
        s.issue('G')
        with self.assertRaises(ValueError):
            s.issue('C')
        s.observe(200)
        with self.assertRaises(ValueError):
            s.returned(1,401)

    def test_safety(self):
        for i in range(1,64):
            for j in range(1,64):
                self.assertEqual(refine(i,j) & i, refine(i,j))
        for v in ((6,'G',200),(0,'G',None),(True,'G',200),(3,'?',200)):
            with self.assertRaises(ValueError):
                self.t.add(None,v)

    def test_minor_and_conflicting_edges_retained(self):
        for _ in range(20):
            self.t.add(None,(0,'G',200),initial=True)
        self.t.add(None,(1,'G',200),initial=True)
        self.assertEqual(Parallel(self.t.freeze()).issue('G'), (3,3))

    def test_limit(self):
        with self.assertRaises(ValueError):
            Parallel(self.t.freeze(),limit=1).issue('C')
