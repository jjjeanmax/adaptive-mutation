import unittest
from itertools import product

from phase_joint_paths406 import Kernel, m
from phase_line_completion413 import Completion, Profile, forecast


class Echo:
    initial = frozenset({(0, 0, ())})

    @staticmethod
    def predict(states, col):
        return 2 if next(iter(states))[2] else 1, states

    @staticmethod
    def normalize(col, status):
        return status

    @staticmethod
    def advance(states, col, status):
        return frozenset({(0, 0, (m.OPS[col], status))})


def machine(timed=True, slack=0, **kwargs):
    return Completion(Kernel(Echo, ()), timed=timed, slack_ns=slack, **kwargs)


def pair(u, w, v, z, lane, slack=0):
    stream = machine(slack=slack)
    stream.issue_at(12, 'GET', 'G')
    stream.observe(200, occurred=11, elapsed=u)
    stream.issue_at(15, 'GET', 'C')
    stream.observe(200, occurred=15, elapsed=w)
    stream.returned(20, lane, 200, elapsed=v)
    stream.returned(24, 1-lane, 200, elapsed=z)
    return stream


class TestCompletion(unittest.TestCase):
    def test_exact_backoff(self):
        p = Profile()
        self.assertEqual(p.predictive(0), (1, 8))
        for _ in range(3):
            p.finish({(0, 200)})
        self.assertEqual(p.predictive(0), (77, 84))
        self.assertEqual(p.predictive(1), (1, 84))
        p.finish({(1, None), (0, 200)})
        self.assertEqual(p.past, ())
        self.assertEqual(p.predictive(0), (7, 14))

    def test_ambiguity_of_status(self):
        p = Profile()
        p.finish({(0, 200), (0, 401)})
        self.assertEqual(p.past, ((0, None),))
        p.finish({(1, 401), (1, 409)})
        self.assertIs(p.past[0][1], False)

    def test_threshold_guard_and_line_symmetry(self):
        for a,b in product((1, 2, 8), repeat=2):
            x = forecast((a,b), (a,b), (19,20), (1,20))
            self.assertEqual(x.local, (a,b))
            y = forecast((a,b), (a,b), (20,21), (1,21))
            z = forecast((b,a), (b,a), (1,21), (20,21))
            self.assertEqual(y.local, (a,0))
            self.assertEqual(y.guarded, (a,b) if a == 1 else (a,0))
            for field in ('joint','local','guarded'):
                self.assertEqual(getattr(y,field), getattr(z,field)[::-1])
            self.assertAlmostEqual(y.probability0, 1-z.probability0)
        self.assertEqual(forecast((0,2), (1,2), (1,1), (1,40)).local, (0,2))

    def test_interval_existence(self):
        # Exhaustive witness x = client start, y = service start, integer ticks.
        def possible(t, v, h, r, u):
            return any(x <= y and y+u <= h <= r <= x+v <= t
                       for x in range(t+1) for y in range(h+1))
        for u,w,v,z in product((1,6,9), (3,7,10), (2,7,10), (3,8,15)):
            ok = set()
            if possible(20,v,11,12,u) and possible(24,z,15,15,w):
                ok.add('G')
            if possible(20,v,15,15,w) and possible(24,z,11,12,u):
                ok.add('C')
            if not ok:
                with self.assertRaises(ValueError):
                    pair(u,w,v,z,0)
                continue
            for lane in (0,1):
                stream = pair(u,w,v,z,lane)
                self.assertEqual({next(iter(p[lane]))[2][0] for p,b in stream.paths}, ok)
                result = stream.issue_at(25, 'GET', 'D')
                self.assertEqual(result.support, (2,2))
                self.assertEqual(stream.unresolved, 2 if len(ok)>1 else int(u+1<=v and w<=v))

    def test_waiting_records_cannot_merge_on_type_and_status(self):
        stream = machine()
        for stamp,duration in ((10,8),(12,2)):
            stream.issue_at(stamp,'GET','C')
            stream.observe(200,occurred=stamp,elapsed=duration)
        self.assertEqual(len(stream.paths), 2)
        stream.returned(14,1,200,elapsed=3)
        self.assertEqual(len(stream.paths), 1)
        self.assertEqual(next(iter(stream.paths))[1][0][-1], 8)
        self.assertEqual(stream.issue_at(15,'GET','G').support, (0,2))

    def test_delayed_client_log(self):
        stream = machine()
        stream.issue_at(20,'GET','G')
        stream.observe(200,occurred=20,elapsed=2)
        stream.returned(300,0,200,elapsed=3)
        self.assertEqual(stream.issue_at(301,'GET','D').support,(2,1))
        stream.observe(None,occurred=301,elapsed=2)
        self.assertEqual(stream.issue_at(302,'GET','C').support,(2,0))

    def test_slack_and_hidden_code(self):
        for slack,n in ((0,1),(1,2)):
            s = pair(2,4,3,7,1,slack)
            self.assertEqual(len(s.paths), n)
        s = machine(False)
        s.issue_at(3,'GET','C')
        s.observe(None)
        s.returned(4,1,None)
        self.assertIsNone(s.profiles[1].past[0][1])

    def test_only_agreed_operations(self):
        s = pair(1,1,4,5,0)
        self.assertEqual(s.unresolved, 2)
        self.assertEqual(s.profiles[0].totals[()], 0)
        s = pair(1,8,4,9,0)
        self.assertEqual(s.unresolved, 0)
        self.assertEqual(s.profiles[0].totals[()], 1)

    def test_reject_inconsistent(self):
        for bad in (0, False, 600, '200'):
            s = machine(False)
            s.issue_at(1,'GET','G')
            with self.assertRaises(ValueError):
                s.observe(bad)
        for h,u in ((-1,0),(2,0),(0,1),(0,False),(0,None)):
            s = machine()
            s.issue_at(1,'GET','G')
            with self.assertRaises(ValueError):
                s.observe(200,occurred=h,elapsed=u)
        s = machine()
        s.issue_at(1,'GET','G')
        s.observe(200,occurred=1,elapsed=1)
        with self.assertRaises(ValueError):
            s.returned(2,0,200,elapsed=3)

    def test_serial_order_and_limit(self):
        s = machine(limit=1)
        s.issue_at(1,'GET','C')
        with self.assertRaises(ValueError):
            s.observe(200,occurred=1,elapsed=1)
        s = machine(False)
        s.issue_at(7,'GET','C')
        with self.assertRaises(ValueError):
            s.returned(8,0,200)
        s.observe(200)
        with self.assertRaises(ValueError):
            s.returned(7,0,200)
