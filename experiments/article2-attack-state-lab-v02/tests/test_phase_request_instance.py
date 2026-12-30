from unittest import TestCase
from itertools import product
from phase_request_instance import Observer, Registry, Request, Verdict, UNKNOWN, reconcile, select, m
from phase_request_paths import Paths


class Table:
    @staticmethod
    def _lookup(group, history):
        return 1 << (sum((j+1)*v for j,v in enumerate(history)) % 6)


class TestInstance(TestCase):
    def test_only_add(self):
        for d, u, x in product(range(1, 64), (1, 2, 3, 5, 63), range(1, 64)):
            b, a, r = reconcile((d, 63, u, x, 63))
            self.assertEqual((b, a & b, a & r), (x, x, a))
            self.assertEqual(r ^ x, 2 if x == 1 and d & 2 else 0)
            self.assertEqual(a ^ x, (r ^ x) & u)

    def test_delayed(self):
        for one, two in product((True, False), repeat=2):
            a = Observer(Table())
            b = Paths(Table())
            for j, k in enumerate((one, two)):
                self.assertEqual(a.issue(j, 'GET', 'C', line=j if k else None),
                                 select(b.issue(j, 'GET', 'C'), j if k else None))
                self.assertTrue(a.finish(200, confirmed=j))
                self.assertTrue(b.finish(200))
            self.assertEqual(sum(len(x[0]) for x in a.states.values()), 1)
            self.assertTrue(a.returned(2,1,200))
            self.assertTrue(a.returned(3,0,200))
            self.assertEqual(len(a.states[0,0][0]), 1)
            self.assertEqual(len(a.states[0,0][1]), 1)

    def test_binding_matches_separate_streams(self):
        for st in product((None, 401, 200), repeat=2):
            ob = Observer(Table())
            streams = [m.Stream(Table()), m.Stream(Table())]
            for i, op in enumerate("GODCHJR"):
                for lane in (1, 0):
                    method = 'POST' if op in 'OHJ' else 'GET'
                    call = op if i % 2 else None
                    x = streams[lane].issue(method, call)
                    got = ob.issue(i*5+1-lane, method, call, line=lane)
                    self.assertEqual(got, Verdict(x, x, x))
                    self.assertTrue(ob.finish(st[lane]))
                    streams[lane].finish(st[lane])
                for lane in (0,1):
                    self.assertTrue(ob.returned(i*5+2+lane, lane, st[lane] or 200))

    def test_unavailable_can_be_resolved_later(self):
        ob = Observer(Table())
        ob.issue(0, 'GET', 'G')
        self.assertTrue(ob.finish(200))
        self.assertEqual(len(ob.states), 2)
        ob.issue(1, 'GET', 'D', line=0)
        self.assertTrue(ob.finish(401))
        self.assertEqual(list(ob.states), [(401,200)])
        self.assertTrue(ob.returned(2, 0, 401))
        self.assertTrue(ob.returned(3, 1, 200))

    def test_fail_closed(self):
        for x in (False, 3, -1, 1.0, 'a'):
            ob = Observer(Table())
            self.assertEqual(ob.issue(1,'GET','C',line=x), UNKNOWN)
            self.assertFalse(ob.finish(200))
        for x in (True, 1, -1):
            ob = Observer(Table())
            ob.issue(1,'GET','C',line=0)
            self.assertFalse(ob.finish(200,confirmed=x))
            self.assertEqual(ob.issue(2,'GET','C'), UNKNOWN)
        ob = Observer(Table())
        ob.issue(0,'GET','D',line=0)
        ob.finish(200)
        self.assertEqual(ob.issue(1,'GET','D',line=0),UNKNOWN)
        self.assertFalse(ob.finish(401))
        self.assertEqual(ob.reason,'busy')

    def test_interchange_and_replay(self):
        a,b = object(),object()
        r = Request('GET','C',1,b'123')
        for change in (r._replace(revision=2), r._replace(revision=True),
                       r._replace(payload=b'124'), r._replace(op='G'),
                       r._replace(payload=bytearray(b'123')), None):
            reg = Registry()
            t = reg.prepare(a,1,r)
            self.assertIsNone(reg.consume(a,t,change))
            self.assertIsNone(reg.consume(a,t,r))
        t = reg.prepare(a,0,r)
        u = reg.prepare(b,1,r)
        self.assertIsNone(reg.consume(b,t,r))
        self.assertEqual(reg.consume(b,u,r),1)
        self.assertIsNone(reg.consume(b,u,r))
        v = reg.prepare(a,0,r)
        self.assertIsNone(reg.consume(a,t,r))
        self.assertEqual(reg.consume(a,v,r),0)

    def test_reservations(self):
        a,b = object(),object()
        r = Request('GET','C',1,b'123')
        reg = Registry()
        t = reg.prepare(a,0,r)
        for channel,line in ((a,1),(b,0),(None,1),(b,True)):
            with self.assertRaises(ValueError):
                reg.prepare(channel,line,r)
        reg.cancel(t)
        self.assertIsNone(reg.consume(a,t,r))
        self.assertEqual(reg.consume(b,reg.prepare(b,0,r),r),0)
