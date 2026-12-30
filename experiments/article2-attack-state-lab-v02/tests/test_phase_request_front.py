import random
import unittest

import phase_request_front as f
from phase_request_prepared_version import Key, Row, Receiver


class FrontTests(unittest.TestCase):
    def training(self):
        r = random.Random(351)
        return [[(r.choice('GCOH'), r.choice((200,401,404)), r.randrange(6))
                 for _ in range(35)] for _ in range(17)]

    def compare(self, limit):
        a = self.training()
        m = f.Front(a*7, a[::-1]*3, limit=limit)
        r = random.Random(114)
        b = f.Boundary(a*7, a[::-1]*3)
        stream = m.stream()
        slow = b.stream()
        for i in range(166):
            op = r.choice('GDOJCRHX')
            method = 'POST' if op in 'OHJ' else 'GET'
            visible = op if i%7 else None
            code = r.choice((200,201,404,None))
            refined = f.m.choices(method, op) if i%3==0 else None
            row = stream.prepare()
            self.assertEqual(row,tuple(b.guard.lookup(g,slow._history) for g in f._KEYS))
            self.assertEqual(stream.issue(method,visible),slow.issue(method,visible))
            stream.finish(code,confirmed=refined)
            slow.finish(code,confirmed=refined)
        return stream.slow

    def test_partial(self):
        self.compare(512)

    def test_record(self):
        f1 = f.Front(self.training()*12,[])
        x,y = f1.stream(), f1.stream()
        for op,code in [('G',None),(None,401),('C',200),('X',404)]*12:
            self.assertEqual(x.prepare(),y.prepare())
            x.issue('GET',op)
            x.finish(code)
            y.record('GET',op,code)
        with self.assertRaises(ValueError):
            y.record('GET','O',200)
        with self.assertRaises(ValueError):
            y.record('POST','H',-1)
        self.assertEqual(x.prepare(),y.prepare())

    def test_limit_zero(self):
        self.assertGreater(self.compare(0),0)

    def test_rare(self):
        a = [[('R',200,1),('C',200,3)]]*65 + [[('G',200,2),('C',200,0)]]*2
        s = f.Front(a,[]).stream()
        s.issue('GET','G')
        s.finish(200)
        self.assertEqual(s.issue('GET','C'),(8,9))

    def test_partial_confirmation_outside_table(self):
        a = self.training()*15
        s,b = f.Front(a,[]).stream(), f.Boundary(a,[]).stream()
        for stream in (s,b):
            stream.issue('GET',None)
            stream.finish(None,confirmed=3)
        self.assertEqual(s.issue('POST','H'), b.issue('POST','H'))

    def test_state(self):
        s = f.Front([],[]).stream()
        self.assertEqual(s.issue('GET','X'),(63,63))
        with self.assertRaises(ValueError):
            s.prepare()
        with self.assertRaises(ValueError):
            s.issue('POST',None)
        with self.assertRaises(ValueError):
            s.finish(200,confirmed=f.m.OPEN)
        s.finish(200)
        with self.assertRaises(ValueError):
            s.finish(200)

    def test_invalid_budget(self):
        for v in (False,-1,1.5):
            with self.assertRaises(ValueError):
                f.Front([],[],limit=v)


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.k = Key(b'a',b'gen',b'v1')
        self.r = Receiver(self.k)
        self.foreign = self.k._replace(version=b'v2')
        self.row = Row(self.k,0,tuple((1,1<<j%6|1) for j in range(10)))

    def test_match(self):
        self.assertEqual(self.r.choose(self.k,0,'GET','R',self.row),self.row.values[6])
        self.assertEqual(self.r.choose(self.k,1,'GET',None,self.row._replace(sequence=1)),
                         self.row.values[8])

    def test_foreign_request_stops(self):
        self.assertEqual(self.r.choose(self.foreign,0,'GET','G',self.row),(63,63))
        self.assertEqual(self.r.choose(self.k,0,'GET','G',self.row),(63,63))

    def test_dropped_and_replayed(self):
        self.assertEqual(self.r.choose(self.k,0,'GET','G',None),(63,63))
        self.assertEqual(self.r.choose(self.k,1,'GET','G',self.row),(63,63))
        self.assertEqual(self.r.choose(self.k,2,'GET','G',self.row._replace(sequence=2)),(1,1))

    def test_bad_rows(self):
        for row in (None,self.row._replace(key=self.foreign),self.row._replace(sequence=False),
                    self.row._replace(values=((3,1),)*10),self.row._replace(values=((2,128),)*10)):
            self.assertEqual(Receiver(self.k).choose(self.k,0,'GET','C',row),(63,63))

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            Receiver(self.k._replace(version=b''))
        for observed in (None, self.k._replace(task=b'b'), self.k._replace(generation=b'new')):
            self.assertEqual(Receiver(self.k).choose(observed,0,'POST','O',self.row),(63,63))

    def test_invalid_operation_without_row(self):
        self.assertEqual(self.r.choose(self.k,0,'GET','O',None),(63,63))
        self.assertTrue(self.r.stopped)

    def test_gap(self):
        self.assertEqual(self.r.choose(self.k,1,'GET','C',self.row._replace(sequence=1)),(63,63))
        self.assertTrue(self.r.stopped)
