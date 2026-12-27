from itertools import permutations
import sqlite3
import unittest

import phase_request_information as m
from phase_request_prepared_information import prepare


class Contract(unittest.TestCase):
    def setUp(self):
        self.key = (7,6,5,4,3,2,1)
        self.rows = self.note(((8,5,4,4,4),(5,8,4,4,4)))
        self.program = self.note((4,-1,-12))
        self.permit = self.note((1,2))
        self.docs = self.rows,self.program,self.permit

    def note(self,value):
        return m.Observation(self.key,10,20,100,value)

    def test_influence_and_access_differ(self):
        a = m.estimate(self.key,30,40,*self.docs)
        b = m.estimate(self.key,30,40,*self.docs,teaching=True)
        self.assertEqual(a,m.Answer(0,3,1,-1,63,100))
        self.assertEqual(b,m.Answer(0,3,1,-1,8,100))
        c = m.estimate(self.key,30,40,*self.docs,possible=True,teaching=True)
        self.assertEqual(c,m.Answer(0,3,None,0,9,100))

    def test_permutations(self):
        for i,j in permutations(range(5),2):
            rows = self.note(tuple(tuple(4+4*(k==a)+(k==b) for k in range(5))
                                   for a,b in [(i,j),(j,i)]))
            for coeff,field in (((4,-1,-12),i),((-1,4,-12),j)):
                ans = m.estimate(self.key,30,40,rows,self.note(coeff),self.permit,teaching=True)
                self.assertEqual((ans.before,ans.after,ans.used),(0,(1<<i)|(1<<j),1<<field))
                self.assertEqual(ans.agreement,1 if field in (1,2) else -1)
                self.assertEqual(ans.compatible,(8,1,1,32,32)[field])

    def test_mismatch_and_loss(self):
        for i in range(7):
            other = self.key[:i]+(123,)+self.key[i+1:]
            for p,d in enumerate(self.docs):
                for broken in (None,d._replace(key=other),d._replace(received=40),
                               d._replace(end=40),d._replace(created=30),
                               d._replace(data=tuple(True for _ in d.data))):
                    obs = list(self.docs)
                    obs[p] = broken
                    ans = m.estimate(self.key,30,40,*obs,teaching=True)
                    self.assertEqual((ans.agreement,ans.compatible,ans.until),(0,63,0))

    def test_program_must_have_one_effect(self):
        for data in ((0,0,0),(1,1,1)):
            a = m.estimate(self.key,30,40,self.rows,self.note(data),self.permit,teaching=True)
            self.assertEqual(a.agreement,0)
            self.assertEqual(a.compatible,63)
        self.assertEqual(m.estimate(self.key,30,40,*self.docs,copy=self.note((0,3)),
                                    agree=True,teaching=True).compatible,63)

    def test_zero_rank_change(self):
        same = self.note(((1,1,1,1,1),(2,2,2,2,2)))
        self.assertEqual(m.estimate(self.key,30,40,same,self.program,self.permit).after,0)
        rows = self.note(((1,1,1,1,1),(2,1,1,1,1)))
        a = m.estimate(self.key,30,40,rows,self.program,self.permit)
        self.assertEqual((a.before,a.after),(1,1))

    def test_consumer(self):
        value = m.estimate(self.key,30,40,*self.docs)
        self.assertEqual(m.at_use(value,self.key,30,40,50,60,70,self.docs,self.docs),value)
        for t in ((30,30,50,60,70),(30,40,40,60,70),(30,40,50,50,70),
                  (30,40,50,60,60),(30,40,50,60,100)):
            self.assertEqual(m.at_use(value,self.key,*t,self.docs,self.docs),m.EMPTY)
        self.assertEqual(m.at_use(value,self.key,30,40,50,60,70,self.docs,self.docs[::-1]),m.EMPTY)


class Pending(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:',isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript('CREATE TABLE pending(slot INTEGER,weight INTEGER);'
                              'INSERT INTO pending VALUES(0,4),(1,-1),(2,-12);')
        self.key = (1,2,3,4,5,6,7)
        self.docs = tuple(m.Observation(self.key,1,2,300,w) for w in
                          (((8,5,4,4,4),(5,8,4,4,4)),(4,-1,-12),(0,2)))
        self.bound = prepare(self.db,self.key,*self.docs,10)

    def test_ready(self):
        ans = self.bound.issue(self.db,self.key,*self.docs,20,30)
        self.assertEqual(ans,m.Answer(0,3,1,1,63,300))
        self.assertIs(self.bound.consume(self.db,self.key,*self.docs,ans,20,30,40,50,60),ans)
        self.assertIs(self.bound.consume(self.db,self.key,*self.docs,ans,20,30,40,50,300),m.EMPTY)
        self.assertIs(self.bound.issue(self.db,self.key,*self.docs,20,20),m.EMPTY)

    def test_rebinding(self):
        for idx in range(3):
            docs = list(self.docs)
            docs[idx] = docs[idx]._replace()
            self.assertIs(self.bound.issue(self.db,self.key,*docs,20,30),m.EMPTY)
        self.assertIs(self.bound.issue(self.db,self.key[::-1],*self.docs,20,30),m.EMPTY)
        self.assertIs(self.bound.issue(self.db,(True,*self.key[1:]),*self.docs,20,30),m.EMPTY)

    def test_restoration_is_an_update(self):
        ans = self.bound.issue(self.db,self.key,*self.docs,20,30)
        self.db.execute('UPDATE pending SET weight=5 WHERE slot=0')
        self.assertIsNone(prepare(self.db,self.key,*self.docs,10))
        self.db.execute('UPDATE pending SET weight=4 WHERE slot=0')
        self.assertIs(self.bound.consume(self.db,self.key,*self.docs,ans,20,30,40,50,60),m.EMPTY)
        self.assertIs(self.bound.issue(self.db,self.key,*self.docs,20,30),m.EMPTY)

    def test_incomplete(self):
        self.assertIsNone(prepare(self.db,self.key,*self.docs,2))
        self.assertIsNone(prepare(self.db,self.key,*self.docs[:2],None,10))
        self.db.execute('BEGIN')
        self.assertIsNone(prepare(self.db,self.key,*self.docs,10))
        self.assertIs(self.bound.issue(self.db,self.key,*self.docs,20,30),m.EMPTY)
        self.db.execute('ROLLBACK')
        self.db.execute('DELETE FROM pending WHERE slot=1')
        self.assertIsNone(prepare(self.db,self.key,*self.docs,10))
