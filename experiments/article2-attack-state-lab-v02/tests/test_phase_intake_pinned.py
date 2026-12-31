from unittest import TestCase
from itertools import product
from phase_accepted_use import Key, Scope, Reservation, UNKNOWN
from phase_intake_return import Snapshot, Context, project
from phase_intake_pinned import Pinned

class PinnedTests(TestCase):
    def setUp(self):
        s = Scope(Key(9,12,17,1),2,3,7,9)
        self.a = Snapshot(Reservation(s,23,(41,43)), (s,), ((41,True),(43,False)))
        self.b = self.a._replace(roots=((41,False),(43,True)))
        self.row = (551,*s.key,*s[1:],23,41)
        self.observer = Pinned()

    def same(self,x,y,row,execution=551):
        checked = self.observer.consume(execution,x,y,row)
        self.assertEqual(checked,project(Context(execution,x),y,row))
        self.assertFalse(checked.automatic_defender_action_authorized)

    def test_change_and_return(self):
        for x,y in [(self.a,self.a),(self.a,self.b),(self.b,self.b),(self.a,self.a)]:
            for k in (41,43,9):
                self.same(x,y,self.row[:-1]+(k,))

    def test_reused_input(self):
        for i in range(len(self.row)):
            for bad in [True,False,-1,0,None,float(self.row[i]),self.row[i]+1]:
                self.same(self.a,self.a,self.row)
                self.same(self.a,self.a,self.row[:i]+(bad,)+self.row[i+1:])
        self.same(self.a,self.a,self.row,552)

    def test_mutable_missing_duplicate(self):
        r=self.a.reservation
        options=(self.a,self.b,self.a._replace(roots=None),self.a._replace(roots=list(self.a.roots)),
                 self.a._replace(allowed=None),self.a._replace(allowed=()),
                 self.a._replace(reservation=r._replace(roots=(41,41))),
                 self.a._replace(reservation=r._replace(roots=(43,))))
        for x,y in product(options,repeat=2):
            for k in (41,43,7):
                self.same(x,y,self.row[:-1]+(k,))

    def test_foreign_execution(self):
        self.same(self.a,self.a,self.row)
        self.assertEqual(UNKNOWN,self.observer.consume(999,self.a,self.a,self.row))
        self.observer.reset()
        self.same(self.b,self.a,self.row)
