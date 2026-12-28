import unittest

from phase_request_common_window import Call, Result, Seen, OPEN, CATALOG, GAP
from phase_request_cycles import Cycles, History, compatible


class CycleTests(unittest.TestCase):
    def test_intersection(self):
        for p in range(-1,4):
            for t in range(p+1,6):
                a = History(2,p,t)
                for k in range(-1,5):
                    b = History(2,k,5)
                    feasible = any(p<u<=t and k<u<=5 for u in range(6))
                    self.assertEqual(compatible(a,b),(feasible,True))
                    self.assertEqual(compatible(a,b),compatible(b,a))

    def test_bounds(self):
        self.assertEqual(compatible(History(),History()),(False,False))
        x = History().advance(0)
        for t in (0,-1,True):
            with self.assertRaises(ValueError):
                x.advance(t)
        self.assertEqual(x.advance(10),History(2,0,10))

    def run_sequence(self,early='ab',*,drop=False,notice=False,dt=10,service=0):
        m = Cycles()
        keys = {'a':'a','b':'b'}
        receipts = ()
        seq = [(k,True) for k in early]+[('a',False),('a',True),('b',False),('b',True)]
        for t,(key,yes) in enumerate(seq,1):
            tag = str(t)
            m.issue(63,t*10,Call(tag,keys[key],'POST',0,OPEN),receipts)
            if yes:
                keys[key] += '+'
            m.close(Result(tag,keys[key],200 if yes else 401,False),yes,True)
            receipts = (Seen(tag,keys[key],10*t+1),)
        v = m.issue(8,10*t+dt,Call('read',keys['a'],'GET',service,CATALOG),
                    () if drop else receipts,changed=notice)
        return m,v

    def test_new_cycle(self):
        self.assertEqual(self.run_sequence()[1],(8,8,8,9,9,9))
        self.assertEqual(self.run_sequence('ba')[1],(8,8,8,9,9,9))

    def test_unilateral(self):
        self.assertEqual(self.run_sequence('a')[1],(8,8,8,9,8,8))

    def test_first_cycle(self):
        self.assertEqual(self.run_sequence('')[1],(8,8,9,9,9,9))

    def test_receipt(self):
        self.assertEqual(self.run_sequence(drop=True)[1],(8,)*6)

    def test_change(self):
        m,v = self.run_sequence(notice=True)
        self.assertEqual(v,(8,)*6)
        self.assertFalse(m.histories)

    def test_wrong_service(self):
        self.assertEqual(self.run_sequence(service=1)[1],(8,)*6)

    def test_expired(self):
        self.assertEqual(self.run_sequence(dt=GAP-20)[1][-1],9)
        self.assertEqual(self.run_sequence(dt=GAP-19)[1],(8,)*6)

    def test_tied_conflict(self):
        m = Cycles()
        for i,k in enumerate(('a','b')):
            m.issue(8,0,Call(str(i),k,'POST',0,OPEN))
            m.close(Result(str(i),chr(ord(k)+1),200,False),True,True)
        v = m.issue(8,10,Call('read','b','GET',0,CATALOG))
        self.assertTrue(m.unsafe)
        self.assertFalse(m.histories)
        self.assertEqual(v[3:],(v[1],)*3)


if __name__ == '__main__':
    unittest.main()
