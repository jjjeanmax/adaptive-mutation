"""Only dummy callbacks. No archives or production receivers."""
from itertools import count
from threading import Event,Thread
import unittest

from phase_assignment_release import Authority,Release,Revision,successor

BASE = Revision(5,2,1,tuple(range(8)))
NEXT = Revision(5,2,2,tuple(range(2,10)))


def owner():
    return Authority(BASE,count(1).__next__)


def emit(version,rows):
    return version,rows


class TestAssignmentRelease(unittest.TestCase):
    def test_bad_rows(self):
        for rows in [(0,)*8,tuple(range(1,8)),tuple(range(10,18)),(False,*range(1,8))]:
            with self.assertRaises(ValueError):
                Revision(1,1,1,rows)

    def test_identity_and_freshness(self):
        for new in (BASE,Revision(6,2,2,BASE.rows),Revision(5,3,2,BASE.rows),
                    Revision(5,2,3,BASE.rows)):
            with self.assertRaises(ValueError):
                successor(BASE,new)

    def test_unavailable(self):
        for policy in (0,1,2):
            r = Release(owner(),BASE,policy,False)
            r.check()
            self.assertEqual(r.transmit(BASE.rows,emit),(None,None) if policy else (BASE,()))

    def test_lost_and_intervening(self):
        for early in (True,False):
            a = owner()
            rules = [Release(a,BASE,p,True) for p in (0,1,2)]
            if early:
                a.amend(NEXT,Event())
            for r in rules:
                r.check()
            if not early:
                a.amend(NEXT,Event())
            self.assertEqual([r.transmit(NEXT.rows,emit) for r in rules],[
                (BASE,(8,9)),(NEXT,()) if early else (BASE,(8,9)),(NEXT,())])

    def test_reused(self):
        r = Release(owner(),BASE,2,True)
        with self.assertRaises(RuntimeError):
            r.transmit(BASE.rows,emit)
        r.check()
        r.transmit(BASE.rows,emit)
        with self.assertRaises(RuntimeError):
            r.transmit(BASE.rows,emit)

    def test_lock_extends_through_send(self):
        a = owner()
        blocked = Event()
        worker = Thread(target=a.amend,args=(NEXT,blocked),daemon=True)
        r = Release(a,BASE,2,True)
        r.check()

        def during_send(v,_):
            worker.start()
            self.assertTrue(blocked.wait(5))
            self.assertEqual(len(a.journal),1)
            return v
        self.assertEqual(r.transmit(BASE.rows,during_send),BASE)
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(a.snapshot(),NEXT)
        self.assertTrue(a.journal[-1][2])

    def test_failed_send_releases_lock(self):
        a = owner()
        r = Release(a,BASE,2,True)
        r.check()
        with self.assertRaises(ArithmeticError):
            r.transmit(BASE.rows,lambda *_:1/0)
        self.assertEqual(a.snapshot(),BASE)

    def test_wrong_owner(self):
        r = Release(owner(),Revision(3,2,1,BASE.rows),2,True)
        with self.assertRaises(ValueError):
            r.check()


if __name__=="__main__":
    unittest.main()
