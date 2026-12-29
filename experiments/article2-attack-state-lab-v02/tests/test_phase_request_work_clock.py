import unittest

from phase_request_arrival import Call, Seen
from phase_request_cadence import STEP
from phase_request_handler_history import DESCRIBE, FORWARD, OPEN
from phase_request_work_clock import ByWork, WorkClock
from phase_request_outcome_history import Note


def ev(t,site=1,verb='GET',kind=DESCRIBE):
    return t,Call('x'+str(t),'lane',verb,site,kind),(),None,None,()


class WorkTimeTest(unittest.TestCase):
    def test_links(self):
        clock = WorkClock()
        data = [ev(0),ev(1,2),ev(2,2),ev(3,2,'POST',OPEN),
                ev(4,2,'POST',FORWARD),ev(5,2,'POST',FORWARD),ev(6,1,'POST',FORWARD)]
        self.assertEqual([clock.translate(x)[0] for x in data],
                         [v*STEP//2 for v in (0,1,3,5,7,8,10)])

    def test_causal_ties(self):
        clock = WorkClock()
        self.assertEqual([clock.translate(x)[0] for x in
                          (ev(0),ev(1,2),ev(1,3),ev(3,4),ev(4,5))],
                         [v*STEP//2 for v in (0,1,1,3,4)])
        self.assertEqual(clock.map(1),STEP//2)

    def test_physical_validation(self):
        clock = WorkClock()
        clock.translate(ev(2))
        n = Note('x2','lane','lane',4,7,True)
        msg = (12,ev(12,2)[1],(Seen('x2','lane',7),),None,None,(n,))
        view = clock.translate(msg)
        self.assertEqual(view[0],2+STEP//2)
        self.assertEqual(view[-1][0].received,2+STEP//4)
        self.assertEqual(view[2][0].stamp,view[-1][0].received)
        self.assertEqual(msg[-1][0].received,7)
        with self.assertRaises(ValueError):
            clock.translate((12,msg[1],msg[2],None,None,(n._replace(returned=8),)))
        with self.assertRaises(ValueError):
            clock.translate(ev(3))

    def test_invariant_order(self):
        a,b = WorkClock(),WorkClock()
        for i in range(50):
            self.assertEqual(a.translate(ev(i,i%3))[0],b.translate(ev(i**6,i%3))[0])

    def test_disablement(self):
        class Core:
            disabled = False
            def issue(self,event,*,subtype):
                return 16
        obj = ByWork(Core())
        self.assertEqual(obj.issue(ev(9)),16)
        self.assertEqual(obj.issue((12,None,(),None,None,())),63)
        self.assertTrue(obj.disabled)
        self.assertEqual(obj.issue(ev(14)),63)


if __name__=='__main__':
    unittest.main()
