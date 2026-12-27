from unittest import TestCase

from phase_request_handler_lineage import EMPTY, Lineage, Request, Finish
from phase_request_handler_history import ALL, COUNT, SCALE, DESCRIBE, CATALOG


class FrozenGroups(TestCase):
    def setUp(self):
        # Split on presence of a previous GET to the same service.
        nodes = [[2,1,1,2],[-1,SCALE,0,0,0,0,0],[-1,0,SCALE,0,0,0,0]]
        self.model = dict(phase=nodes,owner=[[-1,500000,500000]],
                          threshold=50,cuts=[50]*6,lookup=[ALL]+[1]*(COUNT-1))
        self.q = Request('A','s','GET',1,DESCRIBE)
        self.r = Request('B','t','GET',1,CATALOG)
        self.p = Lineage(self.model)

    def test_simultaneous_input_precedes_all_current_returns(self):
        a,b = self.p.issue(1,(self.q,self.r))
        self.assertEqual(a,b)
        self.assertEqual(a,(1,)*6)
        self.assertTrue(self.p.commit((Finish('A','t',200),Finish('B','t',404))))
        c, = self.p.issue(2,(self.r._replace(request='c'),))
        self.assertEqual(c[:2],(2,2))
        self.assertEqual(c[4:],(2,2))

    def test_retired_key_and_line_continuity(self):
        self.p.issue(1,(self.q,))
        self.assertTrue(self.p.commit((Finish('A','t',None),)))
        c, = self.p.issue(2,(self.r,))
        self.assertEqual(c[:2],(2,2))
        self.assertEqual(c[4:],(1,1))
        self.assertTrue(self.p.commit((Finish('B','t',200),)))
        self.assertEqual(self.p.issue(3,(self.q._replace(request='c'),)),(EMPTY,))

    def test_hidden_output_independent_of_current_key(self):
        def probe(session):
            p = Lineage(self.model)
            p.issue(1,(self.q,))
            self.assertTrue(p.commit((Finish('A','s',200),)))
            return p.issue(2,(self.r._replace(before=session),))[0]
        self.assertEqual(probe('s')[2:4],probe('t')[2:4])
        self.assertEqual(probe('t')[:2],(ALL,ALL))

    def test_future_and_repeated_intake(self):
        self.assertEqual(self.p.issue(1,(self.q,self.q)),(EMPTY,EMPTY))
        self.assertFalse(self.p.commit((Finish('A','t',200),)))
        self.assertEqual(self.p.issue(2,(self.r,)),(EMPTY,))
        p = Lineage(self.model)
        p.issue(0,(self.q,))
        self.assertFalse(p.commit((Finish('B','t',200),)))
        self.assertEqual(p.issue(2,(self.r,)),(EMPTY,))

    def test_invalid_merge(self):
        self.p.issue(1,(self.q,self.r))
        self.assertFalse(self.p.commit((Finish('A','s',200),Finish('B','s',200))))
        self.assertEqual(self.p.reason,'binding')
