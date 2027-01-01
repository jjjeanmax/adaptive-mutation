import unittest

from phase_handoff469 import Machine
from phase_pending467b import build
from phase_checks470 import Checks, Filter, FREE


class Observation(unittest.TestCase):
    def setUp(self):
        self.x = Checks(monitored=True)

    def test_completeness_required(self):
        self.assertIsNone(Checks().terminal('O',0))
        self.assertEqual(self.x.terminal('O',0),409)
        self.x.gap()
        self.x.check(False)
        self.assertIsNone(self.x.terminal('O',0))

    def test_no_nearest_match(self):
        self.x.check(True)
        self.assertIsNone(self.x.terminal('O',0))
        self.assertIsNone(self.x.terminal('O',1))
        self.assertEqual(self.x.terminal('O',1),409)

    def test_competing_terminal(self):
        for v in (True,False):
            x = Checks(monitored=True)
            x.check(v)
            x.terminal('G',0)
            self.assertEqual(x.terminal('O',1),200 if v else 401)
            self.assertEqual(x.states,{(FREE,FREE)})

    def test_peer_consumes_check(self):
        self.x.check(False)
        self.x.peer()
        self.assertEqual(self.x.terminal('O',1),409)
        self.x.terminal('J',0)
        self.assertEqual(self.x.states,{(FREE,FREE)})

    def test_opposite_votes(self):
        self.x.check(True)
        self.x.check(False)
        self.assertIsNone(self.x.terminal('O',1))
        self.assertIsNone(self.x.terminal('O',0))
        self.assertEqual(self.x.states,{(FREE,FREE)})

    def test_anonymous(self):
        self.x.check(True)
        self.x.terminal('D')
        self.assertIsNone(self.x.terminal('O',0))

    def test_impossible(self):
        self.x.peer()
        self.assertFalse(self.x.states)
        self.assertIsNone(self.x.terminal('O',1))
        y = Checks(monitored=True)
        for _ in range(3):
            y.check(True)
        self.assertFalse(y.states)

    def test_untyped_input(self):
        for v in (0,1,'',None):
            with self.assertRaises(ValueError):
                self.x.check(v)
        with self.assertRaises(ValueError):
            self.x.terminal('G',False)
        with self.assertRaises(ValueError):
            self.x.terminal('?')

    def test_outputs_follow_truth_for_all_short_interleavings(self):
        # Independent labelled generator, only the anonymous stream
        # reaches the observer. Check containment on every prefix.
        def visit(pending,states,depth):
            if not depth:
                return
            for i,v in enumerate(pending):
                for event in ({'G','P','N','O'} if v==0 else
                              {'O','peer'} if v in (200,401) else {'J'}):
                    x = Checks(monitored=True)
                    x.states = states
                    after = list(pending)
                    if event in ('P','N'):
                        x.check(event=='P')
                        after[i] = 200 if event=='P' else 401
                    elif event=='peer':
                        x.peer()
                        after[i] = -1
                    else:
                        code = x.terminal(event,i)
                        self.assertTrue(code is None or
                                        event=='O' and code==(v or 409))
                        after[i] = 0
                    self.assertTrue(0<len(x.states)<=16)
                    visit(after,x.states,depth-1)
        visit([0,0],self.x.states,5)

    def test_causal(self):
        table = Machine(build([[('O',409,2),('D',200,1)],
                               [('O',200,2),('D',200,3)]])[0])
        x = Filter(table,monitored=True)
        y = Filter(table)
        self.assertEqual(x.begin('O',0),y.begin('O',0))
        with self.assertRaises(ValueError):
            x.finish(0,False)
        self.assertEqual(x.finish(0),409)
        y.finish(0,409)
        self.assertEqual(x.begin('D',0),y.begin('D',0))
        with self.assertRaises(ValueError):
            x.begin('O',0)
        with self.assertRaises(ValueError):
            x.finish(1)
        with self.assertRaises(ValueError):
            x.begin('D',None)
        with self.assertRaises(ValueError):
            x.finish(None)

if __name__ == '__main__':
    unittest.main()
