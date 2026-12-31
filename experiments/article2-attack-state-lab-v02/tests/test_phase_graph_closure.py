import unittest
from phase_request_graph402 import Training
from phase_graph_closure import Closure, stable


class ClosureTest(unittest.TestCase):
    def setUp(self):
        tree = Training()
        first = tree.add(None,(0,'G',200),initial=True)
        other = tree.add(None,(1,'G',401))
        tree.add(first,(0,'C',200))
        tree.add(other,(1,'C',200))
        self.tree = tree
        self.model = Closure(tree)

    def test_completion_outside_local_edges_restarts(self):
        g = self.tree.freeze()
        _,dest = g.predict(None,'G')
        old,_ = g.finish(dest,'G',None)
        self.assertEqual(g.predict(old,'C')[0],1)
        m = self.model
        _,branches = m.issue(m.initial,'G')
        states = m.finish(branches,'G',None)
        self.assertIn(frozenset({(1,'G',401)}),states)
        self.assertIn(frozenset(),states)
        self.assertEqual(m.issue(states,'C')[0],63)

    def test_matches_every_legal_completion(self):
        m = self.model
        _,dest = m.issue(m.initial,'G')
        expanded = set()
        for code in (0,*range(100,600)):
            expanded.update(m.finish(dest,'G',code))
        self.assertEqual(m.finish(dest,'G',None),expanded)

    def test_known_status_and_unseen_operation(self):
        m = self.model
        _,dest = m.issue(m.initial,'G')
        self.assertEqual(m.issue(m.finish(dest,'G',401),'C')[0],2)
        _,dest = m.issue(m.initial,'D')
        self.assertEqual(m.finish(dest,'D',None),{frozenset()})

    def test_refuse_q0_only(self):
        self.assertEqual(stable(3,1),3)
        self.assertEqual(stable(5,1),1)
        self.assertEqual(stable(6,2),2)
        with self.assertRaises(ValueError):
            stable(5,2)
