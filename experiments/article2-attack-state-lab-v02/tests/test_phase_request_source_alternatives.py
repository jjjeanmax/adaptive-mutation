"""Small neutral tests for separate histories and common-source uncertainty."""
import unittest
from phase_request_arrival import Call, Result
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_two_lines import ALL, SCALE
from phase_request_completion_set import CompletionModel
from phase_request_source_alternatives import SourceAlternatives, disputed


class InterpretationTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.obs = SourceAlternatives(CompletionModel(tree), {})
        self.q = Call('one', 'a', 'POST', 0, OPEN)
        self.r = Result('one', 'a', 401, False)

    def test_exact_source(self):
        self.assertTrue(disputed(self.q, self.r, False, True))
        for bit, source in [(True,True), (None,True), (False,False)]:
            self.assertFalse(disputed(self.q, self.r, bit, source))
        for fields in [dict(token='alien'),dict(status=None),dict(after='b'),
                       dict(status=409),dict(joined=True)]:
            self.assertFalse(disputed(self.q, self.r._replace(**fields), False, True))
        self.assertFalse(disputed(self.q._replace(kind=0),self.r,False,True))

    def test_separate_proofs_and_current_output(self):
        first = self.obs.estimate(10,self.q)
        self.assertEqual(first.direct,first.waiting)
        self.obs.close(self.r,False,access_source=True)
        self.obs.estimate(20,self.q._replace(token='two'))
        self.obs.close(Result('two','b',200,False),True,access_source=True)
        out = self.obs.estimate(30,Call('three','b','GET',0,CATALOG))
        self.assertEqual(out.possible,out.direct|out.waiting)
        self.assertTrue(self.obs._states[0].recovered)
        self.assertFalse(self.obs._states[1].recovered)
        self.assertEqual(out.waiting,ALL)
        self.assertFalse(self.obs.broken)
        self.assertIsNot(self.obs._proofs[0]['b'], self.obs._proofs[1]['b'])

    def test_interrupted_pair(self):
        self.obs.estimate(10,self.q)
        self.assertEqual(self.obs.estimate(11,self.q).possible, ALL)
        self.assertTrue(self.obs.broken)

    def test_wrong_close(self):
        self.obs.estimate(10,self.q)
        self.obs.close(self.r._replace(token='alien'),False,access_source=True)
        self.assertTrue(self.obs.broken)
        self.assertEqual(self.obs.estimate(20,self.q).possible, ALL)
