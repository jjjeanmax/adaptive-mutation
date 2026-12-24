import math
import unittest

from phase_gaps import GapStream,GapModel,Routine,ALL
from phase_replay.order_fit import SOURCES


def event(t,at):
    return dict(occurred_s=t,received_s=at,source='auth',success=True)


class TestGap(unittest.TestCase):
    def setUp(self):
        self.obs = GapStream([[0,45,15,0]])
        self.key = ('local','task')

    def test_partial_is_distinct_from_proof(self):
        lex = self.obs.lex
        self.assertEqual(lex.partition(list(enumerate([0,45,15,0]))),([],4,0))
        self.assertEqual(lex.partition(list(enumerate([0,15,0]))),([],0,3))
        self.assertEqual(lex.partition(list(enumerate([0,15]))),([(0,0),(1,15)],0,0))
        with self.assertRaises(ValueError):
            Routine([[0,45,999,0]])

    def test_receipt_not_event_clock_limits_input(self):
        with self.assertRaises(ValueError):
            self.obs.cut(self.key,.2,[event(.1,.2)],SOURCES)
        x,status = self.obs.cut(self.key,.2,[event(.13,.14)],SOURCES)
        self.assertEqual(status,'observed')
        prior = list(x)
        self.obs.cut(self.key,.25,[event(.12,.22)],SOURCES)
        self.assertEqual([u[0] for u in self.obs.rows[self.key][1]],[.12,.13])
        self.assertEqual(x,prior)
        with self.assertRaises(ValueError):
            self.obs.cut(self.key,.30,[event(.28,.26)],SOURCES)

    def test_missing_and_recovery(self):
        self.obs.cut(self.key,.2,[event(.11,.12)],SOURCES)
        state = self.obs.cut(self.key,.25,[],dict(SOURCES,auth=False))
        self.assertEqual(state,(None,'missing_source'))
        for i in range(6,21):
            self.assertEqual(self.obs.cut(self.key,i*.05,[],SOURCES),(None,'recovering'))
        self.assertEqual(self.obs.cut(self.key,1.05,[event(.2,1.03)],SOURCES),(None,'empty_window'))
        self.assertEqual(self.obs.rows[self.key][1],[])
        self.obs.close(self.key)
        self.assertFalse(self.obs.rows)

    def test_scope_and_causality(self):
        other = ('local','other')
        self.obs.cut(self.key,.2,[event(.11,.12)],SOURCES)
        self.assertEqual(self.obs.cut(other,.2,[],SOURCES),(None,'empty_window'))
        with self.assertRaises(ValueError):
            self.obs.cut(other,.3,[],SOURCES)
        with self.assertRaises(ValueError):
            self.obs.cut(other,.25,[event(.19,.21),event(.17,.205)],SOURCES)
        with self.assertRaises(ValueError):
            self.obs.cut(other,.25,[],dict(SOURCES,auth=None))

    def test_six_way_head_and_no_default_routine(self):
        params = dict(columns=1,temperature=1.,threshold=.95,base=[0.]*6,
                      trees=[[[-1,0.,0,0,0.]]]*480)
        model = GapModel(params)
        self.assertEqual(model.score([1.],'observed').possible,ALL)
        self.assertEqual(model.score(None,'empty_window').possible,ALL)
        self.assertEqual(model.score(None,'recovering').possible,ALL)
        with self.assertRaises(ValueError):
            model.score([math.nan],'observed')
        for q in range(6):
            params['base'] = [float(10*(i==q)) for i in range(6)]
            answer = GapModel(params).score([1.],'observed')
            self.assertEqual(answer.possible,(q,))
            self.assertAlmostEqual(sum(answer.probabilities),1.)

    def test_excessively_old_message_and_missing_clock(self):
        for i in range(4,44):
            self.obs.cut(self.key,i*.05,[],SOURCES)
        self.assertEqual(self.obs.cut(self.key,2.2,[event(.001,2.19)],SOURCES),
                         (None,'empty_window'))
        self.assertFalse(self.obs.rows[self.key][1])
        with self.assertRaises(ValueError):
            self.obs.cut(self.key,float('nan'),[],SOURCES)
