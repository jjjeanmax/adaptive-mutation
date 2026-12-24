import unittest

from phase_replay.blind_windows import predictors
from phase_stability import PhaseSupport, StableEstimator
from state_estimator import StateDecision

A, B = ('s','one'), ('s','two')
ALL = tuple(range(6))
RAW = StateDecision((.95,.05,0,0,0,0),(0,),'supported')
WEAK = StateDecision((.51,.49,0,0,0,0),ALL,'uncertain')
OTHER = StateDecision((.04,.96,0,0,0,0),(1,),'supported')
SOURCES = dict(http=True,auth=True,flow=True)


class ContinuityTests(unittest.TestCase):
    def test_strict_limit_and_no_self_renewal(self):
        rule = PhaseSupport()
        self.assertIs(rule.update(A,4,True,RAW),RAW)
        for t in (5,6,7):
            answer = rule.update(A,t,True,WEAK)
            self.assertEqual((answer.possible,answer.reason),((0,),'recent_majority'))
            self.assertEqual(answer.probabilities,WEAK.probabilities)
        self.assertIs(rule.update(A,8,True,WEAK),WEAK)

    def test_no_cross_task_or_reactivation(self):
        rule = PhaseSupport()
        rule.update(A,4,True,RAW)
        self.assertIs(rule.update(B,5,True,WEAK),WEAK)
        rule.close(A)
        self.assertIs(rule.update(A,5,True,WEAK),WEAK)
        rule.update(A,6,False,RAW)
        self.assertIs(rule.update(A,7,True,WEAK),WEAK)

    def test_immediate_override_and_reset_on_contradiction_or_gap(self):
        rule = PhaseSupport()
        for bad in (OTHER,StateDecision((.5,.5,0,0,0,0),ALL,'uncertain'),
                    StateDecision((.1,.9,0,0,0,0),ALL,'uncertain'),
                    *(StateDecision((),ALL,r) for r in
                      ('recovering','missing_source','unseen','empty_window'))):
            rule.update(A,4,True,RAW)
            self.assertIs(rule.update(A,5,True,bad),bad)
            self.assertIs(rule.update(A,6,True,WEAK),WEAK)

    def test_loss_invalidates_estimate_and_still_returns_a_set(self):
        for model,base in predictors().values():
            estimator = StableEstimator(model,base)
            estimator.estimate(A,.2,[(0.,1)],SOURCES)
            estimator.rule.update(A,4,True,RAW)
            result = estimator.estimate(A,.25,[],dict(SOURCES,auth=False))
            self.assertEqual((result.possible,result.reason),(ALL,'missing_source'))
            self.assertNotIn(A,estimator.rule.support)
            estimator.close(A)
            self.assertEqual(estimator.estimate(A,.2,[],SOURCES).reason,'empty_window')
