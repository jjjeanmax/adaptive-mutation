"""Regression checks independent of the private teaching archive."""
import itertools
import unittest
from unittest.mock import patch

import capture277b as capture
from phase_request_censored_risk import Censored, Estimate, diagnostic
from phase_request_handler_history import CATALOG, OPEN
from phase_request_transition_risk import Estimate as Prior, safe


def candidate(mask=25,sliding=8):
    return Prior(mask,sliding,mask,mask,mask,mask,mask)


class Bounds(unittest.TestCase):
    def test_exact_censoring_boundary(self):
        fit = Censored([3,5,7],[4,5,12])
        self.assertEqual(fit.at(0),(3,6,0,0))
        self.assertEqual(fit.at(4),(3,6,1,2))
        self.assertEqual(fit.at(5),(3,6,2,4))
        self.assertEqual(fit.at(12),(3,6,3,6))

    def test_identified_extremes_by_enumeration(self):
        for c in itertools.product(range(1,4),repeat=3):
            fit = Censored([2,4],c)
            completions = list(itertools.product(*(range(v,7) for v in c)))
            for age in range(6):
                totals = [sum(t<=age for t in (2,4,*z)) for z in completions]
                self.assertEqual(fit.at(age),(2,5,min(totals),max(totals)))

    def test_known_only(self):
        fit = Censored([9]*19,[])
        x = diagnostic(candidate(),(fit,fit),8)
        self.assertEqual(x,Estimate(25,8,25,8,8,8,25))

    def test_end_can_change_decision(self):
        fit = Censored([9]*19,[5])
        x = diagnostic(candidate(),(fit,fit),5)
        self.assertEqual(x,Estimate(25,8,25,8,8,25,25))
        self.assertEqual(diagnostic(candidate(),(fit,fit),4).conservative,8)

    def test_known_survival_counts_in_denominator(self):
        fit = Censored([9]*18,[8])
        x = diagnostic(candidate(),(fit,fit),6)
        self.assertEqual(x,Estimate(25,8,25,25,8,8,25))

    def test_both_cohorts_required(self):
        a,b = Censored([9]*19,[]),Censored([9]*18,[])
        self.assertEqual(diagnostic(candidate(),(a,b),4).conservative,25)
        self.assertEqual(diagnostic(candidate(),(b,a),4).conservative,25)
        with self.assertRaises(ValueError):
            diagnostic(candidate(),(a,),4)

    def test_prior_success_does_not_establish_survival(self):
        fit = Censored([2,3]+[9]*19,[])
        self.assertTrue(safe((capture.prior.Lifetimes(fit.ages),)*2,4,5))
        self.assertEqual(diagnostic(candidate(),(fit,fit),5).conservative,25)

    def test_no_support(self):
        for m in range(1,64):
            self.assertEqual(diagnostic(candidate(m,m),(),None),Estimate(*([m]*7)))

    def test_invalid_times(self):
        for bad in (True,False,-1,1.0,None):
            with self.assertRaises(ValueError):
                Censored((2,),(bad,))
            with self.assertRaises(ValueError):
                Censored((2,),(1,)).at(bad)
        with self.assertRaises(ValueError):
            Censored((2,),(0,))

    def test_non_q3_mask(self):
        with self.assertRaises(ValueError):
            diagnostic(candidate(9,8),(Censored([1],[]),)*2,1)


class Selection(unittest.TestCase):
    def episodes(self,boundary):
        record = dict(truth=[dict(time_s=0,state=3)],observation_end_s=0.25)
        if boundary is not None:
            record['truth'].append(dict(time_s=boundary,state=4))
        events = [(1,0,('POST',2,OPEN),401),(20,1,('POST',2,OPEN),200),
                  (30,2,('GET',2,CATALOG),200)]
        with patch.object(capture.fit222,'timed',return_value=events), \
             patch.object(capture.a.ARCH.p,'targets',return_value=[(1,3)]*3):
            return list(capture.intervals(record))

    def test_missing_end(self):
        self.assertEqual(self.episodes(None),[(True,250000000-20)])

    def test_half_open_boundary(self):
        self.assertEqual(self.episodes(0.25),[(True,250000000-20)])

    def test_observed_event(self):
        self.assertEqual(self.episodes(0.2),[(False,200000000-20)])



class Scoring(unittest.TestCase):
    def test_difference_due_to_unobserved_end(self):
        from score277b import classify
        x = Estimate(25,8,25,8,8,25,25)
        self.assertTrue(classify(x)['depends_on_end'])
        self.assertTrue(classify(x)['depends_on_removal'])
        self.assertFalse(classify(x)['differs_conditional'])

    def test_shift_from_conditioning_alone(self):
        from score277b import classify
        x = Estimate(25,8,8,25,25,25,25)
        self.assertFalse(classify(x)['depends_on_end'])
        self.assertFalse(classify(x)['depends_on_removal'])
        self.assertTrue(classify(x)['differs_conditional'])

    def test_ordinary_ambiguity(self):
        from score277b import ordinary
        x = Estimate(25,8,8,25,25,25,25)
        y = ordinary([x]*675)
        self.assertEqual(y['conservative'],dict(n=675,correct=0,ambiguous=675,
                                               excluded=0,changed=0))
        self.assertEqual(y['conditional'],dict(n=675,correct=0,ambiguous=0,
                                              excluded=675,changed=675))

if __name__=='__main__':
    unittest.main()
