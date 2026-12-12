import unittest

from .work_support import match_targets, score_call


class PrerequisiteTests(unittest.TestCase):
    def setUp(self):
        self.call = (3,'A',3,'sample',9,10,40,41)
        self.trace = {20:(12,{'A':{'wanted','other'}}), 30:(25,{'A':{'wanted'}})}
        self.delivered = {20:(35,{'A':0}), 30:(32,{'A':0})}

    def test_scoped_candidate_mapping_checks_concurrency_and_actual_lifetime(self):
        tokens = {'wanted':('A',3,10,39), 'background':('A',2,10,39),
                  'foreign':('B',3,10,39),'expired':('A',3,2,14)}
        (_, candidates, unique), = match_targets([self.call],tokens)
        self.assertEqual((candidates,unique),(['wanted'],True))
        simultaneous = (4,'A',3,'second',22,23,60,61)
        both = list(match_targets([self.call, simultaneous], {**tokens,'second':('A',3,24,57)}))
        self.assertTrue(all(not row[2] for row in both))

    def test_ambiguous_match_gives_bounds_and_no_claim_of_first_delivery(self):
        counts, delay = score_call(self.call,['wanted','second'],False,self.trace,self.delivered)
        self.assertEqual((counts['unique_supported_calls_lower'],counts['possible_supported_calls_upper']),(0,1))
        self.assertIsNone(delay)
        counts, delay = score_call(self.call,[],False,self.trace,self.delivered)
        self.assertEqual((counts['unique_supported_calls_lower'],counts['possible_supported_calls_upper']),(0,1))
        self.assertIsNone(delay)

    def test_first_receipt_uses_historical_receiver_not_fitted_point_or_tick_order(self):
        counts, delay = score_call(self.call,['wanted'],True,self.trace,self.delivered)
        self.assertEqual(counts['unique_supported_calls_lower'],1)
        self.assertEqual(counts['learned_positive_before_return_calls'],0)
        self.assertEqual(delay,32-10)

    def test_snapshot_before_inner_start_receipt_at_return_and_foreign_token(self):
        for timeline,received in [
                ({20:(9,{'A':{'wanted'}})},{20:(21,{'A':1})}),
                ({20:(12,{'A':{'wanted'}})},{20:(40,{'A':1})}),
                ({20:(12,{'A':{'foreign'}})},{20:(21,{'A':1})})]:
            with self.subTest(timeline=timeline,received=received):
                counts,delay=score_call(self.call,['wanted'],True,timeline,received)
                self.assertEqual(counts['possible_supported_calls_upper'],0)
                self.assertIsNone(delay)
