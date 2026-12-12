import unittest

from .audit import confidence, onset, onset_report, support, zero_event_limit


class ObservationReviewTests(unittest.TestCase):
    def test_feature_repetition_is_distinct_from_number_of_unique_vectors(self):
        def row(x):
            return ('sid',15,x,1, False)
        report = support(list(map(row,[(1,0),(1,0)])),list(map(row,[(1,0),(1,0),(0,1)])))
        self.assertEqual(report['distinct_test'],2)
        self.assertEqual(report['distinct_test_seen_in_train'],1)
        self.assertEqual(report['test_ticks_seen_in_train'],2)
        self.assertEqual(report['novel_test_vectors_and_frequency'],[[[0,1],1]])

    def test_delayed_delivery_and_uncertain_outer_boundary(self):
        call = [0,'A',3,0,13,16,30,32]
        events = {0:[(15,18,{'A':1}),(25,33,{'A':1})]}
        result = onset(call, events)
        self.assertEqual((result['tick_min_ns'],result['tick_max_ns']),(9,12))
        self.assertEqual((result['received_min_ns'],result['received_max_ns']),(17,20))
        self.assertTrue(result['received_after_definite_return'])
        self.assertFalse(result['received_while_definitely_active'])
        self.assertIsNone(onset(call,{0:[(30,31,{'A':1})]}))

    def test_whole_silence_call_remains_in_onset_denominator(self):
        group = {'calls':[[0,'B',3,0,1_550_000_000,1_550_000_100,1_620_000_000,1_620_000_100]],
                 'events':[[1_575_001_000,0,'fit',1_575_000_000,1_575_000_100,0,0,{},{}]]}
        result = onset_report([group])
        self.assertEqual(result['silence_call_outcomes']['B']['ended_in_silence'],1)
        stats = result['by_start_period']['B/silence']
        self.assertEqual((stats['target_calls'],stats['undetected']),(1,1))
        self.assertIsNone(stats['conditional_median_ns']['received_max_ns'])

    def test_bound_and_unit_of_observation(self):
        group = {'calls': [],'sid':['one','two'],'events':[],'group':1}
        result = confidence([group],'A')
        self.assertEqual((result['wholly_negative_sessions'],result['eligible_groups']),(2,1))
        self.assertAlmostEqual(zero_event_limit(12,.05),.22092219194555587)
        self.assertGreater(zero_event_limit(58,.05),.05)
        self.assertLess(zero_event_limit(59,.05),.05)
        self.assertGreater(zero_event_limit(71,.025),.05)
        self.assertLess(zero_event_limit(72,.025),.05)


if __name__ == '__main__':
    unittest.main()
