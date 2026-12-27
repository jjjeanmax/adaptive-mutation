"""Synthetic regression checks for the passive 218 prefix audit."""
from collections import Counter
import json
import unittest

import prefix218 as u


def card(at, target, key='same', after='same', grade='anonymous_session'):
    return dict(received_s=at,target=target,path='/',method='GET',status=200,
                server_session_before_id=key,server_session_after_id=after,
                session_quality=grade)


class PrefixTests(unittest.TestCase):
    def test_strict_window_and_pre_rotation_key(self):
        a = card(0,'first',after='new')
        for at, key, expected in ((0,'new',0),(.25,'new',1),(.250001,'new',0),(.15,'same',0)):
            b = card(at,'second',key=key)
            self.assertEqual(len(u.earlier([a,b])[1]), expected)

    def test_no_current_status_or_current_quality(self):
        a = card(.1,'first')
        b = card(.2,'second')
        out = u.earlier([a,b])[-1]
        self.assertEqual(len(out),1)
        self.assertIs(out[0][-1],False)
        changed = dict(b,status=404,session_quality='authenticated_session',
                       server_session_after_id='elsewhere')
        self.assertEqual(u.earlier([a,changed])[-1],out)
        full = u.earlier([a,b,card(.21,'third')])
        self.assertEqual(full[1],out)
        self.assertEqual(len(full[2]),2)

    def test_reversed_duration_not_clipped(self):
        b = dict(occurred_s=.1,latency_ms=1)
        counts = Counter()
        u.span(counts,b,(u.clock(.1),u.clock(.1),u.clock(.1)),u.clock(.1))
        self.assertEqual(counts['duration_upper_below_previous'],1)
        self.assertEqual(counts['return_tied'],1)
        self.assertEqual(counts['slack'],0)

    def test_budget_and_preserved_exclusion(self):
        left = Counter({('a',3):4, ('b',3):2, ('c',1):1, ('d',3):5})
        for n,budget,free,single,preserved in ((19,0,22,6,5),(20,1,26,10,9)):
            right = Counter({('a',3):1, ('b',3):n-1})
            bounds = u.limits(dict(first=left,routine=right),n,True)
            self.assertEqual(bounds['budget'],budget)
            self.assertEqual(bounds['ceiling_with_free_unmatched'],free)
            self.assertEqual(bounds['ceiling_single_A_only'],single)
            self.assertEqual(bounds['ceiling_single_A_keep_exclusions'],preserved)

    def test_zero_on_refined_single_control(self):
        table = dict(first=Counter({(3,):3}),routine=Counter({(3,):1}))
        bounds = u.limits(table,20,True)
        self.assertEqual(bounds['budget'],0)
        self.assertEqual(bounds['ceiling_single_A_only'],0)

    def test_summary_is_not_an_observed_accuracy(self):
        result = json.loads((u.HERE/'prefix218.json').read_bytes())
        self.assertEqual(result['firsts']['changed'],7)
        for tag in ('strict','ordered'):
            for mode in ('single','bursts'):
                scores = result['sealed206_pair'][tag+'/'+mode]
                self.assertEqual((scores['exact'],scores['n']),(0,28))
                block = result['overlap'][tag+'/collector']
                self.assertEqual(block['original_masks_on_shared_controls'][mode],
                                 {'n':18,'excluded_q0':0})
                upper = block['comparisons']['all_mask_'+mode]
                self.assertLess(upper['ceiling_single_A_only'],23)
        for key in ('actual_use','corporate_incidents','delivery','handler_entry'):
            self.assertIsNone(result[key])
