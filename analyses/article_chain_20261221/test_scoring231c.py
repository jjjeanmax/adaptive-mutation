import json
import unittest

import score231c as s


class UniqueChecks(unittest.TestCase):
    def test_change_coupling(self):
        rows = [((0,1), ((0,4),(4,0)))]
        self.assertEqual(s.change([],rows,[49,49],[16,16]),
                         dict(min_gain=1,max_gain=1,max_extra=1,min_q4=1))
        self.assertEqual(s.change([],rows,[49,49],[16,49]),
                         dict(min_gain=0,max_gain=1,max_extra=1,min_q4=0))

    def test_all_predictions(self):
        d = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,d,False),s.LOCK)
        self.assertEqual(d['pins'],s.h.pins())
        self.assertEqual(len(d['records']),648)
        self.assertFalse(any(v[3] for v in d['records'].values()))

    def test_no_new_exclusions_applies_only_to_unique(self):
        d = json.loads(s.DEST.read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        self.assertEqual(d['script'],s.a.c.digest(s.HERE/'score231c.py'))
        for m,gain,extra in zip(s.MODES,(39,33),(9,5),strict=True):
            keys = [f'{p}/{m}/' for p in s.a.PARTS]
            self.assertEqual(sum(d['delta'][k+'unique']['min_gain'] for k in keys),gain)
            self.assertEqual(sum(d['delta'][k+'fixed_select']['max_extra'] for k in keys),extra)
            for k in keys:
                v = d['delta'][k+'unique']
                self.assertGreater(v['min_q4'],0)
                self.assertEqual(v['max_extra']+v['lost_pairs']+v['gained_pairs'],0)
                self.assertEqual(d['known_lane'][k+'unique']['first_q4']['gain'],0)
                self.assertGreater(d['slots'][k[:-1]]['unknown'],0)
        ref = d['limits']['r04/both_bursts/fixed_select']
        self.assertTrue(ref['q1']['robust'])
        self.assertFalse(ref['q5']['robust'])
