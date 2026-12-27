from collections import Counter
import json
import unittest

import score220d as s


class SixPhaseScoring(unittest.TestCase):
    def test_multi_error_is_exclusion(self):
        z = Counter()
        s.count(z,3,7,2)
        self.assertEqual((z['correct'],z['excluded'],z['single_error'],z['uncertain']),(0,1,0,1))
        self.assertEqual(z['new_exclusions'],1)

    def test_current_response_and_masked_resource_not_observed(self):
        def keys(code,path):
            return list(s.trial.features([(1,('1','a',('svc','x'),'read'),('a',200)),
                    (2,('2','a',('svc',path),'read'),('a',code))],set(),[False,True]))
        self.assertEqual(keys(200,'x'),keys(403,'other'))
        self.assertIsNone(keys(200,'x')[-1][-2])

    def test_gap_resets(self):
        raw = [(i,(str(i),'a',('svc','x'),'read'),('a',200)) for i in range(3)]
        self.assertEqual([x[-1] for x in s.trial.features(raw,{2},[False]*3)],[0,1,0])

    def test_saved_columns(self):
        d = json.loads((s.HERE/'score220d.json').read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        self.assertEqual(s.c.digest(s.SEAL),s.LOCK)
        self.assertEqual(s.c.digest(s.Path(s.__file__)),d['script'])
        cells = d['rows']
        for k,r in cells.items():
            prior = cells[k.rsplit('/',1)[0]+'/base']
            self.assertEqual(r['correct']+r['single_error']+r['uncertain'],r['n'])
            self.assertEqual(r['correct']-prior['correct'],r['gained']-r['lost'])
            self.assertEqual(r['excluded']-prior['excluded'],r['new_exclusions']-r['repaired'])
            if k.endswith('/base_small'):
                self.assertEqual(r,prior)
            if k.endswith('/small'):
                self.assertEqual(r['size'],6*r['n'])
        for mode in ('single','bursts'):
            self.assertEqual(cells['r08b/'+mode+'/all/base_families']['new_exclusions'],42)
