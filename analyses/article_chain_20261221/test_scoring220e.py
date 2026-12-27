from collections import Counter
import json
from unittest import TestCase
import score220e as s


class SelectiveTests(TestCase):
    def test_conflicting_truth_suppresses_whole_group(self):
        rows = [('x',3,2,2,1,True,'a'),('x',3,2,2,0,False,'b'),
                ('x',6,2,2,1,False,'b'),('y',3,2,2,1,False,'b')]
        self.assertEqual(s.hindsight(rows),[3,3,2,2])
        r = s.results(rows)
        self.assertEqual(r['all/supported']['new_exclusions'],1)
        self.assertEqual(r['all/retrospective']['gained'],2)
        self.assertEqual(r['first_q1/retrospective']['gained'],0)

    def test_preexisting_exclusions(self):
        rows = [('x',3,2,2,2,False,'a'),('x',3,2,2,1,True,'a')]
        self.assertEqual(s.hindsight(rows),[2,2])
        self.assertEqual(s.results(rows)['all/retrospective']['new_exclusions'],0)

    def test_aggregate_link(self):
        d = json.loads((s.HERE/'score220d.json').read_bytes())['rows']
        e = json.loads((s.HERE/'score220e.json').read_bytes())
        self.assertEqual(e['seal'],s.LOCK)
        self.assertEqual(s.c.digest(s.e.SEAL),s.LOCK)
        self.assertEqual(e['script'],s.c.digest(s.Path(s.__file__)))
        for k,r in e['rows'].items():
            if k.endswith('/base'):
                self.assertEqual(d[k],r)
            self.assertEqual(r['n'],r['correct']+r['single_error']+r['uncertain'])
            self.assertEqual(r['lost']+r['repaired'],0)
            if k.endswith('/retrospective'):
                self.assertEqual(r['new_exclusions'],0)
