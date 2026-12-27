from unittest import TestCase
import json
import score220f as s
from phase_request_supported import Supported


class OnlyQ1(TestCase):
    def test_selective(self):
        def proposal(y,b,v):
            model = Supported([(1,'x',y),(2,'x',y)])
            return s.f.adjust(model,'x',b,v)
        self.assertEqual(proposal(1,7,2),2)
        self.assertEqual(proposal(2,7,4),7)
        self.assertEqual(proposal(1,7,6),7)
        self.assertEqual(proposal(1,5,2),5)

    def test_results(self):
        doc = json.loads((s.HERE/'score220f.json').read_bytes())
        self.assertEqual(s.c.digest(s.f.SEAL),s.LOCK)
        self.assertEqual(doc['seal'],s.LOCK)
        self.assertEqual(s.c.digest(s.Path(s.__file__)),doc['script'])
        cells = doc['rows']
        old = json.loads((s.HERE/'score220d.json').read_bytes())['rows']
        self.assertEqual(len([k for k in cells if k.endswith('/all')]),14)
        for k,r in cells.items():
            self.assertEqual(r['n'],r['correct']+r['single_error']+r['uncertain'])
            self.assertEqual(r['new_exclusions']+r['lost'],0)
            self.assertEqual(r['changed'],r['gained'])
            if '/pair/' in k:
                prior = old[k.replace('/pair/','/')+'/base']
                self.assertEqual(r['correct'],prior['correct']+r['gained'])
                self.assertEqual(r['excluded'],prior['excluded'])
            if k.endswith('/all'):
                for stat in ('n','correct','excluded','changed'):
                    self.assertEqual(r[stat],sum(cells[k[:-3]+'q'+str(i)][stat] for i in range(6)))
