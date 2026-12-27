import json
import unittest
import score227d as s


class Tests(unittest.TestCase):
    def test_deadlines(self):
        ts = [5,6,7,9,10,14,16]
        ctrl = [1,2,3,4,5,9,10]
        self.assertEqual(s.timing(ts,ctrl),(True,False,True,False))
        self.assertEqual(s.timing(ts,ts),(True,True,True,False))
        self.assertEqual(s.timing(ts[:-1]+[s.LIMIT],ts),(False,False,False,False))
        self.assertEqual(s.timing(ts[:5]+[10,16],ctrl),(False,False,False,False))

    def test_trace(self):
        doc = s.load()
        old = s.prev.load()
        for key,(groups,bins,setup,tail) in doc['records'].items():
            base,size,arm = key.rsplit('/',2)
            before = old['records'][base+'/queues'][0]
            self.assertEqual(sum(sum(row[0]) for row in groups)*doc['compressed'][size],
                             sum(b[-1] for b in bins))
            for (sizes,masks,actual,ts),prev in zip(groups,before,strict=True):
                s.timing(ts,ts)
                self.assertEqual(sizes,prev[0])
                self.assertEqual(actual,masks)
                if arm!='control':
                    self.assertEqual(masks,prev[2])

    def test_summary(self):
        doc = json.loads((s.HERE/'score227d.json').read_bytes())
        self.assertEqual(doc['records'],s.LOCK)
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['original_delivery'])
        for key,t in doc['stats'].items():
            self.assertEqual(t['pairs']['n'],524)
            for view in ('','ordered_'):
                totals = t[view+'all']
                self.assertEqual(totals['n'],6088)
                for col,count in totals.items():
                    self.assertEqual(count,sum(t[view+'q'+str(q)][col] for q in range(6)))
                self.assertLessEqual(totals['write_first'],totals['common'])
                self.assertLessEqual(totals['common'],totals['timely'])
                self.assertEqual(totals['timely'],totals['correct'])
                if '/4096/' in key:
                    self.assertEqual(t[view+'common_pass'],[])
