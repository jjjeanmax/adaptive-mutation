import json
import unittest
import score227c as s


class Tests(unittest.TestCase):
    def test_timing(self):
        row = [1,2,3,4,10,11,14,16,6,7,12]
        self.assertEqual(s.timing(row,True,True,9),(True,True,False))
        self.assertEqual(s.timing(row,True,False,9),(True,False,False))
        self.assertEqual(s.timing(row,True,True,7),(True,False,False))
        self.assertEqual(s.timing(row[:8]+[14,17,12],False,True,20),(False,False,False))
        self.assertEqual(s.timing(row[:9]+[11,12],True,True,30),(False,False,False))

    def test_trace(self):
        doc = s.load()
        old = s.prev.load()
        for key,(groups,bins) in doc['records'].items():
            base,size,arm = key.rsplit('/',2)
            before = old['records'][base+'/queues'][0]
            self.assertEqual(sum(sum(row[0]) for row in groups)*doc['compressed'][size],
                             sum(b[-1] for b in bins))
            for (sizes,got,masks,actual,ts),prev in zip(groups,before,strict=True):
                s.timing(ts,got,arm=='early',ts[6])
                self.assertEqual(sizes,prev[0])
                self.assertEqual(actual,masks if got else [[63,63]]*sum(sizes))
                if arm!='control':
                    self.assertEqual(masks,prev[2])

    def test_scores(self):
        doc = json.loads((s.HERE/'score227c.json').read_bytes())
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
                self.assertLessEqual(totals['timely'],totals['correct'])
                if '/4096/' in key:
                    self.assertEqual(t[view+'timely_pass'],[])
