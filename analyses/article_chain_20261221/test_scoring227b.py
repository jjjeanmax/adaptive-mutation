import json
import unittest
import score227b as s


class Tests(unittest.TestCase):
    def test_choice(self):
        ts = [1,2,3,4,7,9,10,11,5,6]
        self.assertEqual(s.timing(ts,True,True,8),(True,True,False))
        self.assertEqual(s.timing(ts,True,True,6),(True,False,False))
        self.assertEqual(s.timing(ts,True,True,10),(True,True,True))
        self.assertEqual(s.timing(ts[:9]+[9],True,True,12),(False,False,False))
        self.assertEqual(s.timing(ts[:8]+[11,12],False,True,20),(False,False,False))

    def test_rows(self):
        doc = s.load()
        old = s.prev.load()
        for key,(groups,bins) in doc['records'].items():
            before = old['records'][key.rsplit('/',1)[0]+'/queues'][0]
            self.assertEqual(sum(sum(row[0]) for row in groups)*doc['compressed'],
                             sum(b[-1] for b in bins))
            for (sizes,got,masks,ts),prev in zip(groups,before,strict=True):
                s.timing(ts,got,key.endswith('/thread'),ts[6])
                self.assertEqual(sizes,prev[0])
                if not key.endswith('/control'):
                    self.assertEqual(masks,prev[2])

    def test_scores(self):
        d = json.loads((s.HERE/'score227b.json').read_bytes())
        self.assertEqual(d['records'],s.LOCK)
        self.assertIsNone(d['corporate'])
        self.assertIsNone(d['original_delivery'])
        for key,t in d['stats'].items():
            self.assertEqual(t['pairs']['n'],524)
            for view in ('','ordered_'):
                totals = t[view+'all']
                self.assertEqual(totals['n'],6088)
                for col,count in totals.items():
                    self.assertEqual(count,sum(t[view+'q'+str(q)][col] for q in range(6)))
                self.assertLessEqual(totals['common'],totals['available'])
                self.assertLessEqual(totals['available'],totals['timely'])
                self.assertLessEqual(totals['timely'],totals['correct'])
                if '/poll/' in key:
                    self.assertEqual(totals['common'],totals['available'])
