import json
import unittest
import score227e as s


class Tests(unittest.TestCase):
    def test_deadlines(self):
        ts = [5,6,7,9,10,14,16]
        ctrl = [1,2,3,4,5,9,10]
        self.assertEqual(s.prior.timing(ts,ctrl),(True,False,True,False))
        self.assertEqual(s.prior.timing(ts,ts),(True,True,True,False))
        self.assertEqual(s.prior.timing(ts[:-1]+[s.prior.LIMIT],ts),(False,False,False,False))
        self.assertEqual(s.prior.timing(ts[:5]+[10,16],ctrl),(False,False,False,False))

    def test_trace(self):
        doc = s.load()
        old = s.prior.prev.load()
        for key,(groups,bins,setup,tail,fast) in doc['records'].items():
            base,size,arm = key.rsplit('/',2)
            before = old['records'][base+'/queues'][0]
            self.assertEqual(sum(sum(row[0]) for row in groups)*doc['compressed'][size],
                             sum(b[-1] for b in bins))
            for (sizes,masks,actual,ts),prev in zip(groups,before,strict=True):
                s.prior.timing(ts,ts)
                self.assertEqual(sizes,prev[0])
                self.assertEqual(actual,masks)
                if arm!='control':
                    self.assertEqual(masks,prev[2])

    def test_summary(self):
        doc = json.loads((s.HERE/'score227e.json').read_bytes())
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

    def test_comparisons(self):
        doc = json.loads((s.HERE/'score227e.json').read_bytes())
        self.assertEqual(len(doc['fast']),8)
        self.assertEqual(set(doc['fast'].values()),{4984})
        self.assertEqual(len(doc['comparisons']),16)
        self.assertEqual(sorted(k for k,v in doc['comparisons'].items() if not v),
                         ['both_bursts/0/65536/common','both_bursts/0/65536/fixed'])
        for key in doc['fast']:
            r = doc['stats'][key+'/unique/common']
            self.assertEqual(r['common_pass'],[1] if key.endswith('/4096') else [0,1])
            self.assertEqual(r['ordered_common_pass'],
                             list(range(1,6)) if key.endswith('/4096') else list(range(6)))
