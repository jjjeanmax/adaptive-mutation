import json
import unittest

import score228c as s


class CaptureChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stats = json.loads((s.HERE/'score228c.json').read_bytes())

    def test_records(self):
        old = s.ordering.prior.load()['records']
        current = s.load()['records']
        self.assertEqual(len(current),288)
        for key,(groups,bins,setup,tail,fast,singles) in current.items():
            block,arm = key.rsplit('/',1)
            ref = old[block+('/control' if arm=='control' else '/unique')][0]
            self.assertEqual(len(groups),len(ref))
            self.assertLessEqual(singles,fast)
            self.assertLessEqual(fast,len(groups))
            self.assertEqual([x[:3] for x in groups],[x[:3] for x in ref])

    def test_independent_deadlines(self):
        current = s.load()['records']
        for k in self.stats['singles']:
            for arm in ('unique','dispatch'):
                total = []
                for i in range(12):
                    block = f'{i}/{k}/'
                    pairs = zip(current[block+arm][0],current[block+'control'][0],strict=True)
                    for (counts,masks,actual,t),(_,_,_,control) in pairs:
                        valid = (t[4]<min(t[5],control[5]) and t[6]<250000000)
                        self.assertEqual(valid,s.prior.timing(t,control)[1])
                        self.assertEqual(masks,actual)
                        total.extend([t[4]]*sum(counts))
                self.assertEqual(len(total),6088)
                times = sorted(total)
                median2 = times[3043]+times[3044]
                measured = self.stats['request_weighted_ns'][k+'/'+arm]['choice']['median2']
                self.assertEqual(median2, measured)

    def test_no_promotion(self):
        doc = self.stats
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['original_delivery'])
        self.assertEqual(set(doc['singles'].values()),{4202})
        self.assertEqual(len(doc['comparisons']),16)
        self.assertEqual(doc['comparisons'],s.compare(doc,doc['stats']))
        self.assertEqual({k for k,v in doc['comparisons'].items() if not v},
                         {m+'/1/65536/'+c for m in ['both_bursts','clean']
                          for c in ['fixed','common']})
        for key in doc['singles']:
            x = doc['stats'][key+'/dispatch/common']
            self.assertEqual(x['common_pass'],[0,1])
            self.assertTrue(all(5*x['q'+str(q)]['common'] >= 4*x['q'+str(q)]['n']
                                for q in range(6)))
            self.assertEqual(sum(x['q'+str(q)]['n'] for q in range(6)),6088)

    def test_cuts(self):
        order = self.stats['ordering']
        self.assertEqual(order['unique']['jointly'],{'4096':0,'65536':1024})
        self.assertEqual(order['dispatch']['jointly'],{'4096':1024,'65536':1024})
        for key,row in order['dispatch']['cases'].items():
            self.assertEqual(row['failures'],[[[],1024]])
            self.assertTrue(all(m[0]>=0 for m in row['returns_margins']))
            self.assertTrue(any(m[0]<0 for m in row['clock_margins']))

    def test_transitions_and_runs(self):
        doc = json.loads((s.HERE/'runs228c.json').read_bytes())
        self.assertEqual(doc['script'],s.a.c.digest(s.HERE/'runs228c.py'))
        self.assertEqual(doc['changes'],[17,28,26,22,9,6])
        self.assertEqual(doc['eligible'],[0,28,26,22,8,6])
        self.assertEqual([i for i,_ in doc['after_stop']],[8,10,11])
        self.assertTrue(all(4*dt>doc['clock_second'] for _,dt in doc['after_stop']))
        self.assertEqual(len(doc['cases']),8)
        for k,row in doc['cases'].items():
            self.assertEqual((row['primary_pass'],row['complete']),(0,4))
            self.assertEqual([x[0] for x in row['first']],[3,28,26,22,8,6])
            mode,repeat,size = k.split('/')
            self.assertEqual(row['robust_pass'],(mode=='clean')+
                             int(size=='65536' or repeat=='1'))
