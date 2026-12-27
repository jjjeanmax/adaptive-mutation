import json
import unittest

import score231d as s


class ComplementaryChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_pins_and_counts(self):
        data = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,data,False),s.LOCK)
        self.assertEqual(data['pins'],s.h.pins())
        self.assertEqual(len(data['records']),1620)
        self.assertEqual(self.d['seal'],s.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score231d.py'))
        self.assertIsNone(self.d['timely'])
        self.assertIsNone(self.d['corporate'])
        for mode in s.MODES:
            rows = [self.d['counts'][p+'/'+mode] for p in s.a.PARTS]
            self.assertEqual(sum(r['n'] for r in rows),223162)
            self.assertEqual(sum(r['runs'] for r in rows),324)
            self.assertEqual(sum(r['conflict'] for r in rows),0)

    def test_whole_block_thresholds(self):
        limits = self.d['limits']
        bad = [(k,q) for k,row in limits.items() if k.endswith('/combined')
               for q,v in row.items() if not v['robust']]
        self.assertEqual(bad,[('r04/bursts/combined','q1')])
        item = limits['r04/bursts/combined']['q1']
        self.assertEqual(item['min_retained'],[2916,2478,147])
        self.assertEqual(item['low'],[726,-24])
        for method,excluded in [('fixed',142),('select',145),('supported',145),('agree',143)]:
            v = limits['r04/bursts/'+method]['q1']
            self.assertEqual(v['min_retained'][-1],excluded)
            self.assertTrue(v['robust'])
        for q,n in [('q1',2337),('q5',193)]:
            self.assertEqual(limits['r04/both_bursts/combined'][q]['min_correct'][1],n)

    def test_first_and_pairs_separate_from_failures(self):
        for mode,first,pairs,extra in [('clean',77,350,35),('both_bursts',57,316,42)]:
            keys = [p+'/'+mode+'/combined' for p in s.a.PARTS]
            rows = [self.d['known_lane'][k] for k in keys]
            self.assertEqual(sum(r['first_q4']['correct'] for r in rows),first)
            self.assertEqual(sum(r['pairs_q4']['both'] for r in rows),pairs)
            self.assertEqual(sum(self.d['delta'][k]['max_extra'] for k in keys),extra)
        for k,r in self.d['delta'].items():
            if k.endswith('/combined'):
                self.assertEqual(r['lost_pairs'],0)
                self.assertGreaterEqual(r['all_pass'],self.d['delta'][k[:-8]+'fixed']['all_pass'])
                self.assertGreater(r['max_extra'],0)
