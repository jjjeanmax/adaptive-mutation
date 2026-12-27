import json
import unittest

import score232 as s


class HistoricalEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_pins_and_counts(self):
        data = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,data,False),s.LOCK)
        self.assertEqual(data['pins'],s.h.pins())
        self.assertEqual(len(data['records']),1620)
        self.assertEqual(self.d['seal'],s.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score232.py'))
        self.assertIsNone(self.d['timely'])
        self.assertIsNone(self.d['corporate'])
        for mode in s.MODES:
            rows = [self.d['counts'][p+'/'+mode] for p in s.a.PARTS]
            self.assertEqual(sum(r['n'] for r in rows),223162)
            self.assertEqual(sum(r['runs'] for r in rows),324)

    def test_strict_access_vs_no_additional_decisions(self):
        for name,n in zip(s.NAMES,(14,14,15,14,15,14),strict=True):
            keys = [k for k in self.d['limits'] if k.endswith('/'+name)]
            self.assertEqual(len(keys),15)
            self.assertEqual(sum(all(v['robust'] for v in self.d['limits'][k].values())
                                 for k in keys),n)
        for name,extra in zip(s.NAMES,(142,147,144,146,142,144),strict=True):
            self.assertEqual(self.d['limits']['r04/bursts/'+name]['q1']['min_retained'][-1],extra)
        self.assertEqual(self.d['limits']['r04/bursts/every']['q1']['low'],[726,36])
        for k,r in self.d['delta'].items():
            if k.endswith('/every'):
                self.assertEqual(r['lost_pairs'],0)
                self.assertGreaterEqual(r['all_pass'],self.d['delta'][k[:-5]+'fixed']['all_pass'])
                self.assertGreater(r['max_extra'],0)

    def test_access_does_not_determine_purpose(self):
        data = json.loads(s.h.SEAL.read_bytes())
        causes = json.loads((s.HERE/'cause232.json').read_bytes())
        self.assertEqual(causes['control'],s.h.PREV)
        self.assertEqual(causes['script'],s.a.c.digest(s.HERE/'cause232.py'))
        cases = causes['cases']
        self.assertEqual(len(cases),5)
        self.assertTrue(all(c['observed'][3]==8 and c['observed'][0]==63 for c in cases))
        self.assertEqual(sum(c['onset']=='strict' for c in cases),3)
        rows = [s.h.decode(data['records'][f"r04/{r['run']}/bursts"])[r['position']] for r in cases]
        self.assertEqual([x[2] for x in rows],[63,63,63,8,8])
        self.assertEqual([r['owner_only'] for r in cases[-2:]],[[8]*3]*2)

    def test_gains_and_residual_risk(self):
        for mode,first,pairs,extra,gain in [('clean',77,350,29,154),('both_bursts',57,316,28,75)]:
            keys = [p+'/'+mode+'/every' for p in s.a.PARTS]
            rows = [self.d['known_lane'][k] for k in keys]
            self.assertEqual(sum(r['first_q4']['correct'] for r in rows),first)
            self.assertEqual(sum(r['pairs_q4']['both'] for r in rows),pairs)
            self.assertEqual(sum(self.d['delta'][k]['max_extra'] for k in keys),extra)
            self.assertEqual(sum(r['q3']['gain'] for r in rows),gain)
