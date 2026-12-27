import json
import unittest

import score232e as s
from capture232e import Branches


class ConditionalAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_control_and_contract(self):
        data = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,data,False),s.LOCK)
        self.assertEqual(data['pins'],s.h.pins())
        self.assertEqual(len(data['records']),1620)
        self.assertEqual(self.d['seal'],s.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score232e.py'))
        self.assertIsNone(self.d['timely'])
        self.assertIsNone(self.d['corporate'])
        self.assertIs(self.d['observed_owner_at_use'],False)
        for mode in s.MODES:
            rows = [self.d['counts'][p+'/'+mode] for p in s.a.PARTS]
            self.assertEqual(sum(r['n'] for r in rows),223162)
            self.assertEqual(sum(r['unresolved'] for r in rows),2432)

    def test_identical_labels_cannot_merge_owners(self):
        refs = [(None,None,0)]*2
        group = [((0,1),[(0,1),(1,0)])]
        rows = [Branches(63,1,16),Branches(63,16,1)]
        estimates,_,effect = s.evaluate(refs,[],group,rows,2)
        q0 = s.bounds.summarize(estimates)['q0']
        self.assertEqual(q0['min_correct'],[2,0,2])
        self.assertEqual(q0['max_correct'],[2,2,0])
        self.assertEqual(effect,[0,2,0,0])

    def test_bounds_not_independent_row_extrema(self):
        refs = [(None,None,4)]*2
        rows = [Branches(1,1,16),Branches(1,1,16)]
        choices = [((0,1),[(0,1),(1,0)])]
        estimate,_,eff = s.evaluate(refs,[],choices,rows,2)
        for phase in (0,4):
            self.assertEqual(estimate[phase][0],[1,1,0])
        self.assertEqual(eff,[1,0,1,0])

    def test_counts_and_subgroups(self):
        for m,num in zip(s.NAMES,(15,0,15,0),strict=True):
            keys = [k for k in self.d['limits'] if k.endswith('/'+m)]
            self.assertEqual(sum(all(v['robust'] for v in self.d['limits'][k].values())
                                 for k in keys),num)
        for mode,first,pairs,passed,drop,extra in [('clean',193,791,47,37,18),
                                                   ('both_bursts',188,755,32,56,60)]:
            keys = [p+'/'+mode for p in s.a.PARTS]
            def group(g):
                return sum(self.d['known_lane'][k+'/'+g+'/matched']['correct'] for k in keys)
            self.assertEqual((group('first_q4'),group('pair_q4')),(first,pairs))
            for metric,total in [('all_pass',passed),('lost_pairs',drop),('max_extra',extra)]:
                self.assertEqual(sum(self.d['delta'][k+'/matched'][metric] for k in keys),total)
        r = self.d['limits']['r04/both_bursts/matched']['q4']
        self.assertEqual(r['low'],[717,802])
        self.assertEqual(r['min_correct'],[982,929,9])
        self.assertEqual(r['max_correct'],[982,939,0])
