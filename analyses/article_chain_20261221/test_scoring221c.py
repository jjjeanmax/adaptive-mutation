import json
import unittest

import score221c as s
from capture221c import HERE, METHODS


class JointReview(unittest.TestCase):
    def test_partial_exclusion_is_not_singleton(self):
        refs = [(1,4,4,'strict',None)]
        wrong = s.grade(refs,bytes([16,63,1,3]))
        self.assertEqual(wrong['joint/strict_q4']['wrong'],1)
        self.assertEqual(wrong['joint_cal/strict_q4']['excluded'],1)
        self.assertEqual(wrong['joint_cal/all']['wrong'],0)
        self.assertEqual(wrong['joint_cal/all']['new_errors'],1)
        self.assertEqual(wrong['old_cal/q4']['ambiguous'],1)

    def test_require_both_in_same_pair(self):
        key = (1,5,0,'path',2)
        refs = [(1,5,5,'strict',key),(0,0,5,None,key),(None,None,5,None,None)]
        d = s.grade(refs,bytes([32,32,1,63, 1,32,1,1, 1,1,1,1]))
        self.assertEqual([d[m+'/pairs_q5']['both'] for m in METHODS],[1,0,0,0])
        self.assertEqual(d['joint_cal/possible_q5']['n'],1)
        self.assertEqual(d['joint_cal/all']['n'],2)

    def test_mismatched_results(self):
        with self.assertRaises(ValueError):
            s.grade([],bytes([1,1,1]))
        with self.assertRaises(ValueError):
            s.grade([],bytes([1]*4))

    def test_all_conditions_and_run_denominators(self):
        doc = json.loads((HERE/'score221c.json').read_bytes())
        self.assertEqual(doc['seal'],s.LOCK)
        self.assertEqual(len(doc['runs']),972)
        for part in s.a.PARTS:
            for mode in s.a.MODES:
                for method in METHODS:
                    for case in ('all','q0','q1','q2','q3','q4','q5'):
                        tag = method+'/'+case
                        row = doc['rows'][part+'/'+mode+'/'+tag]
                        runs = [r[tag] for k,r in doc['runs'].items() if k.startswith(part+'/')
                                and k.endswith('/'+mode) and tag in r]
                        self.assertEqual(list(map(sum,zip(*runs,strict=True))),
                            [row[f] for f in ('n','correct','excluded','ambiguous')])
        cell = doc['rows']['r06/clean/joint_cal/strict_q4']
        self.assertEqual([cell[k] for k in ('correct','excluded','n')],[7,9,145])
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['live'])
