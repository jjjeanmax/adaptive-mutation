"""Cross-check the masks, empirical claims, and row attribution without private logs."""
from copy import deepcopy
from collections import Counter
import unittest

import score207 as s
import score207b as b
import score207c as u


class VerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs,cls.local = s.verified()
        cls.scores = s.c.read('score207')
        cls.compiled = s.c.read('live207b')['rows']
        cls.writes = s.c.read('live207c')['rows']

    def test_baseline_and_no_credit_for_late_changes(self):
        old = s.c.read('sealed206')['jobs']
        report = s.c.read('score206')['counts']
        self.assertEqual(len(self.jobs),648)
        n = 0
        for key,row in self.jobs.items():
            if key.startswith('r08b/'):
                n += 1
                self.assertEqual(row[0],old[key[5:]]['columns'][2])
        self.assertEqual(n,144)
        for mode in s.v.MODES:
            for case in s.CASES:
                name = mode+'/'+case
                for q in range(6):
                    stats = self.scores['counts'][f'r08b/{name}/q{q}']['baseline']
                    for field in ('n','excluded','correct','uncertain'):
                        self.assertEqual(stats[field],report[name][f'q{q}'][field])

    def test_step_is_not_a_free_improvement(self):
        for mode in s.v.MODES:
            group = self.scores['counts']
            v = group[f'r08b/{mode}/pair/q4']
            self.assertEqual(v['once']['gained'],5)
            self.assertEqual(v['once']['extra'],0)
            self.assertEqual(group[f'r08b/{mode}/pair/q5']['repeated']['excluded'],6)
            self.assertEqual(group[f'r08b/{mode}/pair/inside_q4']['baseline']['excluded'],0)
            self.assertEqual(group[f'r08b/{mode}/pair/order_q4']['baseline']['excluded'],0)
            for part in s.PARTS:
                all_rows = group[f'{part}/{mode}/pair/all']
                self.assertEqual(all_rows['once']['extra'],0)
        self.assertEqual(self.scores['controls'],s.controls(self.local))
        local = self.scores['controls']['scores']
        self.assertEqual(local['detail/visible']['nested']['extra'],24)
        self.assertEqual(local['all']['baseline']['excluded'],192)
        self.assertEqual(local['all']['once']['changed'],0)

    def test_bad_metrics_and_disordered_clocks(self):
        for index in (1,3):
            records = deepcopy(self.local)
            records[0][2][0][index] = -1
            with self.assertRaises(ValueError):
                s.controls(records)

    def test_prepared_cache_and_silent_transfer(self):
        stats = b.audit()
        self.assertEqual(stats,b.c.read('score207b'))
        c = stats['controls']
        self.assertEqual(c['observed']['cached']['known'],24)
        self.assertEqual(c['observed']['uncached']['known'],576)
        self.assertEqual(c['methods']['all']['once']['added'],24)
        self.assertEqual(c['methods']['all']['repeated']['added'],72)
        self.assertEqual(c['interference']['shared']['false_match'],300)
        self.assertEqual(c['interference']['other_version']['match'],0)

    def test_cache_on_and_rollback(self):
        stats = u.audit()
        self.assertEqual(stats,u.c.read('score207c'))
        z = stats['controls']
        self.assertEqual(z['rows']['all']['precompile'],72)
        self.assertEqual(z['rows']['all']['observed'],1152)
        self.assertEqual(z['rows']['all']['before_trace'],0)
        self.assertEqual(z['rows']['cancelled']['stored'],0)
        self.assertEqual(z['rows']['committed']['stored'],1056)
        self.assertEqual(z['rows']['switched']['dispatcher'],108)
        self.assertEqual(z['rows']['all']['holder_definite'],0)
        self.assertEqual(z['rows']['all']['holder'],0)
        for key,t in z['faults'].items():
            if key!='ok':
                self.assertEqual(t['match'],0)
                self.assertEqual(t['added'],0)

    def test_receiver_rows_independently_of_design(self):
        seen = Counter()
        for calls in self.writes:
            for token,plan,at,out,used,values,sample in calls[-24:]:
                pre,post = sample[2][1:]
                tables,committed = sample[-2:]
                self.assertEqual(pre[:3],post[:3])
                self.assertLess(pre[4],post[3])
                index = ['main','aux'].index(pre[2])
                self.assertIsNone(tables[1-index])
                self.assertEqual(tables[index],[pre[1],pre[0]+1])
                seen[committed==tables]+=1
        self.assertEqual(seen,{False:96,True:1056})

    def test_damaged_trace(self):
        for i in range(3):
            records = deepcopy(self.writes)
            sample = records[0][-1][-1]
            if i==0:
                sample[2][2][3] = sample[2][1][4]
            elif i==1:
                sample[4] = sample[4][::-1]
            else:
                sample[5] = [None,None]
            with self.assertRaises(ValueError):
                u.grade(records)
