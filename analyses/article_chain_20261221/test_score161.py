"""Reconcile all application positions with the locked estimates and clocks."""
from collections import Counter
import unittest

import score161t as s
import capture161t as t
from prepare135 import read


class Timing(unittest.TestCase):
    def test_deadlines(self):
        # Sent, received, execute, entry, applied, exit, row, return,
        # fetched, first arithmetic low and high, done, mask.
        row = [1,2,3,4,5,6,7,8,9,10,11,12,2]
        ctrl = [1,2,4,None,None,None,None,6,7,8,9,10,0]
        trace = row[:4]+[None]+row[5:12]+[0]
        s.validate((1,[ctrl]),0,1)
        s.validate((1,[trace]),1,1)
        s.validate((1,[row]),3,1)
        flags = s.flags(ctrl,trace,row)
        self.assertTrue(flags['strict'] and flags['possible'])
        self.assertFalse(flags['guaranteed'] or flags['u1'])
        for index in (3,6,9):
            bad = list(row)
            bad[index] = bad[4]
            self.assertFalse(s.flags(ctrl,trace,bad)['strict'])
        ctrl[9] = row[4]
        self.assertFalse(s.flags(ctrl,trace,row)['strict'])
        row[4] = s.LIMIT
        self.assertFalse(s.flags(ctrl,trace,row)['local'])

    def test_reject_incomplete_or_impossible_clocks(self):
        normal = [1,2,3,4,5,6,7,8,9,10,11,12,2]
        for i,value in ((2,True),(3,None),(6,3),(7,6),(12,64)):
            row = list(normal)
            row[i] = value
            with self.assertRaises((ValueError,AssertionError)):
                s.validate((1,[row]),2,1)
        with self.assertRaises((ValueError,AssertionError)):
            s.validate((1,[normal,normal]),2,2)

    def test_committed_times(self):
        counts,paired = Counter(),Counter()
        for i,n,batches in s.measurements():
            counts[n]+=len(batches)
            for _,_,arms in batches:
                for plain,traced,a,b in zip(*(arm[1] for arm in arms),strict=True):
                    self.assertEqual(a[-1],b[-1])
                    for j,row in enumerate((a,b)):
                        at = row[4]
                        live = row[3]<at<min(row[6],row[9],s.LIMIT)
                        paired[n,j]+=int(live and at<plain[9])
        self.assertEqual(counts,{1:5120,256:5120})
        measured = read('score161t')
        self.assertEqual(measured['pins'],[t.SEAL,s.TIME])
        self.assertIsNone(measured['corporate_validation'])
        for (size,j),cnt in paired.items():
            name = f'{size}/{s.NAMES[j]}'
            self.assertEqual(cnt,measured['performance'][name]['strict'])
            self.assertEqual(measured['performance'][name]['expired'],0)
            for version in ('primary','ordered'):
                prefix = name+'/'+version+'/'
                data = measured['groups']
                whole = data[prefix+'all']
                self.assertEqual(whole['n'],6088)
                for key in ('n','excluded','right','strict','u1','guaranteed','possible'):
                    self.assertEqual(whole[key],sum(data[prefix+'q'+str(q)][key] for q in range(6)))
                    self.assertEqual(whole[key],sum(measured['runs'][prefix+str(k)][key] for k in range(12)))
                self.assertFalse(whole['passed'])
        self.assertEqual([measured['groups']['256/'+m+'/primary/all']['strict']
                          for m in s.NAMES],[196,685])
        self.assertEqual([measured['pairs']['256/'+m+'/all']['strict'] for m in s.NAMES],[1,1])

    def test_labels_and_coverage(self):
        report = read('score161')
        self.assertEqual(report['seal'],t.SEAL)
        for part in ('test','r06','r08b','order'):
            self.assertEqual(report['results'][part+'/joint'],read('score160b')['results'][part+'/joint'])
            for row in report['results'][part+'/repeat'].values():
                self.assertEqual(row['total'],row['right']+row['excluded']+row['unknown'])
        self.assertEqual(report['comparisons']['joint']['errors'],[-2,-6,0,0,0,0])
        self.assertEqual(report['pairs']['repeat']['all']['right'],283)
        self.assertFalse(report['criteria']['r08b/repeat']['error'])
        self.assertFalse(any(row['repeat']['passed'] for row in report['external'].values()))

    def test_foreign_or_missing_never_restores_a_binding(self):
        import review161 as a
        results = read('audit161')
        self.assertEqual(results['forecasts'],t.SEAL)
        self.assertEqual(results['observation'],a.PIN)
        self.assertFalse(results['independent_task_labels'])
        conditions = results['simulated_assignments']
        self.assertEqual(conditions['delayed']['unbound'],675)
        self.assertEqual(conditions['missing']['unbound'],5889)
        for key,row in conditions.items():
            self.assertEqual(row['n'],row['right']+row['excluded']+row['multiple'])
            if key not in ('intact','delayed'):
                self.assertEqual(row,conditions['missing'])
