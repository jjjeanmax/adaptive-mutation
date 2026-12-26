"""Regression checks for the passive family-blocked archive analysis."""
from pathlib import Path
import unittest

import transfer172 as t
from phase_request_series import Intake, Query, Link


def item(i,verb='GET',service=1,before='a',after='a'):
    return i, Intake(Query(str(i),before,1234+i,verb),service), Link(str(i),after)


class Transfer(unittest.TestCase):
    def test_receipt_not_current_evidence(self):
        def observe(groups,hidden=()):
            return dict(t.histories(groups,hidden))
        a,b = item(0),item(1,'POST',3)
        trail = (5,[item(2)])
        x = observe([(1,[a,b]),trail])
        self.assertEqual(x,observe([(1,[b,a]),trail]))
        self.assertEqual(x[1]['m63'],{('POST',)})
        self.assertEqual(x[2]['m63'],{('POST','GET','GET'),('GET','POST','GET')})
        rotated = observe([(1,[a,item(1,'POST',3,after='z')]),
                           (5,[item(2,before='z',after='z')])])
        self.assertEqual(x[1],rotated[1])
        self.assertEqual(rotated[2]['m63'],{('GET','POST','GET')})
        self.assertEqual(observe([(1,[a]),trail],{0})[2]['s63'],{((None,None),('GET',0))})

    def test_horizon(self):
        groups = [(i,[item(i,'GET' if i else 'POST')]) for i in range(65)]
        x = dict(t.histories(groups,()))
        self.assertEqual(x[63]['m63'],{('POST',)+('GET',)*63})
        self.assertEqual(x[64]['m63'],{('GET',)*64})
        self.assertEqual(x[63]['m31'],{('GET',)*32})

    def test_held_labels_do_not_vote(self):
        rows = [[1,2,3],[1,2],[2,3,4],[1,2,3,4]]
        labels = [[0,0,3],[5,3],[3,5,4],[1,2,2,4]]
        held = {0,1}
        table = t.fit(rows,labels,held)
        labels[0][:] = [5,5,5]
        self.assertEqual(t.fit(rows,labels,held),table)
        self.assertEqual(table,{1:{1:1},2:{3:1,2:1},3:{5:1,2:1},4:{4:2}})
        self.assertEqual(t.rule(table[3]),t.ALL)
        self.assertEqual(t.rule(table[4]),16)
        with self.assertRaises(ValueError):
            t.score_folds(rows,labels,[[0],[0],[2,3]])

    def test_paired_runs(self):
        rows,labels = [[0],[0],[1],[1]],[[3],[3],[5],[5]]
        samples = t.total(t.score_folds(rows,labels,[[0],[1],[2],[3]]))
        pairs = t.total(t.score_folds(rows,labels,[[0,1],[2,3]]))
        for q in (3,5):
            self.assertEqual(samples[q][:4],[2,2,0,0])
            self.assertEqual(pairs[q][:4],[2,0,0,2])

    def test_report_and_totals(self):
        d = t.s.read('transfer172')
        for path in (Path(t.__file__), Path(t.x.__file__)):
            self.assertEqual(t.digest(path),d['pins'][path.name])
        self.assertEqual(sorted(len(g) for g in d['groups']['family']),[2]*6)
        for tag,groups in d['family'].items():
            self.assertEqual(t.total(groups),d['scores'][tag])
            self.assertEqual(sum(group[5][0]>0 for group in groups),2)
            self.assertEqual(sum(group[3][0]>0 for group in groups),4)
        for matrix in d['scores'].values():
            self.assertEqual(sum(row[0] for row in matrix),6088)
            for n,right,excluded,unseen,p3,p5 in matrix:
                self.assertLessEqual(right+excluded+unseen,n)
                self.assertLessEqual(p3+p5,right+excluded)
        scores = d['scores']
        self.assertEqual(scores['clean/s31/run'][5][:4],[77,50,13,11])
        self.assertEqual(scores['clean/s31/family'][5][:4],[77,18,15,43])
        self.assertEqual(d['hindsight_35']['clean/s63']['max_correct'],429)
        self.assertEqual(sum(scores['clean/s63/family'][q][3] for q in (3,5)),429)


if __name__=='__main__':
    unittest.main()
