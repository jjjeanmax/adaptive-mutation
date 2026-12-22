from collections import Counter
import json
import unittest

from prefix import HERE, load, observe, stamp
from reviews import effects, link, read, results, run, version


class Reports(unittest.TestCase):
    def setUp(self):
        self.rows = load()
        self.heads = json.loads((HERE/'heads.json').read_bytes())
        self.hist = read('reviewed')
        self.reports = read('reports')

    def check_link(self):
        return link(self.rows,self.reports,self.heads,self.hist)

    def test_outcomes(self):
        table,res,checks = run()
        self.assertEqual(len(table),225)
        self.assertEqual(Counter(x[1] for x in res.values()),{'match':38})
        self.assertEqual(Counter(x[0] for x in checks.values()),{'same':16,'different':19,'none':5})
        self.assertEqual(Counter(i for v,i in checks.values()),{True:21,None:19})
        self.assertEqual(Counter(effects().values()),
                         {(True,True,False):4,(True,False,False):3,(False,False,False):3})

    def test_strict_cut_and_tie(self):
        r = self.rows[0]
        events = [dict(time=r['merged'],state=s) for s in ('APPROVED','COMMENTED')]
        cut = stamp(r['merged'])
        self.assertEqual(observe(r['created'],events,cut),('no_review',False,False))
        self.assertEqual(observe(r['created'],events,cut+1),('ambiguous',True,True))

    def test_equal_submission_times_cannot_choose_version(self):
        r = self.rows[0]
        extra = self.hist[0]['reviews'][-1].copy()
        extra[-1] += '1'
        r['reviews'].append(dict(time=extra[0],state=extra[1]))
        self.assertEqual(version(r,self.heads[0][1],self.hist[0]['reviews']+[extra],None)[0],'tie')

    def test_prior_changed(self):
        self.rows[0]['reviews'][-1]['state'] = 'APPROVED'
        with self.assertRaisesRegex(ValueError,'digest'):
            self.check_link()

    def test_report_is_late(self):
        self.reports[0]['created'] = self.reports[0]['merged']
        with self.assertRaisesRegex(ValueError,'report time'):
            self.check_link()

    def test_independent_join(self):
        self.reports[0]['merged'] = self.reports[1]['merged']
        with self.assertRaisesRegex(ValueError,'merge time'):
            self.check_link()

    def test_duplicate(self):
        self.reports[-1] = self.reports[0]
        with self.assertRaisesRegex(ValueError,'reports'):
            self.check_link()

    def test_missing_and_disagree(self):
        self.hist[0]['reviews'].pop()
        self.hist.pop()
        checks = self.check_link()[2]
        self.assertEqual(len(checks),40)
        self.assertEqual(checks[198][0],'inconsistent')
        self.assertEqual(checks[247][0],'unavailable')

    def test_replaced_head(self):
        sample = read('effects')
        sample[0]['reviewed']['head'] = sample[1]['reviewed']['head']
        with self.assertRaisesRegex(ValueError,'binding'):
            results(self.rows,self.hist,json.loads((HERE/'parents.json').read_bytes()),
                    json.loads((HERE/'differences.json').read_bytes()),sample)
