from copy import deepcopy
import unittest

from audit import BASE, INDEX, AGE, archive, counts, verify
from symmetry import study
from adapter import consume, estimate, update
from workflow_phase_review.task_bound_product import possible


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs,*cls.tables = archive(BASE/'observed')
        cls.sample = next(p for p in cls.pairs if p[0][0:5]==[3,'intact',0,1,1])

    def test_both_pinned_series(self):
        for name in INDEX:
            pairs,*tables = archive(BASE/name)
            seen = set()
            rows = [r for pair in pairs for r in verify(*pair,*tables,seen)]
            self.assertEqual(counts(rows),(5120,960,960,3200))
            self.assertEqual(counts(rows,'open'),(5120,0,0,5120))
            self.assertEqual(counts(rows,'complete'),(5120,0,0,5120))
            self.assertEqual(counts(rows,'two'),(5120,1920,1920,1280))
            self.assertEqual(counts(rows,'priority'),(5120,1920,1920,1280))
            self.assertTrue(all(r['initial_ns']<r['final_ns']<AGE for r in rows))
            for equal,correct in [(0,640),(1,0)]:
                subset = [r for r in rows if r['critical'] and r['equal']==equal
                          and r['fault'] in ('intact','mandate')]
                self.assertEqual(counts(subset,'two'),(640,correct,0,640-correct))
            for mode,ok in [('intact',480),('common',0)]:
                switched = [r for r in rows if r['revise'] and r['fault']==mode]
                self.assertEqual(counts(switched,'agree','initial'),(640,480-ok,ok,160))
                self.assertEqual(counts(switched),(640,ok,480-ok,160))

    def test_loss_location_not_a_predictor(self):
        table = [(0,'q3',10,20),(1,'q3',10,21)]
        for lost in ([None,10],[10,None]):
            self.assertEqual(possible(table,dict(draft=10,reset=10,probes=lost)),[])
        self.assertEqual(possible(table,dict(draft=10,reset=10,probes=[20,None])),[(0,'q3')])
        self.assertEqual(possible(table,dict(draft=10,reset=10,probes=[None,21])),[(1,'q3')])

    def test_matched_projections(self):
        expected = {'observed': (1532,1008,3064,1261),
                    'observed_mtd': (1531,1004,3062,1257)}
        for node in INDEX:
            reports = study(BASE/node)
            for keep, report in reports.items():
                keys, pure, forced, cap = expected[node] if keep else (1000,0,2560,253)
                self.assertEqual(report,dict(block_keys=keys,pure=pure,tied=5120-pure,
                                             forced=forced,exclusion_budget=253,
                                             cap=cap,required=4098))

    def test_inconsistent_changes(self):
        table = [(0,'q1',10,20),(1,'q1',11,21)]
        self.assertEqual(possible(table,dict(draft=10,reset=10,probes=[None,21])),[])
        for bad in ([None,None],[False,None],[10],None):
            with self.assertRaises(ValueError):
                possible(table,dict(draft=10,reset=10,probes=bad))

    def test_message_reuse(self):
        packet = dict(id=['t'],round=1,tick=5,issued=6,answers={'agree':['q0']})
        for key,number,stamp in [(['s'],1,7),(['t'],2,7),(['t'],1,11)]:
            self.assertEqual(len(consume(packet,key,number,1,stamp,10)['agree']),6)

    def test_second_cut_does_not_change_initial(self):
        log = deepcopy(self.sample[1])
        info = deepcopy(log['info'])
        second = update(log['info'],log['changes'],log['cut'],log['initial']['issued'])
        self.assertEqual(log['info'],info)
        self.assertNotEqual(estimate(info,log['initial']['tick'],AGE),
                            estimate(second,log['final']['tick'],AGE))

    def rejects(self,edit):
        data = deepcopy(self.sample)
        edit(*data[1:])
        with self.assertRaises(ValueError):
            verify(*data,*self.tables,set())

    def test_modified_use(self):
        self.rejects(lambda l,r,a:r['usage'][0][1].__setitem__(1,-1))

    def test_application_time(self):
        self.rejects(lambda l,r,a:a[0]['final'].update(applied=a[0]['written']))

    def test_forged_mandate(self):
        self.rejects(lambda l,r,a:l['info']['rows'][0]['mandate'].update(slot=99))

    def test_changed_task(self):
        self.rejects(lambda l,r,a:l['changes'][0]['echo'].__setitem__(2,'another'))

    def test_backdated_change(self):
        self.rejects(lambda l,r,a:l['changes'][0].update(drafted=l['initial']['issued']))
