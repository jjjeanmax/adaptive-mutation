import dataclasses
import itertools
import json
import unittest

import score242d as s
from live242d import WorkerInstance, MODES


class Stub:
    def open_frame(self, **kw):
        self.opened = type('Allocation',(),kw)()
        return self.opened

    def observe(self, **kw):
        self.observed = kw

    def usable(self, **kw):
        self.presented = kw
        return kw['frame'] is self.opened

    def retire(self,frame,at):
        self.opened = None
        return True


class InstanceTest(unittest.TestCase):
    def setUp(self):
        self.tick = itertools.count(100).__next__
        self.obj = tuple(range(20))
        self.model = Stub()
        self.worker = WorkerInstance(self.model,self.obj,self.tick,slot='a',generation=1)

    def test_self_observed(self):
        log = []
        self.worker.execute('t',lambda stamp:log.append('issue'),lambda a:log.append(a))
        self.assertEqual(log[0],'issue')
        self.assertIs(log[1],self.obj)
        self.assertIs(self.model.observed['operand'],self.obj)
        receipt = self.worker.apply('t',10,500,log.append)
        self.assertTrue(receipt.applied)
        self.assertIs(self.model.presented['operand'],self.obj)
        self.assertIs(self.model.presented['frame'],self.model.observed['frame'])
        self.assertIs(log[2],self.obj)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            self.worker._operand = tuple(range(20))

    def test_missing_and_retired(self):
        log = []
        new = WorkerInstance(self.model,self.obj,self.tick)
        self.assertFalse(new.apply('t',10,500,log.append).applied)
        self.assertFalse(self.worker.apply('t',10,90,log.append).applied)
        self.assertFalse(self.worker.apply('t',300,500,log.append).applied)
        self.assertTrue(self.worker.retire())
        self.assertFalse(self.worker.apply('t',10,500,log.append).applied)
        self.assertEqual(log,[])

    def test_shared(self):
        before = self.model.opened
        other = WorkerInstance(self.model,self.obj,self.tick,slot='b',generation=1)
        self.assertIsNot(before,self.model.opened)
        self.assertIs(before.operand,self.model.opened.operand)
        self.assertIs(other.current(lambda a:a),self.obj)


class Measurements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.load()
        cls.results = s.score(cls.data)
        cls.counts = cls.results['counts']

    def test_replay(self):
        saved = json.loads(s.OUT.read_bytes())
        self.assertEqual(saved.pop('archive'),s.digest(s.DEST))
        self.assertEqual(saved.pop('program'),s.digest(s.x.Path(s.__file__)))
        self.assertEqual(self.results,saved)
        self.assertEqual(sum(len(r['rows']) for r in self.data['runs']),1518)

    def test_paired(self):
        d = self.results['changes']['original']
        self.assertEqual((d['correct_gained'],d['wrong_lost'],d['right_gained'],d['foreign_lost']),
                         (24,12,12,6))
        self.assertEqual((d['correct_lost'],d['wrong_gained'],d['right_lost'],d['foreign_gained']),
                         (0,0,0,0))
        c = self.results['changes']['unchanged']
        self.assertEqual(c['n'],204)
        self.assertTrue(all(v==0 for k,v in c.items() if k!='n'))

    def test_registration_boundary(self):
        c = self.counts
        for mode in MODES:
            self.assertEqual(c['misregistered_intent'][mode]['unknown'],12)
            self.assertEqual(c['misregistered_0'][mode]['wrong'],6)
            self.assertEqual(c['misregistered_1'][mode]['unknown'],6)
            self.assertEqual(c['misregistered_close_1'][mode]['foreign'],6)
            self.assertEqual(c['misregistered_close_0'][mode]['full'],6)
        for run in self.data['runs']:
            if run['case']=='misregistered_close':
                self.assertEqual(run['rows'][-1]['at_issue']['who'],3)
                self.assertEqual(run['rows'][-1]['feedback'],2)

    def test_shared_and_retirement(self):
        c = self.counts
        for k in MODES:
            self.assertEqual(c['joint'][k]['right'],6)
            self.assertEqual(c['joint'][k]['unique_right'],0)
            self.assertEqual(c['hidden'][k]['actual_use'],0)
            self.assertEqual(c['reopen'][k]['actual_use'],0)
            self.assertEqual(c['actual_first'][k]['full'],90)
            self.assertEqual(c['sender_0'][k]['full'],138)
            self.assertEqual(c['targets'][k]['timely'],276)

    def test_changed_observation_or_result(self):
        for mode in MODES:
            data = s.load()
            data['runs'][0]['rows'][-1]['actions'][mode][-1] += 1
            with self.assertRaises(ValueError):
                s.score(data)
        for name in ('at_issue','at_use'):
            data = s.load()
            data['runs'][0]['rows'][0][name]['who'] += 1
            with self.assertRaises(ValueError):
                s.score(data)
        data = s.load()
        data['runs'][0]['rows'][0]['predictions']['worker']['entry'] = 1
        with self.assertRaises(ValueError):
            s.score(data)
