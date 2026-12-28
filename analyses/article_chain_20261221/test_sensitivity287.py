"""Boundary checks without raw observations or external packages."""
from copy import deepcopy
import json
import unittest

import pilot_sensitivity287 as study


def e(t, delay=1):
    return {'occurred_ns':t*study.MS,'received_ns':(t+delay)*study.MS,'bytes':100}


def fixture():
    return dict(session='trialsession', until_ns=840*study.MS, tasks=[
        dict(task='firsttask000', complete=True, events=[e(210),e(610)]),
        dict(task='secondtask00', complete=True, events=[e(121),e(142),e(164),e(225),e(652)])])


class Integrity(unittest.TestCase):
    def test_only_first_record_and_preserve_clocks(self):
        p = fixture()
        saved = deepcopy(p)
        variants = study.packets(p,'secondtask00')
        self.assertEqual(list(variants),[17,19,21,23])
        for gap,pkt in variants.items():
            first = pkt['tasks'][1]['events'][0]
            self.assertEqual(first,e(142-gap))
            pkt['tasks'][1]['events'][0] = saved['tasks'][1]['events'][0]
            self.assertEqual(pkt,saved)
        self.assertEqual(p,saved)

    def test_no_tick_boundary_crossing(self):
        self.assertEqual(study.shift([e(149),e(172)],23)[0],e(149))
        self.assertIsNone(study.shift([e(147),e(172)],23))  # registration 148 -> 150
        self.assertIsNone(study.shift([e(149,2),e(174)],23))  # occurrence 149 -> 151

    def test_order_and_deadline(self):
        self.assertIsNone(study.shift([e(100,19),e(127)],19))
        self.assertIsNone(study.shift([e(105),e(121)],23))
        self.assertEqual(study.shift([e(105),e(121)],21)[0],e(100))
        self.assertIsNone(study.shift([e(119),e(141),e(799)],21))
        self.assertIsNone(study.shift([e(119),e(118)],21))
        self.assertIsNone(study.shift([e(119),e(141)],0))

    def test_common_support_and_second_task(self):
        p = fixture()
        p['tasks'][1]['events'][0] = e(118,17)
        self.assertIsNone(study.packets(p,'secondtask00'))
        p = fixture()
        p['tasks'][0]['events'][0] = e(126)
        self.assertIsNone(study.packets(p,'secondtask00'))
        p = fixture()
        p['tasks'][1]['complete'] = False
        self.assertIsNone(study.packets(p,'secondtask00'))

    def test_signature(self):
        v = dict(seq=1,event='part',part=1,status=200,tick=2,payload_bytes=258)
        sig = lambda e: study.signature({'records':[e]})
        self.assertEqual(sig(v),sig(dict(v,seq=5)))
        for k in ('event','part','status','tick','payload_bytes'):
            self.assertNotEqual(sig(v),sig(dict(v,**{k:0})))

    def test_counts(self):
        data = json.loads(study.OUT.read_bytes())
        arch = data['archive']
        self.assertEqual(arch['matched_tasks'],288)
        self.assertEqual(data['series']['ongoing']['label_changes'],15)
        self.assertEqual(data['series']['completed']['label_changes'],0)
        n = sum(arch.get('ineligible/'+k,0) for k in ('q0','set'))
        for series in data['timing'].values():
            m = series['outcomes']['paired']
            n += m
            for key in ('17-19','19-21','21-23'):
                self.assertEqual(sum(v for k,v in series[key].items() if '->' in k),m)
        self.assertEqual(n,72)
        self.assertIsNone(data['accuracy'])
        self.assertIsNone(data['elapsed'])

    def test_paired_contrasts(self):
        data = json.loads(study.OUT.read_bytes())
        groups = list(data['timing'].values())
        self.assertEqual(sum(v['outcomes']['paired'] for v in groups),61)
        for field, counts in [('changed_label',[0,46,0]),
                              ('changed_current',[0,0,0]),
                              ('changed_interval',[0,47,0])]:
            self.assertEqual([sum(v[k][field] for v in groups)
                              for k in ('17-19','19-21','21-23')],counts)
        for v in groups:
            self.assertEqual(v['19-21']['changed_label'],v['19-21']['q0->set'])
            for gap in ['original',*study.GAPS]:
                self.assertEqual(v['outcomes'][f'{gap}/current/0'],v['outcomes']['paired'])


if __name__ == '__main__':
    unittest.main()
