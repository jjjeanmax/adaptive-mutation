"""Confirm the original paired results and reject changes to the observation boundary."""
from unittest import TestCase
from . import eve_probe_score as a


class ProbeArchiveTests(TestCase):
    def test_paired_results(self):
        r = a.score(*a.load())
        self.assertEqual(r, a.run.parse((a.ROOT/'summary.json').read_bytes()))
        self.assertIsNone(r['corporate_phase_accuracy'])
        self.assertEqual(r['independently_labelled_attack_phases'],0)
        self.assertEqual((r['totals']['reads'],r['totals']['decisions'],r['totals']['use_checks']),(1440,2880,480))
        live = r['live']
        for mode,initial,current in [('timely',49,41),('missing',50,39),('neighbor',53,44),('late',51,42)]:
            for arm in a.p.ARMS:
                row = live[mode+'/estimate/'+arm]
                self.assertEqual((row['count'],row['active'],row['ended'],row['revoked']),(120,initial,60-initial,60))
                self.assertEqual((row['notified'],row['false_notices'],row['revoked_q0'],row['late']),(60,0,0,0))
                self.assertEqual(row['active_q0'],initial if arm=='review' or (arm=='probe' and mode=='timely') else 0)
                self.assertEqual(row['ended_q0'],60-initial if arm=='review' else 0)
            use = live[mode+'/use/inspect']
            self.assertEqual((use['count'],use['active'],use['ended'],use['revoked']),(120,current,60-current,60))
            self.assertEqual((use['revoked_q0'],use['ended_q0'],use['late']),(0,0,0))
            self.assertEqual(use['active_q0'],current if mode=='timely' else 0)
        self.assertEqual(live['timely/use/probe']['ended_q0'],8)

    def test_reject_replaced_decision_and_late_receipt(self):
        *inputs,ticks,uses = a.load()
        for change in (dict(checked_ns=0),dict(lane=True),dict(result={})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                a.score(*inputs,ticks,[dict(uses[0],**change),*uses[1:]])
        ticks[2]['probe_status'] = 'edited'
        with self.assertRaisesRegex(ValueError,'decision mismatch'):
            a.score(*inputs,ticks,uses)

    def test_no_late_probe_can_be_backdated(self):
        *inputs,uses = a.load()
        row = next(item for item in uses if item['late_ns'] is not None)
        row['late_ns'] = 1
        with self.assertRaisesRegex(ValueError,'backdated'):
            a.score(*inputs,uses)
