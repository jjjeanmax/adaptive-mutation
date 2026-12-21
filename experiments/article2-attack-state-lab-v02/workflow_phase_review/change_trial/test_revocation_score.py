"""Frozen paired decisions, including the negative control without both updates."""
from unittest import TestCase

from . import eve_revocation_score as audit


class RevocationArchiveTests(TestCase):
    def test_exact_outcomes(self):
        report = audit.score(*audit.load())
        self.assertEqual(report, audit.run.parse((audit.ROOT/'summary.json').read_bytes()))
        self.assertEqual(report['totals']['decisions'], 960)
        self.assertEqual(report['totals']['reads'], 480)
        self.assertIsNone(report['corporate_phase_accuracy'])
        self.assertEqual(report['independently_labelled_attack_phases'], 0)
        for condition in ('healthy', 'delayed', 'neighbor', 'missing'):
            self.assertEqual(report['live'][condition+'_0']['reviewed_retained_on_time'], 40)
            for step in (1, 2):
                live = report['live'][f'{condition}_{step}']
                detected = 20 if condition == 'healthy' or (condition == 'delayed' and step == 2) else 0
                self.assertEqual((live['revoked'], live['retained'], live['late']), (20, 20, 0))
                self.assertEqual(live['original_revoked_q0'], 20)
                self.assertEqual((live['reviewed_revoked_q0'], live['retained_flag']), (0, 0))
                self.assertEqual((live['revoked_flag'], live['reviewed_retained_on_time']), (detected, detected))
                self.assertEqual(live['unresolved'], 40-detected)
                self.assertEqual(report['retrospective_both_lost'][str(step)],
                                 dict(retained_q0=80, revoked_q0=80))

    def test_no_changed_decision(self):
        *inputs, ticks = audit.load()
        ticks[0]['decisions']['reviewed']['phases'] = ['q1']
        with self.assertRaisesRegex(ValueError, 'decision mismatch'):
            audit.score(*inputs, ticks)

    def test_no_ex_post_decision_or_backdated_review(self):
        *inputs, ticks = audit.load()
        for field, stamp in (('received_ns', inputs[0][4]['sent_ns']), ('installed_ns', 0),
                             ('step', False), ('available_ns', ticks[0]['tick_ns'])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.score(*inputs, [dict(ticks[0], **{field: stamp}), *ticks[1:]])
        first = next(row for row in ticks if row['available_ns'] is not None)
        first['available_ns'] = first['tick_ns']
        with self.assertRaisesRegex(ValueError, 'wrong review order'):
            audit.score(*inputs, ticks)
