"""Paired early termination and unchanged grants require separate denominators."""
from unittest import TestCase
from . import eve_early_score as a


class EarlyTests(TestCase):
    def test_notice_replay_keeps_phase_and_original_reason(self):
        trial = a.score(*a.load(), notices=True)
        self.assertTrue(trial['retrospective'])
        self.assertFalse(trial['original_time_measured_for_notice'])
        for label, row in trial['groups'].items():
            for arm in ('reviewed','strict'):
                self.assertEqual(row[arm+'_notice'], row['n'] if 'revoked' in label else 0)

    def test_outcomes(self):
        report = a.score(*a.load())
        self.assertEqual(report, a.run.parse((a.ROOT/'summary.json').read_bytes()))
        self.assertEqual(report['totals']['sessions'], 80)
        self.assertEqual(report['totals']['reads'], 960)
        self.assertIsNone(report['corporate_phase_accuracy'])
        self.assertEqual(report['independently_labelled_attack_phases'], 0)
        live = report['live']
        for k,n,old,new in [('initial',320,320,320),('visible_retained_running',35,35,35),
                            ('visible_retained_ended',45,0,0),('lost_retained_running',44,44,0),
                            ('lost_retained_ended',36,36,0),('visible_revoked_running',45,0,0),
                            ('visible_revoked_ended',35,0,0),('lost_revoked_running',36,0,0),
                            ('lost_revoked_ended',44,0,0)]:
            row = live[k]
            self.assertEqual((row['n'],row['reviewed_timely'],row['strict_timely'],row['late']), (n,old,new,0))
            for arm, singles in [('reviewed',old),('strict',new)]:
                self.assertEqual(row[arm+'_unknown'], n-singles)
                self.assertEqual(row[arm+'_mismatch'], n if k.startswith('visible') and k.endswith('ended') else 0)
                self.assertEqual(row[arm+'_flag'], n if 'revoked' in k and k != 'visible_revoked_ended' else 0)

    def test_order_must_be_verified_from_service(self):
        calls, journal, grants, mandates, ticks = a.load()
        with self.assertRaises(ValueError):
            a.revocation_journal.verify(calls,journal,grants,mandates)
        journal[7]['parts'] = calls[7]['reply']['parts'] = 1
        with self.assertRaises(ValueError):
            a.score(calls,journal,grants,mandates,ticks)

    def test_no_late_or_replaced_answers(self):
        *inputs, ticks = a.load()
        row = ticks[2]
        arrival = row['available_ns']
        row['available_ns'] = row['tick_ns']
        with self.assertRaisesRegex(ValueError, 'review out of order'):
            a.score(*inputs,ticks)
        row['available_ns'] = arrival
        row['decisions']['reviewed']['phases'] = ['q1']
        with self.assertRaisesRegex(ValueError,'decision mismatch'):
            a.score(*inputs,ticks)
