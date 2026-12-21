"""Paired renewal outcomes and temporal integrity in the new held-out sessions."""
from unittest import TestCase

from . import eve_renewal_score as renewal


class RenewalArchiveTests(TestCase):
    def test_exact_paired_results(self):
        report = renewal.score()
        self.assertEqual(report, renewal.run.parse((renewal.ROOT/'summary.json').read_bytes()))
        self.assertIsNone(report['corporate_phase_accuracy'])
        self.assertEqual(report['independently_labelled_attack_phases'], 0)
        self.assertEqual(report['totals']['sessions'], 40)
        self.assertEqual(report['totals']['decisions'], 960)
        for group in ('both', 'review', 'queue', 'neither'):
            first = report['live'][group+'_0']
            self.assertEqual((first['strict_retained_on_time'], first['reviewed_retained_on_time']), (40,40))
            for step in (1, 2):
                live = report['live'][f'{group}_{step}']
                self.assertEqual((live['late'], live['revoked'], live['retained']), (0,20,20))
                self.assertEqual(live['reviewed_revoked_q0'], 20 if group == 'neither' else 0)
                self.assertEqual(live['strict_revoked_q0'], 0)
                self.assertEqual(live['reviewed_retained_on_time'], 0 if group == 'queue' else 20)
                n = 20 if group == 'both' and step == 1 else 0
                self.assertEqual(live['strict_retained_on_time'], n)
                self.assertEqual(live['strict_unresolved'], 40-n)
                for arm in ('reviewed','strict'):
                    self.assertEqual(live[arm+'_revoked_flag'], 20 if group in ('review','both') else 0)
                    self.assertEqual(live[arm+'_retained_flag'], 0)

    def test_channels_must_obey_the_registered_schedule(self):
        audit = renewal.audit
        *data, ticks = audit.load(renewal.ROOT, renewal.HASHES)
        record = next(t for t in ticks if t['available_ns'] is not None)
        record['available_ns'] = None
        with self.assertRaisesRegex(ValueError, 'wrong review order'):
            audit.score(*data, ticks, renewal=True)

    def test_no_decision_substitution_in_joint_loss(self):
        audit = renewal.audit
        *data, ticks = audit.load(renewal.ROOT, renewal.HASHES)
        i = list(audit.v.renewal_schedule()).index('neither')
        pred = ticks[12*i+2]['decisions']
        pred['strict'] = pred['reviewed']
        with self.assertRaisesRegex(ValueError, 'decision mismatch'):
            audit.score(*data, ticks, renewal=True)
