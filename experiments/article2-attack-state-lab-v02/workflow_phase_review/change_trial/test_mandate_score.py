"""Checks on the pinned EVE journals; no network or private inputs."""
from unittest import TestCase
from . import eve_mandate_score as analysis


class MandateArchiveTests(TestCase):
    def test_exact_paired_outcomes(self):
        report = analysis.score(*analysis.load())
        self.assertEqual(report['totals']['ticks'], 640)
        self.assertEqual(report['totals']['reads'], 960)
        self.assertEqual(report['pairs']['by_scope'], dict(both_in=35,both_out=35,mixed=90))
        self.assertEqual(report['independently_labelled_attack_phases'], 0)
        self.assertIsNone(report['corporate_phase_accuracy'])
        for step, routine, flagged, pairs in (('first',44,36,22),('second',85,75,45)):
            rows = [r for g,r in report['observed'].items() if g.endswith(step)]
            def total(name):
                return sum(r[name] for r in rows)
            self.assertEqual((total('in'), total('out'), total('late')), (160,160,0))
            self.assertEqual((total('serial_q0_out'), total('scoped_q0_out')), (160,0))
            self.assertEqual(total('outside_flag_in'), 0)
            self.assertEqual(total('outside_flag_out'), flagged)
            self.assertEqual(total('scoped_timely_q0_in'), routine)
            self.assertEqual(total('both_scopes_resolved'), pairs)
            self.assertEqual(total('discordant_pairs'), 90)
            for name in ('missing','neighbor'):
                self.assertEqual(report['observed'][name+'_'+step]['invalid_or_unavailable'], 80)

    def test_exclude_backdating_and_relabelling(self):
        calls, journal, grants, mandates, ticks = analysis.load()
        for field, value in (('tick_ns', 0), ('available_ns', ticks[0]['tick_ns']),
                             ('installed_ns',0), ('step',False), ('received_ns',calls[4]['sent_ns'])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                analysis.score(calls, journal, grants, mandates, [dict(ticks[0], **{field:value}), *ticks[1:]])
        ticks[0]['decisions']['scoped']['phases'] = ['q0']
        with self.assertRaisesRegex(ValueError,'decision mismatch'):
            analysis.score(calls, journal, grants, mandates, ticks)
