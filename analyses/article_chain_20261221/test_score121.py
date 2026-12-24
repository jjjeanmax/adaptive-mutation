"""Paired, time and calibration checks for the passive comparisons."""
from copy import deepcopy
from unittest import TestCase
import calibrate121 as cal
import ci121
import score121 as s


def cohort():
    return {k:{i:dict.fromkeys(s.pairs.FIELDS,0) for i in range(3)} for k in s.ALL}


class PairTests(TestCase):
    def test_exact_membership(self):
        a,b=cohort(),cohort()
        for block,index in ((a,0),(b,1)):
            block['mix'][index]['guaranteed']=1
        self.assertEqual(s.tally(a,b)['guaranteed']['mix'],
                         dict(single=1,bursts=1,joint=0,gained=0,lost=0))

    def test_all_methods_have_same_pairs(self):
        a,b=cohort(),cohort()
        b['mix'][4]=b['mix'].pop(1)
        with self.assertRaisesRegex(ValueError,'membership'):
            s.tally(a,b)

    def test_wrong_methods(self):
        a,b=cohort(),cohort()
        a['chain']=a.pop('veto')
        with self.assertRaisesRegex(ValueError,'membership'):
            s.tally(a,b)

    def test_compare_to_renew(self):
        a,b=cohort(),cohort()
        for table in (a,b):
            table['renew'][0]['timely']=1
            table['mix'][1]['timely']=1
        row=s.tally(a,b)['timely']['mix']
        self.assertEqual((row['gained'],row['lost'],row['joint']),(1,1,1))

    def test_final_unknown_overrides(self):
        q=list(s.visible([(10,11,2),(12,14,6),(11,15,4)],(11,14,15,12+s.DUE)))
        self.assertEqual(q,[(10,11,2),(12,14,6),(12,14,6),None])


class ProbabilityTests(TestCase):
    def test_unscaled(self):
        p=[.5]+[.1]*5
        a=cal.metrics([(p,0)],2)
        self.assertAlmostEqual(a['before']['brier'],(1-25/30)**2+5*(1/30)**2)
        self.assertAlmostEqual(a['after']['brier'],.30)

    def test_bins(self):
        values=[([x]+[(1-x)/5]*5,0) for x in (.79,.8,.9,.95,.99)]
        a=cal.metrics(values,1)
        self.assertEqual([v['right'] for v in a['bands']],[1]*5)
        self.assertAlmostEqual(a['before']['log_loss'],a['after']['log_loss'])

    def test_missing_is_not_a_class(self):
        self.assertEqual(cal.metrics([],1),dict(n=0))
        with self.assertRaisesRegex(ValueError,'probability'):
            cal.metrics([([1/6]*6,6)],1)

    def test_invalid_probability(self):
        with self.assertRaisesRegex(ValueError,'probability'):
            cal.metrics([([.3]*6,2)],1)


class ReplayTests(TestCase):
    def test_scored_codes_from_independent_probability_replay(self):
        for mode,run in s.z.read('summary121')['modes'].items():
            saved=s.z.read(mode+'121_calibration')
            self.assertEqual(saved['trace'],run['trace'])
            for name,groups in saved['models'].items():
                grid=run['results'][name]['grid']['total']
                high=groups['all']['bands'][1:]
                self.assertEqual(grid['correct'],sum(row['right'] for row in high))
                self.assertEqual(grid['wrong'],sum(row['n']-row['right'] for row in high))
                self.assertEqual(sum(saved['population'][k] for k in ('slow_early','slow_rest')),34272)

    def test_saved_denominators(self):
        for v in s.z.read('summary121')['modes'].values():
            self.assertEqual(v['extra_ns']['n'],103032)
            self.assertEqual(set(v['results']),set(s.ALL))
            for k,d in v['results'].items():
                a=d['grid']['total']
                self.assertEqual(sum(a[n] for n in ('wrong','correct','uncertain','absent')),102816)
                self.assertEqual(d['alerts']['routine'],36)
                self.assertEqual(sum(e['n'] for e in v['diagnostics'][k]['transitions']),2594)

    def test_block_if_more_wrong(self):
        v=s.z.read('summary121')['modes']['single']
        self.assertEqual(s.gate(v['results'],v['exposure'],v['diagnostics']),v['gate'])
        self.assertFalse(v['gate']['conditions']['no_more_wrong_vs_ten'])
        self.assertFalse(v['gate']['passed'])

    def test_new_alarm_blocks_replacement(self):
        v=s.z.read('summary121')['modes']['single']
        details=deepcopy(v['diagnostics'])
        details['mix']['new_alarms_vs_ten']=1
        self.assertFalse(s.gate(v['results'],v['exposure'],details)['conditions']['no_new_alarms_vs_ten'])

    def test_unordered_seconds(self):
        v=s.z.read('ci121_result')
        report=ci121.summary(v['rows'],v['jobs'])
        self.assertEqual(report,v)
        r=report['replay']
        self.assertEqual(r['wrong_final_if_last_record_wins_max']-r['wrong_final_if_last_record_wins_min'],
                         v['jobs']['same_second'])

    def test_incomplete_totals(self):
        v=s.z.read('ci121_result')
        v['jobs']['in_order']-=1
        with self.assertRaisesRegex(ValueError,'partition'):
            ci121.summary(v['rows'],v['jobs'])
