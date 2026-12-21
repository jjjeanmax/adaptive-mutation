from pathlib import Path
from unittest import TestCase

from . import eve_neighbor_score as score, eve_neighbor as n
from ..task_purpose import adjacent


ROOT = Path(__file__).with_name('eve_neighbor_measured')


class NeighborTest(TestCase):
    def setUp(self):
        self.rows = score.s.read(ROOT / 'raw.jsonl')
        self.groups = [n.GROUPS[k] for k, *_ in n.schedule()]

    def test_group_mix_and_legacy_comparison(self):
        self.assertEqual(len(self.groups), 240)
        self.assertEqual(sum(a for a, _ in self.groups), 384)
        self.assertEqual(score.retrospective(ROOT.with_name('eve_purpose_measured')),
                         dict(correct=48, wrong=0, unknown=16))

    def test_exposure_and_coincident_evidence(self):
        data = score.score(ROOT)
        self.assertEqual(data['collisions']['own_and_neighbor']['max_correct'], 96)
        self.assertEqual(data['collisions']['own_and_neighbor']['mixed_rows'], 88)
        self.assertEqual(data['observed_control']['all']['adjacent'],
                         dict(correct=56, wrong=28, unknown=44, late=0, not_observed=0))
        self.assertEqual(data['policies']['agreement']['all']['any_stored'], 8)
        self.assertEqual(data['policies']['adjacent']['all']['any_stored'], 12)
        self.assertTrue(all(len(r['decision']['phases']) == 6 for r in self.rows))

    def test_group_enrollment_cannot_be_substituted(self):
        size, count = self.groups[0]
        self.groups[0] = (size, (count+1) % (size+1))
        with self.assertRaises(ValueError):
            score.s.audit(ROOT, self.rows, sizes=self.groups)

    def test_neighbor_not_reusable_in_another_session(self):
        own, other = self.rows[0]['decision'], self.rows[-1]['decision']
        result = adjacent(own, dict(other, tick_ns=own['tick_ns']))
        self.assertIsNone(result['use'])
        self.assertEqual(result['reason'], 'invalid_group')

    def test_plan_and_outcome_hidden_from_estimator(self):
        for i, row in enumerate(self.rows):
            if row['lane'] == 1:
                group = [self.rows[i-1], row]
                cut = [{key:r[key] for key in ('request', 'reservation', 'probe', 'condition', 'challenge',
                        'start_ns', 'admitted_ns', 'asked_ns', 'available_ns')} for r in group]
                for lane, item in enumerate(group):
                    self.assertEqual(n.decide(cut, lane, item['tick_ns']), item['decision'])

    def test_both_true_and_false_when_neither_slot_exists(self):
        pairs = [r for r in self.rows if r['condition']=='deferred_invert' and r['block']=='mixed']
        self.assertEqual({r['decision']['methods']['adjacent']['use'] for r in pairs}, {'tally', 'retain'})
        self.assertFalse(any(r['probe']['allocated'] for r in pairs))
