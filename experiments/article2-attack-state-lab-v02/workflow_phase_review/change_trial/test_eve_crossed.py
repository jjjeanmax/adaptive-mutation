"""Falsification checks for the second EVE prefix experiment."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
from unittest import TestCase

from . import eve_crossed as x, eve_crossed_score as scoring


class CrossedTests(TestCase):
    def test_exact_metrics(self):
        observations = [(Fraction(1, 4), 1), (Fraction(3, 4), 0)]
        result = scoring.reliability(observations)
        self.assertEqual((result['brier'], result['calibration']), ('9/16', '3/4'))
        result = scoring.reliability([(Fraction(1,2), 1), (Fraction(1,2), 0)])
        self.assertEqual((result['brier'], result['calibration']), ('1/4', '0'))
        self.assertIsNone(scoring.reliability([])['brier'])

    def test_exhaustive_schedule(self):
        jobs = list(x.schedule())
        self.assertEqual(len(jobs), len(set(jobs)))
        self.assertEqual(len(jobs), 432)
        self.assertEqual(Counter(t[2] for t in jobs), {c: 24 for c in x.CASES})
        self.assertEqual(len(set(x.CASES)), 18)

    def test_no_training_overlap_or_postdecision_features(self):
        model = x.Forecast()
        pair = x.archive.s.read(Path(__file__).with_name('eve_crossed_measured')/'frozen.jsonl')[:2]
        row = pair[0]
        self.assertEqual(row['decision'], model.decide(pair, 0, row['tick_ns']))
        # Post-decision conditions are held fixed only for the metadata adapter.
        signature = x.features(row['decision'])
        self.assertEqual(signature, x.features(dict(row['decision'], policy='unused', tick_ns=0,
                                                  phases=[], forecast={}, outcome='retain')))
        row['request']['operation'] = next(iter(model.seen))
        row['parts'][0]['sink']['operation'] = row['request']['operation']
        with self.assertRaisesRegex(ValueError, 'overlap'):
            model.decide(pair, 0, row['tick_ns'])

    def test_frozen_forecasts_and_receiver_outcomes(self):
        folder = Path(__file__).with_name('eve_crossed_measured')
        data = scoring.score(folder)
        self.assertEqual(scoring.encode(data), (folder/'summary.json').read_bytes())
        self.assertEqual((data['delivered_parts'], data['stored_files']), (1536, 168))
        for key in ('own', 'own_and_neighbor'):
            limit = data['exploratory_limits'][key]
            self.assertEqual(limit['max_correct'], 108)
            self.assertEqual(limit['balanced_cells'], limit['groups'])
        for name, result in data['forecasts'].items():
            for level in result['all']['levels']:
                self.assertEqual(level['count'], 2*level['stored'])
            if name != 'base':
                self.assertGreater(Fraction(result['all']['brier']), Fraction(1,4))
        self.assertEqual(data['forecasts']['joint']['unseen']['n'], 48)
        self.assertEqual(data['forecasts']['joint']['all']['brier'], '1089/3136')
