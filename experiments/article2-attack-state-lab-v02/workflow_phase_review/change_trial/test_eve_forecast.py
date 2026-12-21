from fractions import Fraction
from unittest import TestCase

from . import eve_forecast as f


class DeliveryForecastTest(TestCase):
    def test_fractional_metrics(self):
        summary = f.metrics([('1/2', True), ('1/2', False), ('1/4', False)])
        self.assertEqual(summary['brier'], '3/16')
        self.assertEqual(summary['gap'], '1/12')
        self.assertEqual(summary['completed'], 1)

    def test_smoothing_and_fallback(self):
        model = f.Forecast()
        self.assertEqual(len(model.train_tasks), 256)
        self.assertEqual(model.model[()], Fraction(93, 258))
        answer = model.predict('control', 'q2', False)
        self.assertEqual(answer['policy_and_estimate'], '49/66')
        self.assertEqual(answer['policy'], answer['policy_and_estimate'])

    def test_cannot_read_future_from_estimate(self):
        model = f.Forecast()
        self.assertEqual(model.predict('registered', 'q3', True), model.predict('registered', 'q0', True))
        self.assertNotEqual(model.predict('retry', 'q0', False), model.predict('retry', None, False))

    def test_fixed_size(self):
        groups = list(f.schedule())
        self.assertEqual(len(groups), 144)
        self.assertEqual(sum(block == 1 for block, *_ in groups), 64)
