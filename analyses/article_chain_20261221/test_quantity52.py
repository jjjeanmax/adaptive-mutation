"""Observed inputs only. No plan, simulation flags, or labels needed by compare()."""
from copy import deepcopy
import json
import unittest

from quantity52 import DATA, compare, stress


def candidate():
    with (DATA/'internal/events.jsonl').open(encoding='utf-8') as stream:
        for line in stream:
            event = json.loads(line)
            res, data = event['result'], event['obs']
            args = (data, res['review'], res['effect'], res['need'], res['reply']['answer']['tick'])
            if compare(*args)[1] is not None:
                return args, res['reply']['answer']
    raise AssertionError('no quantity conflict')


class Quantity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = candidate()

    def setUp(self):
        self.args, self.old = deepcopy(self.inputs)
        self.need = self.args[3]

    def test_only_widen_on_disagreement(self):
        new, units = compare(*self.args)
        self.assertLess(set(self.old['phases']), set(new['phases']))
        self.assertIn('q0', new['phases'])
        self.assertEqual(len(new['phases']), 2)
        self.assertEqual(new['tick'], self.old['tick'])
        self.assertNotEqual(units, self.need['hold']['units'])
        self.assertIs(new['automatic_defender_action_authorized'], False)
        self.assertEqual((self.args, self.old), self.inputs)

    def test_correlated_fault_preserves_the_original_error(self):
        _, units = compare(*self.args)
        self.assertEqual(stress(*self.args, units), self.old)
        self.assertEqual((self.args, self.old), self.inputs)

    def test_withdrawn_or_future_evidence_never_supports_a_singleton(self):
        self.need['hold']['revoked'] = True
        self.assertGreater(len(compare(*self.args)[0]['phases']), 1)
        self.need['hold']['revoked'] = False
        self.need['at'] = self.args[-1]
        self.assertGreater(len(compare(*self.args)[0]['phases']), 1)

    def test_foreign_or_missing_records_cannot_trigger_a_quantity_decision(self):
        self.need['plan']['part'] = 3
        self.assertIsNone(compare(*self.args)[1])
        self.need['plan'] = None
        self.assertIsNone(compare(*self.args)[1])
        self.need['hold'] = None
        self.assertGreater(len(compare(*self.args)[0]['phases']), 1)

    def test_quantity_boolean_not_accepted_as_one(self):
        self.need['hold']['units'] = True
        self.assertIsNone(compare(*self.args)[1])

    def test_no_order_never_reconstructed_from_two_votes(self):
        obs, review, effect, need, tick = self.args
        new, conflict = compare(obs, None, effect, need, tick)
        self.assertIsNone(conflict)
        self.assertGreater(len(new['phases']), 1)
        self.assertIs(new['automatic_defender_action_authorized'], False)
