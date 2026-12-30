"""Passive two-task diagnostic, with invalid inputs and shared faults."""
import unittest
from copy import deepcopy

from .task_capacity import AGE
from .task_continuation import ALL
from .task_journal import charges, journal_target, slots


class TestTaskJournal(unittest.TestCase):
    def setUp(self):
        a = list('abcdegh')
        b = a.copy()
        b[3] = 'other'
        self.keys = [a, b]
        self.units = ['u', 'v']
        self.costs = [1, 1]
        self.copy = dict(attempt=a, version=2, at=105, page=['e', 'from_a_to_b'],
                         base=1, bits=[True, True, False, False])
        self.entry = [100, dict(accounts=self.units, sizes=self.costs, before=[10, 10],
                                after=[9, 9], targets=self.units,
                                entry=dict(attempts=self.keys, revision=2, delta=[1, 1]))]
        self.pair = []
        for k in self.keys:
            ref = dict(attempt=k, transfer='t', revision=2)
            receipt = dict(ref, active=True, unit='v')
            self.pair.append(dict(attempt=k, eligible=self.units, destination='u',
                                  fixed=False, tied=False, received=99, size=1, queue=self.units,
                                  change=[91, dict(attempt=k, old=1, new=2, reverse=False)],
                                  pool=[91, self.entry[1]['entry']],
                                  receipts=[[70, 'dispatch', ref], [80, 'accepted', receipt],
                                            [90, 'reread', receipt]]))
        self.ledger = [dict(attempt=a, revision=2, allowed=self.units),
                       dict(attempt=b, revision=2, allowed=['v'])]
        self.frame = dict(keys=self.keys, units=self.units, stamp=95, ledger=self.ledger,
                          receipts=[None, None], destination=['u', 'u'])

    def pool(self):
        return charges(self.pair, 0, self.entry, self.copy, 100, 105, exercise=True)

    def slot(self, entry=None):
        data = [95, self.ledger] if entry is None else entry
        return slots(self.frame, 0, data, self.copy, 100, 105, exercise=True)

    def test_explicit_profile_only(self):
        for result in (charges(self.pair, 0, self.entry, self.copy, 100, 105),
                       slots(self.frame, 0, [95, self.ledger], self.copy, 100, 105)):
            for out in result.values():
                self.assertEqual(list(ALL), out['phases'])
                self.assertFalse(out['automatic_defender_action_authorized'])

    def test_same_total_different_assignments(self):
        out = self.pool()
        self.assertEqual(['q0', 'q3'], out['aggregate']['phases'])
        self.assertEqual(['q0'], out['exact']['phases'])
        self.assertEqual(['q0', 'q3'], out['no_revision']['phases'])
        self.assertEqual(['q0', 'q3'], out['no_bill']['phases'])
        self.assertEqual(['q0'], out['no_acceptance']['phases'])

    def test_common_fault_and_lost_amendment(self):
        self.entry[1]['targets'] = ['v', 'u']
        out = self.pool()
        self.assertEqual(['q0', 'q3'], out['exact']['phases'])
        self.assertEqual(['q3'], out['direct']['phases'])
        self.assertEqual(['q0', 'q3'], out['veto']['phases'])
        self.pair[0]['change'] = None
        self.assertEqual(['q3'], self.pool()['veto']['phases'])
        self.assertEqual(['q0', 'q3'], self.pool()['exact']['phases'])

    def test_billing_invalid(self):
        for field, value in [('after', [10, 9]), ('sizes', [1, True]), ('accounts', ['v', 'u']),
                             ('targets', ['u', 'x']), ('targets', ['v', 'v']), ('other', 2)]:
            entry = deepcopy(self.entry)
            entry[1][field] = value
            self.assertIsNone(journal_target(self.keys, self.units, self.costs, entry, 0, 105).unit)
        for field, value in [('revision', 1), ('revision', 2.), ('attempts', self.keys[::-1]),
                             ('delta', [1, True]), ('delta', [0, 2])]:
            entry = deepcopy(self.entry)
            entry[1]['entry'][field] = value
            self.assertIsNone(journal_target(self.keys, self.units, self.costs, entry, 0, 105).unit)

    def test_billing_strict_time(self):
        for tick in (99, 100, 100 + AGE, 101 + AGE, True):
            self.assertIsNone(journal_target(self.keys, self.units, self.costs, self.entry, 0, tick).unit)
        for i in [True, -1, 2]:
            self.assertIsNone(journal_target(self.keys, self.units, self.costs, self.entry, i, 105).unit)

    def test_full_channel_and_dropped_row(self):
        self.assertEqual(['q0'], self.slot()['source']['phases'])
        self.assertEqual(['q0', 'q3'], self.slot()['missing_row']['phases'])
        self.ledger[1]['allowed'] = self.units
        self.assertEqual(['q0', 'q3'], self.slot()['source']['phases'])

    def test_wrong_slot_unusable(self):
        for stamp, value in [(105, self.ledger), (106, self.ledger), (91, self.ledger[:1]),
                             (91, self.ledger[::-1]), (90, self.ledger[:1]*2),
                             (96, [self.ledger[0], dict(self.ledger[1], revision=1)]),
                             (99, [self.ledger[0], dict(self.ledger[1], allowed=['u', 'u'])])]:
            self.assertEqual(['q0', 'q3'], self.slot([stamp, value])['source']['phases'])

    def test_preview_required(self):
        original = self.copy
        for field, value in [('version', 1), ('at', 106), ('at', 99),
                             ('attempt', self.keys[1]), ('bits', [0, 1, 0, 1])]:
            self.copy = dict(original, **{field: value})
            for out in (self.pool(), self.slot()):
                self.assertTrue(all(v['phases'] == list(ALL) for v in out.values()))

    def test_all_phases_without_permitting_actions(self):
        for code, result, bits in [('q1', 1, '0100'), ('q2', 0, '0001'), ('q3', 1, '1100'),
                                   ('q4', 'from_a_to_b', '0000'), ('q5', 'from_a_to_b', '0011')]:
            self.copy.update(base=result, bits=[x == '1' for x in bits])
            for dest, phase in [('u', 'q0'), ('v', code)]:
                self.pair[0]['destination'] = self.frame['destination'][0] = dest
                a, b = self.slot(), self.pool()
                self.assertEqual([phase], a['source']['phases'])
                self.assertEqual([phase], b['exact']['phases'])
                self.assertFalse(any(v['automatic_defender_action_authorized']
                                     for out in (a, b) for v in out.values()))
