"""Causality and conflict checks for the optional service registry."""
from itertools import permutations
import unittest

from . import test_task_work as base
from .task_replay import NATIVE, WORK_INPUT, validate_sources


class PairedTests(unittest.TestCase):
    put = base.ArchiveWorkTests.put
    record = base.ArchiveWorkTests.record
    inventory = base.ArchiveWorkTests.inventory
    queue = base.ArchiveWorkTests.queue
    case = base.ArchiveWorkTests.case
    rows = base.ArchiveWorkTests.rows

    def setUp(self):
        base.ArchiveWorkTests.setUp(self)
        self.sources['runtime'] = dict(kinds=[NATIVE], max_age_ns=35, corroborates_queue='queue',
                                       operation_code_map={'listDir': 'A', 'readFile': 'B'})
        self.sources['issuer']['max_age_ns'] = 100
        self.case()

    def registry(self, stamp=8, arrived=9, token='op', name='listDir', ref='registry', complete=True):
        entries = [] if not token else [dict(operation_id=token, operation_type=name)]
        self.record(ref, NATIVE, stamp, arrived, source='runtime', items=entries, complete=complete)

    def test_explicit_pair_only(self):
        validate_sources(self.sources, measured_work=True)
        for bad in (None, '', 'sensor', 'runtime', 'unregistered'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                native = dict(self.sources['runtime'], corroborates_queue=bad)
                if bad is None:
                    del native['corroborates_queue']
                validate_sources(dict(self.sources, runtime=native), measured_work=True)
        with self.assertRaises(ValueError):
            validate_sources(dict(self.sources, second=self.sources['runtime']), measured_work=True)

    def test_both_channels_share_token_and_expire_at_first_boundary(self):
        self.queue()
        self.registry()
        joint, _, one, _, expired = self.rows(WORK_INPUT)
        self.assertEqual((joint['phases'], joint['snapshot_ns'], joint['valid_until_ns']), (['q3'], 7, 27))
        self.assertEqual(joint['work_observation_mode'], 'joint')
        self.assertEqual(joint['work_evidence_ids'], ['registry', 'snapshot'])
        self.assertEqual((one['phases'], one['work_observation_mode'], one['valid_until_ns']),
                         (['q3'], 'registry_only', 43))
        self.assertEqual((expired['phases'], expired['valid_until_ns']), (base.OPEN, None))

    def test_registry_only_requires_causal_complete_correctly_bound_operation(self):
        self.registry(arrived=10)
        before, after, *_ = self.rows(WORK_INPUT)
        self.assertEqual((before['phases'], after['phases']), (base.OPEN, ['q3']))
        self.assertEqual(after['context_only_phases'], base.OPEN)
        self.assertEqual(after['work_evidence_ids'], ['registry'])
        for kw in (dict(complete=False), dict(name='unexpected'), dict(token='other'), dict(token=None),
                   dict(stamp=1), dict(name='readFile')):
            with self.subTest(kw=kw):
                self.registry(**kw)
                self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], base.OPEN)

    def test_no_return_to_old_view_after_loss_or_disagreement(self):
        self.sources['runtime']['max_age_ns'] = 6
        self.queue()
        for kw in (dict(token=None), dict(complete=False), dict(token='other'), dict(name='readFile')):
            with self.subTest(kw=kw):
                self.registry(**kw)
                rows = self.rows(WORK_INPUT)
                self.assertEqual([row['phases'] for row in rows[:2]], [base.OPEN, base.OPEN])
                self.assertIsNone(rows[1]['valid_until_ns'])

    def test_positive_type_conflict_does_not_disappear_when_the_shorter_observation_expires(self):
        self.queue()
        self.registry(name='readFile')
        for r in self.rows(WORK_INPUT)[:3]:
            self.assertEqual(r['queue_status'], 'conflicting_census')
            self.assertEqual(r['phases'], base.OPEN)
            self.assertEqual(r['work_evidence_ids'], ['registry', 'snapshot'])

    def test_cross_source_gap_conflicts_in_every_arrival_order(self):
        for order in permutations((9, 10, 11)):
            self.registry(4, order[0], ref='first')
            self.registry(8, order[2], ref='again')
            self.queue('empty', 6, order[1], items=[])
            row = self.rows(WORK_INPUT)[1]
            self.assertEqual(row['phases'], base.OPEN)
            self.assertEqual(set(row['work_evidence_ids']), {'first', 'empty', 'again'})

    def test_simultaneous_complete_disagreement_survives_refresh_in_all_delivery_orders(self):
        for kind, resource, action in ((base.K3, 'directory', 'listDir'), (base.K5, 'file', 'readFile')):
            self.case(kind)
            for order in permutations(range(10, 14)):
                with self.subTest(kind=kind, order=order):
                    self.queue('empty', 5, order[0], items=[])
                    self.registry(5, order[1], ref='seen', name=action)
                    self.queue('queue-next', 8, order[2], items=[base.item(resource=resource, remaining=2)])
                    self.registry(8, order[3], ref='runtime-next', name=action)
                    row = self.rows(WORK_INPUT)[1]
                    self.assertEqual(row['phases'], base.OPEN)
                    self.assertEqual(row['queue_status'], 'conflicting_census')
                    self.assertTrue({'empty', 'seen'} <= set(row['work_evidence_ids']))

    def test_native_mapping_cannot_override_a_proven_different_depth(self):
        for queue, runtime in ((8, 9), (9, 8)):
            for entry in (base.item(admitted=2), base.item(admitted=None, remaining=4)):
                self.registry(7, runtime)
                self.queue('wrong', 5, queue, items=[entry])
                self.assertEqual([r['phases'] for r in self.rows(WORK_INPUT)][:3], [base.OPEN] * 3)

    def test_registers_without_incident_or_without_closing_inventory_cannot_determine_a_phase(self):
        self.queue()
        self.registry()
        del self.index['inventory']
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], base.OPEN)
        del self.index['case']
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], list(base.PHASES))
