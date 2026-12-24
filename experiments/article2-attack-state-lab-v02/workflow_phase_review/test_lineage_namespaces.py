"""Synthetic invariance checks for source-local identifiers, never phase measurements."""
from dataclasses import replace
from itertools import product
from unittest import TestCase

from . import task_lineage as lineage
from .receipt_work import _linked_cut
from .test_lineage_receipt import stream
from .test_task_intake import ORDINARY, PHASES, apply, find, flow, linked, pair


def example(mechanism, routine, *, collide=True):
    observations = linked(flow.stream(mechanism, context=ORDINARY if routine else None))
    records = pair(mechanism, agrees=routine)
    if collide:
        # Instance numbers may coincide across the two enrolled sources.
        local_id = find(observations, 'dispatch')['items'][0]['job']
        find(observations, 'process')['items'][0]['process'] = local_id
        for _, record in records:
            record['body']['process'] = local_id
    return observations, records


class Namespaces(TestCase):
    def test_equal_local_numbers_do_not_change_either_context(self):
        for q, routine in product(PHASES[1:], (True, False)):
            with self.subTest(mechanism=q, routine=routine):
                current = example(q, routine)
                expected = ['q0' if routine else q]
                result = apply(*current)
                self.assertEqual(result['phases'], expected)
                self.assertEqual(result, apply(*example(q, routine, collide=False)))
                self.assertFalse(result['automatic_defender_action_authorized'])
                row, facts, _, _ = stream(current[0], [])
                self.assertEqual(row['phases'], expected)
                self.assertTrue(_linked_cut(row, facts, row['operation_binding']['operation_id']))

    def test_one_source_never_counts_twice_regardless_of_local_numbers(self):
        for routine, collide in product((False, True), repeat=2):
            batch, _ = example('q3', routine, collide=collide)
            row, _, observer, _ = stream(batch, [])
            start = row['operation_binding']['asof_ns']
            frames = dict(observer.services.latest)
            for name in ('dispatch', ' DISPATCH ', 'Ｄispatch'):
                with self.subTest(routine=routine, collide=collide, source=name):
                    frames[lineage.RUNTIME] = replace(frames[lineage.RUNTIME], source_id=name)
                    self.assertEqual(lineage.resolve(frames, start), 'unlinked')

    def test_number_match_cannot_supply_a_missing_or_conflicted_link(self):
        for q, routine in product(PHASES[1:], (True, False)):
            for defect in ('unassigned', 'different_root', 'not_exclusive', 'not_isolated',
                           'late_dispatch', 'disputed', 'missing_instruction', 'wrong_recipient'):
                with self.subTest(mechanism=q, routine=routine, defect=defect):
                    batch, records = example(q, routine)
                    job = find(batch, 'dispatch')['items'][0]
                    proc = find(batch, 'process')['items'][0]
                    if defect == 'unassigned':
                        for src in ('anchors', 'orders'):
                            find(batch, src)['items'] = []
                    elif defect == 'different_root':
                        proc['root'] = 'another'
                    elif defect == 'not_exclusive':
                        job['exclusive'] = False
                    elif defect == 'not_isolated':
                        proc['isolated'] = False
                    elif defect == 'late_dispatch':
                        job['sent_ns'] = proc['started_ns'] + 1
                    elif defect == 'disputed':
                        for src in ('anchors', 'orders'):
                            find(batch, src)['items'][0]['root'] = job['root']
                    elif defect == 'missing_instruction':
                        records = records[1:]
                    else:
                        records = pair(q, agrees=not routine)
                        for _, record in records:
                            record['body']['process'] = proc['process']
                    result = apply(batch, records)
                    self.assertEqual(result['phases'], ['q0', q])
                    self.assertIsNone(result['valid_until_ns'])
                    self.assertFalse(result['automatic_defender_action_authorized'])
