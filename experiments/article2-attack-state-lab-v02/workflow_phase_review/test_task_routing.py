"""Synthetic routing checks. The two tasks share all five binding coordinates."""
import json
import unittest

from . import task_cohort as joint, test_task_commitment as commitment
from .test_task_cohort import ALL, KEY, OTHER, SOURCES, cut, paired, sample


def parsed(events, at=9):
    return list(joint.events([(at, json.dumps(event)) for event in events], SOURCES))


class RoutingTests(unittest.TestCase):
    def test_duplicates_are_not_silently_merged(self):
        for keys in ([KEY, KEY], iter([KEY, OTHER, KEY])):
            with self.assertRaisesRegex(ValueError, 'duplicate task enrollment'):
                joint.Cohort(keys, SOURCES)

    def test_two_parallel_tasks_with_the_same_resource(self):
        for p, q in zip(ALL, reversed(ALL)):
            with self.subTest(p=p, q=q):
                group = joint.Cohort(iter([KEY, OTHER]), SOURCES)
                rows = cut(group, 10, sample(p), paired(q), due=(OTHER, KEY))
                self.assertEqual([(r['task_id'], r['phases']) for r in rows],
                                 [(OTHER[-1], [q]), (KEY[-1], [p])])

    def test_foreign_purpose_cannot_supply_a_singleton(self):
        for phase in ALL:
            with self.subTest(phase=phase):
                events = sample(phase)
                for e in events:
                    if e['source_id'] in ('orders', 'anchors'):
                        e['body']['task_id'] = OTHER[-1]
                batch = parsed(events)
                normal = joint.Cohort([KEY, OTHER], SOURCES)
                row, = normal.cut(10, [KEY], batch)
                self.assertEqual(row['phases'], ALL)
                # Model a grouping error after parsing, with all receipts
                # assigned to the first task on this resource.
                mixed = joint.Cohort([KEY, OTHER], SOURCES)
                row, = mixed.cut(10, [KEY], [(KEY, item) for _, item in batch])
                self.assertEqual(row['reason'], 'invalid_registration')
                self.assertEqual(row['phases'], ALL)
                self.assertIsNone(row['valid_until_ns'])
                self.assertFalse(mixed.seen)

    def test_task_observer_checks_all_six_coordinates_before_mutating(self):
        _, item = parsed(sample('q3'))[0]
        self.assertEqual(item.binding, KEY[:5])
        self.assertEqual(item.task_key, KEY)
        for idx in range(len(KEY)):
            with self.subTest(idx=idx):
                key = list(KEY)
                key[idx] += '-other'
                observer = joint.TaskPhaseObserver(key, SOURCES, measured_work=True)
                with self.assertRaisesRegex(ValueError, 'another task'):
                    observer._enqueue(item)
                self.assertEqual(observer.last_received, -1)
                self.assertFalse(observer.pending)
                self.assertFalse(observer.assertions)

    def test_misrouted_reservation_or_destination_never_grants_a_task(self):
        for idx in range(3):
            with self.subTest(idx=idx):
                guard = commitment.create()
                records = commitment.rows()
                records[idx][1]['body']['task_id'] = OTHER[-1]
                batch = guard.events(commitment.hand.data(records))
                row, = guard.cut(10, [KEY], ((KEY, item) for _, item in batch))
                self.assertEqual(row['reason'], 'invalid_registration')
                self.assertEqual(row['phases'], ALL)
                self.assertNotIn(records[idx][1]['evidence_id'], guard.seen)

    def test_late_routing_error_never_rewrites_the_previous_cut(self):
        for phase in ALL:
            with self.subTest(phase=phase):
                group = joint.Cohort([KEY, OTHER], SOURCES)
                first, = group.cut(10, [KEY], parsed(sample(phase)))
                _, peer = parsed(paired(phase), at=10)[0]
                second, = group.cut(11, [KEY], [(KEY, peer)])
                self.assertEqual(first['phases'], [phase])
                self.assertNotIn(peer.evidence_id, first['evidence_ids'])
                self.assertEqual(second['reason'], 'invalid_registration')
                self.assertEqual(second['phases'], ALL)
                self.assertEqual(group.cut(12, [KEY], [])[0]['phases'], ALL)
