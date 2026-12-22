"""Synthetic consistency tests for queue depths and page receipt times."""
from copy import deepcopy
from unittest import TestCase

from . import test_task_lineage as fixture
from .matched_controls import QueueControls
from .relation import PHASES
from .task_replay import TaskPhaseObserver


def snapshot(batch, stamp, remaining, *, complete=True, initial=3):
    event = deepcopy(next(e for e in batch if e['source_id']=='queue'))
    event['evidence_id'] = 'earlier-queue'
    event['body'].update(asof_ns=stamp,complete=complete)
    event['body']['items'][0].update(remaining_units=remaining,admitted_units=initial)
    return event


def observe(phase, stamp, remaining, **options):
    batch = fixture.sample(phase)
    observer = TaskPhaseObserver(fixture.KEY,fixture.SOURCES,measured_work=True)
    fixture.feed(observer,[snapshot(batch,stamp,remaining,**options)],8)
    fixture.feed(observer,batch,9)
    row = observer.decide(10)
    controls = QueueControls(session_wide=True)
    controls.observe(observer,row)
    return row,controls.uses[fixture.KEY,10]


class LineageProgressTests(TestCase):
    def test_inconsistent_return_blocks_singletons_and_use_matching(self):
        # Page 1 arrived at 4 and was used at 5. Page 2 arrived at 6.
        for phase in ('q0','q3','q5'):
            for complete,initial in ((True,3),(False,3),(False,None)):
                with self.subTest(phase=phase,complete=complete,initial=initial):
                    row,signature = observe(phase,6,3,complete=complete,initial=initial)
                    self.assertEqual(row['phases'],list(PHASES))
                    self.assertEqual(row['reason'],'queue_return_disagreement')
                    self.assertIn('earlier-queue',row['evidence_ids'])
                    self.assertIsNone(row['valid_until_ns'])
                    self.assertIsNone(signature)

    def test_dequeued_before_receipt_and_ties_are_possible(self):
        for stamp,remaining in ((3,2),(4,3),(5,2),(6,2)):
            with self.subTest(stamp=stamp,remaining=remaining):
                row,signature = observe('q3',stamp,remaining)
                self.assertEqual(row['phases'],['q3'])
                self.assertTrue(signature)

    def test_late_second_page_contradiction_and_new_operation(self):
        batch = fixture.sample('q5')
        # Move the common cut past the second receipt to leave a distinct earlier snapshot.
        for event in batch:
            if event['body']['asof_ns']==7:
                event['body']['asof_ns'] = 8
        observer = TaskPhaseObserver(fixture.KEY,fixture.SOURCES,measured_work=True)
        fixture.feed(observer,batch,9)
        fixture.feed(observer,[snapshot(batch,7,2)],10)
        issued = observer.decide(10)
        self.assertEqual(issued['phases'],['q5'])
        self.assertNotIn('earlier-queue',issued['evidence_ids'])
        for t in (11,12):
            self.assertEqual(observer.decide(t)['reason'],'queue_return_disagreement')
        fixture.feed(observer,fixture.sample('q3',2),19)
        self.assertEqual(observer.decide(20)['phases'],['q3'])

    def test_omitted_token_in_partial_snapshot_is_not_evidence(self):
        batch = fixture.sample('q3')
        earlier = snapshot(batch,6,3,complete=False)
        earlier['body']['items'].clear()
        observer = TaskPhaseObserver(fixture.KEY,fixture.SOURCES,measured_work=True)
        fixture.feed(observer,[earlier,*batch])
        self.assertEqual(observer.decide(10)['phases'],['q3'])
