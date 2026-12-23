"""Causal attribution checks with synthetic, deliberately incomplete execution edges."""
from copy import deepcopy
from itertools import product
import unittest

from .relation import PHASES
from .task_replay import TaskPhaseObserver
from .test_task_lineage import KEY, SOURCES, feed, find, sample


EDGES = (('dispatch', 'job'), ('process', 'process'))


def partial(batch, source):
    entry = deepcopy(next(e for e in batch if e['source_id'] == source))
    entry['evidence_id'] += '-partial'
    entry['body'].update(asof_ns=6, complete=False)
    return entry


class PartialOriginTests(unittest.TestCase):
    def test_later_positive_edge_must_fit_the_same_version_in_either_arrival_order(self):
        for (src, ident), phase, reverse in product(EDGES,PHASES,(False,True)):
            batch = sample(phase)
            extra = partial(batch,src)
            body = extra['body']
            body['asof_ns'] = 8
            field = 'sent_ns' if src=='dispatch' else 'started_ns'
            body['items'][0].update({ident:'second-instance','root':'second-root',field:8})
            later = deepcopy(extra)
            later['evidence_id'] += '-empty'
            later['body'].update(asof_ns=9,items=[])
            with self.subTest(phase=phase,source=src,reverse=reverse):
                obs = TaskPhaseObserver(KEY,SOURCES,measured_work=True)
                feed(obs,[extra]+batch if reverse else batch+[extra],9)
                feed(obs,[later],9)
                result = obs.decide(10)
                self.assertEqual(result['reason'],'conflicting_service_scope')
                self.assertEqual(result['phases'],list(PHASES))
                self.assertIn(extra['evidence_id'],result['evidence_ids'])
                self.assertIn(next(r['evidence_id'] for r in batch if r['source_id']==src),
                              result['evidence_ids'])

    def check_reuse(self, identity):
        for (src, ident), phase, delayed in product(EDGES, PHASES, (False, True)):
            field = 'root' if identity == 'root' else ident
            with self.subTest(source=src, phase=phase, delayed=delayed, field=field):
                old, current = sample('q0'), sample(phase, 2)
                edge = partial(old, src)
                edge['body']['items'][0][field] = find(current, src)['items'][0][field]
                # The earlier operation has no complete frame on this path.
                # Only a positive edge shared across versions exposes the conflict.
                observer = TaskPhaseObserver(KEY, SOURCES, measured_work=True)
                feed(observer, [e for e in old if e['source_id'] != src])
                if not delayed:
                    feed(observer, [edge], 9)
                self.assertEqual(observer.decide(10)['phases'], list(PHASES))
                feed(observer, current, 19)
                if delayed:
                    feed(observer, [edge], 20)
                    prior = observer.decide(20)
                    self.assertEqual(prior['phases'], [phase])
                    self.assertNotIn(edge['evidence_id'], prior['evidence_ids'])
                row = observer.decide(21 if delayed else 20)
                self.assertEqual(row['phases'], list(PHASES))
                self.assertEqual(row['reason'], 'conflicting_service_scope')
                self.assertIsNone(row['valid_until_ns'])
                self.assertIn(edge['evidence_id'], row['evidence_ids'])
                self.assertIn(next(e['evidence_id'] for e in current if e['source_id'] == src),
                              row['evidence_ids'])
                if delayed:
                    self.assertEqual(prior['phases'], [phase])

    def test_partial_root_cannot_be_shared_across_versions(self):
        self.check_reuse('root')

    def test_partial_job_or_process_cannot_be_assigned_to_another_root(self):
        self.check_reuse('invocation')

    def test_empty_or_consistent_partial_edge_does_not_invalidate_complete_frames(self):
        for (src, _), phase, empty in product(EDGES, PHASES, (False, True)):
            with self.subTest(source=src, phase=phase, empty=empty):
                old = sample('q0')
                edge = partial(old, src)
                if empty:
                    edge['body']['items'] = []
                observer = TaskPhaseObserver(KEY, SOURCES, measured_work=True)
                feed(observer, old)
                feed(observer, [edge], 9)
                self.assertEqual(observer.decide(10)['phases'], ['q0'])
                feed(observer, sample(phase, 2), 19)
                self.assertEqual(observer.decide(20)['phases'], [phase])


if __name__ == '__main__':
    unittest.main()
