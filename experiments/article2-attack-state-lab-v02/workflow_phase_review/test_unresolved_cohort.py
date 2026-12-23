"""Synthetic negative controls for provisional phase exclusions."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from .test_task_cohort import (
    ALL, KEY, OTHER, PHASES, SOURCES, Registration, archive, cut, find, flow,
    joint, linked, peer_claim, roster, sample, token_claim,
)


def provisional(phase):
    batch = sample(phase)
    for src in ('orders', 'anchors'):
        find(batch, src)['items'] = []
    return batch


class Provisional(unittest.TestCase):
    def test_purpose_conflict_is_distinct_from_an_ownership_conflict(self):
        for phase in PHASES:
            batch = sample(phase)
            for src in ('orders', 'anchors'):
                find(batch, src)['items'][0]['root'] = find(batch, 'dispatch')['items'][0]['root']
            cohort = joint.Cohort([KEY, OTHER], SOURCES)
            before, = cut(cohort, 10, batch)
            self.assertEqual(before['phases'], ['q0', 'q3' if phase == 'q0' else phase])
            self.assertIsNone(before['valid_until_ns'])
            after, = cut(cohort, 11, [peer_claim('dispatch')])
            self.assertEqual(after['phases'], ALL)
            self.assertEqual(after['conflicts'], ['shared_execution_root'])

    def test_strict_cut_and_archive_equivalence(self):
        counts = Counter()
        for phase, src, ns in product(PHASES, ('client', 'service', 'returned', 'sink', 'audit'),
                                      (8, 9, 10, 11)):
            with self.subTest(phase=phase, source=src, arrival=ns):
                peer = next(e for e in linked(flow.stream('q3', key=OTHER)) if e['source_id'] == src)
                peer['body']['complete'] = False
                records = [(9, e) for e in provisional(phase)] + [(ns, peer)]
                registration = Registration(SimpleNamespace(domain=KEY[4], now_ns=lambda: 32))
                registration.pending.extend((n, json.dumps(e)) for n, e in sorted(records, key=lambda x:x[0]))
                live = list(joint.live(roster(), SOURCES, registration))
                with TemporaryDirectory() as d:
                    pin = archive(Path(d), reversed(records))
                    replay = list(joint.replay(Path(d), pin))
                self.assertEqual([dict(r, issued_ns=None) for r in live], replay)
                for row in replay:
                    if row['task_id'] != KEY[5]:
                        continue
                    present = ns < row['tick_ns']
                    counts[present] += 1
                    self.assertEqual(row['conflicts'], ['shared_service_call'] if present else [])
                    self.assertEqual(peer['evidence_id'] in row['evidence_ids'], present)
                    expected = ['q0', 'q3' if phase == 'q0' else phase]
                    self.assertEqual(row['phases'], ALL if present else expected)
                    self.assertIsNone(row['valid_until_ns'])
                    self.assertFalse(row['automatic_defender_action_authorized'])
        self.assertEqual(counts, {True: 180, False: 60})

    def test_alias_veto_ends_with_the_affected_version(self):
        claims = [(peer_claim('dispatch'), 'shared_execution_root'),
                  (peer_claim('process', field='process'), 'shared_execution_instance'),
                  (token_claim('queue'), 'shared_operation_token')]
        for p, (event, code) in product(PHASES, claims):
            with self.subTest(phase=p, code=code):
                cohort = joint.Cohort([KEY, OTHER], SOURCES)
                row, = cut(cohort, 10, provisional(p), [event])
                self.assertEqual(row['phases'], ALL)
                self.assertEqual(row['conflicts'], [code])
                self.assertIn(event['evidence_id'], row['evidence_ids'])
                later, = cut(cohort, 20, sample(p, 2))
                self.assertEqual(later['phases'], [p])

    def test_tied_witnesses_are_invariant_to_transport_order(self):
        for p, src in product(PHASES, ('dispatch', 'process')):
            peer = peer_claim(src)
            a, z = [dict(peer, evidence_id=ref) for ref in ('aaa', 'zzz')]
            for samples in (sample, provisional):
                batch = samples(p)
                rows = [cut(joint.Cohort([KEY, OTHER], SOURCES), 10, batch, group)[0]
                        for group in ([a, z], [z, a])]
                self.assertEqual(rows[0], rows[1])
                self.assertEqual(rows[0]['conflicts'], ['shared_execution_root'])
                self.assertIn('aaa', rows[0]['evidence_ids'])
                self.assertNotIn('zzz', rows[0]['evidence_ids'])

    def test_tie_handling_does_not_repair_retroactive_data(self):
        batch = [(9, json.dumps(e)) for e in sample('q0')]
        batch[-1] = (8, batch[-1][1])
        observer = joint.Cohort([KEY], SOURCES)
        row, = observer.cut(10, [KEY], joint.events(batch, SOURCES))
        self.assertEqual(row['reason'], 'invalid_registration')
        self.assertEqual(row['phases'], ALL)
