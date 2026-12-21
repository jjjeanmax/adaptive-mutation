from pathlib import Path
from unittest import TestCase

from . import eve_prefix as e, eve_purpose as p
from ..task_prefix import process
from ..relation import PHASES


class PrefixTests(TestCase):
    def setUp(self):
        self.req = dict(session='s', task='t', operation='o', consumer='c', ticket='k', resource='file')
        self.reserve = dict(consumer='c', ticket='k', stream='count')
        self.probe = dict(self.req, nonce='n', challenge='ch', buffer_sha256=None, counted_bytes=64, local_ns=24, seq=1)
        self.first = dict(self.req, nonce='n', part=1, sha256='d'*64, local_ns=12, seq=1)

    def estimate(self, **args):
        data = dict(request=self.req, reservation=self.reserve, probe=self.probe, first=self.first,
                    start=0, admitted=10, arrived=20, asked=25, challenge='ch', available=30,
                    tick=100, ttl=p.TTL)
        return process(**dict(data, **args))

    def test_scope_and_timing(self):
        result = self.estimate()
        self.assertEqual(result['phases'], list(PHASES))
        self.assertFalse(result['automatic_defender_action_authorized'])
        self.assertEqual(result['methods']['agreement']['use'], 'tally')
        for change in (dict(available=100), dict(asked=19), dict(tick=p.TTL), dict(probe=None)):
            self.assertIsNone(self.estimate(**change)['methods']['prefix']['use'])
        for key in ('operation', 'task', 'session', 'ticket', 'consumer', 'nonce', 'challenge', 'resource'):
            result = self.estimate(probe=dict(self.probe, **{key: 'x'}))
            self.assertIsNone(result['methods']['prefix']['use'])

    def test_positive_outcome_required(self):
        for count, value in ((None, None), (64, 'd'*64), (64.0, None), (None, 'f'*64)):
            result = self.estimate(probe=dict(self.probe, counted_bytes=count, buffer_sha256=value))
            self.assertIsNone(result['methods']['prefix']['use'])
        result = self.estimate(probe=dict(self.probe, counted_bytes=None, buffer_sha256='d'*64))
        self.assertEqual(result['methods']['prefix']['use'], 'retain')
        self.assertIsNone(result['methods']['agreement']['use'])
        self.assertEqual(self.estimate(reservation=None)['methods']['prefix']['use'], 'tally')

    def test_permit_tied_to_first_receipt(self):
        row = dict(decision=self.estimate(), policy='prefix', parts=[dict(sink=self.first)],
                   request=self.req, received_ns=105, start_ns=0)
        self.assertTrue(e.authorized(row, 105))
        self.assertFalse(e.authorized(row, p.TTL))
        self.assertFalse(e.authorized(dict(row, received_ns=p.BUDGET), p.BUDGET))
        self.assertFalse(e.authorized(dict(row, request=dict(self.req, task='b')), 105))
        self.assertFalse(e.authorized(dict(row, parts=[dict(sink=dict(self.first, nonce='m'))]), 105))

    def test_strata(self):
        from collections import Counter
        self.assertEqual(len(set(e.schedule())), 336)
        self.assertTrue(all(v == 4 for v in Counter(x[:-1] for x in e.schedule()).values()))

    def test_primary_archive(self):
        from . import eve_prefix_score as check
        folder = Path(__file__).with_name('eve_prefix_measured')
        report = check.score(folder)
        self.assertEqual(check.encode(report), (folder/'summary.json').read_bytes())
        self.assertEqual(report['exploratory_limits']['own']['max_correct'], 120)
        self.assertEqual(report['switched']['control_forecasts']['prefix']['wrong'], 48)
        self.assertEqual(report['stable']['policies']['prefix']['any_stored'], 0)
        self.assertEqual(report['switched']['policies']['prefix']['any_stored'], 24)
        self.assertEqual(report['stored_files'], 144)
        self.assertEqual(report['independently_labelled_attack_phases'], 0)

    def test_archive_rejects_cross_task_and_future_observations(self):
        from . import eve_prefix_score as check
        folder = Path(__file__).with_name('eve_prefix_measured')
        rows = check.s.read(folder/'raw.jsonl')
        frozen = check.s.read(folder/'frozen.jsonl')
        sizes = [(2, j[1]) for j in e.schedule()]
        original = rows[0]['probe']
        rows[0]['probe'] = rows[1]['probe']
        with self.assertRaises(ValueError):
            check.audit(folder, rows, sizes)
        rows[0]['probe'] = original
        for r in (rows[0], frozen[0]):
            r['available_ns'] = r['tick_ns']
        with self.assertRaises(ValueError):
            check.validate(rows, frozen)
