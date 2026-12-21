"""Synthetic, task-bound service observations in causal and archived replay."""
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import task_stream as stream
from .relation import PHASES
from .task_assignment import EXECUTION, OPERATION, make_registration
from .task_replay import COMPLETION, INVENTORY, QUEUE, TaskPhaseObserver, replay, validate_sources
from .task_service import MAP, REQUEST, RESULT
from .task_support import support_blocks


KEY = ('host', 'session', 'epoch', 'resource', 'clock', 'job')
IDENTITY = dict(binding=list(KEY[:5]), task_id=KEY[5])
INCIDENT, ORDINARY, NOTICE = 'incident_exclusive_task', 'benign_exclusive_task', 'session_incident_notice'
KINDS = {'client': REQUEST, 'service': RESULT, 'map': MAP, 'runtime': EXECUTION,
         'owner': OPERATION, 'terminal': COMPLETION}
ALL, OPEN = list(PHASES), list(PHASES[1:])


def event(ref, source, stamp, **values):
    kind = values.pop('kind', KINDS.get(source))
    body = dict(IDENTITY, source_id=source, kind=kind, asof_ns=stamp, **values)
    return dict(evidence_id=ref, source_id=source, body=body)


def trace(*fields, version=1, context=(INCIDENT,), start=1, stamp=8, access=True):
    """Public request, independent response and map. No phase codes in these inputs."""
    token = f'op-{version}'
    work = dict(operation_id=token, operation_version=version)
    facts = [event(f'ctx-{version}-{i}', 'context', start, kind=kind) for i, kind in enumerate(context)]
    calls, returns = [], []
    for i, field in enumerate(fields):
        tx = dict(id=f'call-{version}-{i}', src='rim' if field == 'items' else 'inside', dst='store',
                  channel=f'link-{version}-{i}' if field == 'channel' else None)
        calls.append(dict(tx, fields=[field]))
        returns.append(dict(tx, items=['one', 'two'] if field == 'items' else None,
                            access=access if field == 'access' else None))
    zones = [dict(endpoint=endpoint, zone=zone, external=external) for endpoint, zone, external in
             (('rim', 'outside', True), ('inside', 'work', False), ('store', 'data', False))]
    return [*facts, make_registration(IDENTITY, token, version, start, facts),
            event(f'exec-{version}', 'runtime', stamp, **work),
            *(event(f'{source}-{version}', source, stamp, complete=True, items=items, **work)
              for source, items in [('client', calls), ('service', returns), ('map', zones)])]


def feed(observer, events, arrival=9):
    for item in events:
        observer.receive(item['evidence_id'], item['source_id'], item['body'], arrival)


class ServiceObservationTests(unittest.TestCase):
    def setUp(self):
        self.sources = {name: dict(kinds=[kind], max_age_ns=40) for name, kind in KINDS.items()}
        self.sources['context'] = dict(kinds=[INCIDENT, ORDINARY, NOTICE], max_age_ns=40)

    def observer(self):
        return TaskPhaseObserver(KEY, self.sources, measured_work=True)

    def decide(self, events):
        observer = self.observer()
        feed(observer, events)
        return observer.decide(10)

    def test_matched_calls_with_independent_context_are_order_invariant(self):
        for field, decision, phase in [('items', True, 'q1'), ('access', True, 'q2'),
                                       ('access', False, 'q2'), ('channel', True, 'q4')]:
            events = trace(field, access=decision)
            for frames in permutations(events[-3:]):
                with self.subTest(field=field, decision=decision, first=frames[0]['source_id']):
                    row = self.decide([*events[:-3], *frames])
                    self.assertEqual(row['phases'], [phase])
                    self.assertEqual(row['context_only_phases'], OPEN)
                    self.assertEqual(row['reason'], 'paired_service_records')
                    self.assertEqual(row['service_status'], 'matched')
                    self.assertTrue(row['work_evidence_used'])
                    self.assertEqual(row['operation_binding']['status'], 'verified')
                    self.assertEqual(row['execution_evidence_id'], 'exec-1')
                    self.assertEqual(row['work_evidence_ids'], ['client-1', 'map-1', 'service-1'])
                    self.assertEqual(set(row['evidence_ids']), {e['evidence_id'] for e in events})
                    self.assertEqual(row['service_cut_ns'], 8)
                    self.assertEqual(support_blocks(dict(row, type='decision', issued_ns=10,
                                                         observer_profile=stream.WORK_VERSION)), [])

    def test_identical_calls_do_not_establish_a_task_incident(self):
        for field, role in (('items', 'q1'), ('access', 'q2'), ('channel', 'q4')):
            for context, expected in [((ORDINARY,), ['q0']), ((NOTICE,), ['q0', role]),
                                      ((INCIDENT, ORDINARY), ALL)]:
                with self.subTest(field=field, context=context):
                    row = self.decide(trace(field, context=context))
                    self.assertEqual(row['phases'], expected)
                    self.assertEqual(row['context_only_phases'], ALL if context == (NOTICE,) else expected)
                    self.assertEqual(row['work_evidence_used'], context == (NOTICE,))
                    if context != (ORDINARY,):
                        self.assertIsNone(row['valid_until_ns'])
            self.assertEqual(self.decide(trace(field)[1:])['phases'], ALL)

    def test_all_transactions_must_have_one_supported_correspondence(self):
        events = trace('items', 'access', 'channel', 'items')
        events[-2]['body']['items'].reverse()
        row = self.decide(events)
        self.assertEqual(row['phases'], ['q1', 'q2', 'q4'])
        self.assertIsNone(row['valid_until_ns'])
        self.assertEqual(self.decide(trace('access', 'access'))['phases'], ['q2'])
        events[-2]['body']['items'].pop()
        for incomplete in (events, trace(), trace('items', 'unsupported')):
            self.assertEqual(self.decide(incomplete)['phases'], OPEN)

    def test_inconsistent_endpoint_or_unconfirmed_result_cannot_close_a_phase(self):
        for field, source, index, change in (
                ('items', -2, 0, dict(items=[])), ('items', -2, 0, dict(access=False)),
                ('items', -1, 0, dict(external=False)), ('access', -2, 0, dict(access=None)),
                ('access', -2, 0, dict(id='stranger')), ('access', -2, 0, dict(src='rim')),
                ('channel', -2, 0, dict(channel='another')), ('channel', -1, 2, dict(zone='work')),
                ('channel', -1, 1, dict(external=True)), ('channel', -1, 2, dict(external=True)),
                ('items', -1, 1, dict(zone='outside')), ('items', -1, 2, dict(endpoint='other'))):
            with self.subTest(field=field, change=change):
                events = trace(field)
                events[source]['body']['items'][index].update(change)
                row = self.decide(events)
                self.assertEqual(row['phases'], OPEN)
                self.assertIsNone(row['valid_until_ns'])

    def test_missing_frame_partial_capture_and_same_cut_requirement(self):
        for i in (-1, -2, -3):
            for changes in (None, dict(complete=False), dict(asof_ns=7)):
                with self.subTest(index=i, changes=changes):
                    events = trace('items')
                    if changes is None:
                        events.pop(i)
                    else:
                        events[i]['body'].update(changes)
                    row = self.decide(events)
                    self.assertEqual(row['phases'], OPEN)
                    self.assertIsNone(row['valid_until_ns'])
        for index in (1, 2):
            events = trace('access')
            events.pop(index)
            self.assertEqual(self.decide(events)['phases'], ALL)

    def test_receipt_cutoff_and_expiry_are_both_exclusive(self):
        self.sources['map']['max_age_ns'] = 4
        observer = self.observer()
        events = trace('channel')
        feed(observer, events[:-1])
        feed(observer, events[-1:], arrival=10)
        before = observer.decide(10)
        self.assertEqual(before['phases'], OPEN)
        self.assertNotIn('map-1', before['evidence_ids'])
        current = observer.decide(11)
        self.assertEqual((current['phases'], current['valid_until_ns']), (['q4'], 12))
        expired = observer.decide(12)
        self.assertEqual(expired['phases'], OPEN)
        self.assertIsNone(expired['valid_until_ns'])

    def test_current_execution_and_registration_bound_the_lifetime(self):
        for source, age in [('context', 11), ('owner', 11), ('runtime', 4)]:
            with self.subTest(source=source):
                old = self.sources[source]['max_age_ns']
                self.sources[source]['max_age_ns'] = age
                observer = self.observer()
                feed(observer, trace('items'))
                self.assertEqual(observer.decide(10)['valid_until_ns'], 12)
                self.assertNotEqual(len(observer.decide(12)['phases']), 1)
                self.sources[source]['max_age_ns'] = old

    def test_completion_and_operation_change_do_not_reuse_prior_frames(self):
        observer = self.observer()
        feed(observer, trace('items'))
        self.assertEqual(observer.decide(10)['phases'], ['q1'])
        second = trace('access', version=2, start=11, stamp=13)
        feed(observer, second[:-1], 14)
        self.assertEqual(observer.decide(15)['phases'], OPEN)
        feed(observer, second[-1:], 15)
        newer = observer.decide(16)
        self.assertEqual(newer['phases'], ['q2'])
        self.assertNotIn('service-1', newer['work_evidence_ids'])
        feed(observer, [event('closed', 'terminal', 16)], 16)
        closed = observer.decide(17)
        self.assertEqual((closed['task_applicability'], closed['phases']), ('closed', ALL))
        self.assertIsNone(closed['valid_until_ns'])

    def test_foreign_token_or_version_cannot_renew_and_conflicts_are_sticky(self):
        for changes in (dict(operation_id='other'), dict(operation_version=2), dict(complete=False)):
            with self.subTest(changes=changes):
                events = trace('access')
                other = deepcopy(events[-2])
                other['evidence_id'] = 'different'
                other['body'].update(changes)
                observer = self.observer()
                feed(observer, [*events, other])
                self.assertEqual(observer.decide(10)['phases'], ALL)
                second = trace('access', version=2, start=11, stamp=13)
                feed(observer, second, 14)
                self.assertEqual(observer.decide(15)['phases'], ALL)

    def test_late_old_version_cannot_span_another_registration(self):
        observer = self.observer()
        events = trace('items')
        feed(observer, events)
        observer.decide(10)
        feed(observer, trace('access', version=2, start=11, stamp=13), 14)
        self.assertEqual(observer.decide(15)['phases'], ['q2'])
        past = events[-2]
        past['body']['asof_ns'] = 11
        past['evidence_id'] = 'late'
        feed(observer, [past], 16)
        self.assertEqual(observer.decide(17)['phases'], ALL)

    def test_completed_transaction_cannot_change_identity_or_result_on_another_cut(self):
        for changed in ('request', 'result', 'version', 'channel', 'none'):
            with self.subTest(changed=changed):
                observer = self.observer()
                feed(observer, trace('channel' if changed == 'channel' else 'access'))
                self.assertEqual(len(observer.decide(10)['phases']), 1)
                if changed == 'version':
                    later = trace('access', version=2, start=11, stamp=13)
                    for frame in later[-3:-1]:
                        frame['body']['items'][0]['id'] = 'call-1-0'
                else:
                    replacement = {'request': 'items', 'channel': 'channel'}.get(changed, 'access')
                    later = trace(replacement, stamp=13, access=changed != 'result')[2:]
                    for record in later:
                        record['evidence_id'] += '-refresh'
                    if changed == 'channel':
                        for frame in later[-3:-1]:
                            frame['body']['items'][0]['id'] = 'new-call'
                feed(observer, later, arrival=14)
                row = observer.decide(15)
                self.assertEqual(row['phases'], ['q2'] if changed == 'none' else ALL)
                if changed != 'none':
                    self.assertIsNone(row['valid_until_ns'])

    def test_isolated_sources_cannot_be_combined_with_assigned_mechanisms(self):
        for changes in ({'extra': dict(kinds=[kind], max_age_ns=5)} for kind in
                        (QUEUE, INVENTORY, 'cross_zone_session_verified', REQUEST, NOTICE)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_sources({**self.sources, **changes}, measured_work=True)
        for name in ('owner', 'runtime', 'client', 'service', 'map', 'context'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_sources({k: p for k, p in self.sources.items() if k != name}, measured_work=True)
        with self.assertRaises(ValueError):
            validate_sources(self.sources, measured_work=False)
        events = trace('items')
        events[-1]['body']['kind'] = 'external_surface_inventory'
        with self.assertRaises(ValueError):
            self.decide(events)

    def test_strict_payload_validation_and_stream_fault_are_persistent(self):
        for mutation in (dict(phase='q2'), dict(complete=1), dict(operation_version=True),
                         dict(asof_ns=10), dict(task_id='foreign'), dict(items=[None])):
            with self.subTest(mutation=mutation):
                events = trace('access')
                corrupt = deepcopy(events[-2])
                corrupt['evidence_id'] = 'corrupt'
                corrupt['body'].update(mutation)
                with self.assertRaises(ValueError):
                    self.decide([*events, corrupt])
                batch = [(9, json.dumps(item)) for item in [*events, corrupt]]
                rows = list(stream.decisions(self.observer(), self.sources, [(10, batch, None), (20, [], None)],
                                             measured=True))
                for row in rows:
                    self.assertEqual((row['phases'], row['input_error']), (ALL, 'invalid_registration'))
                    self.assertNotIn('execution_evidence_id', row)
                    self.assertNotIn('service_status', row)
                    self.assertNotIn('service_cut_ns', row)
                    self.assertNotIn('service_evidence', row)
                    self.assertEqual(row['work_evidence_ids'], [])
                    self.assertIsNone(row['valid_until_ns'])

    def test_duplicate_entry_reused_evidence_and_unexpected_fields_are_invalid(self):
        for field, change in (('items', dict(items='one')), ('access', dict(access=1)),
                              ('channel', dict(channel='')), ('items', dict(label='q1'))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                events = trace(field)
                events[-2]['body']['items'][0].update(change)
                self.decide(events)
        for index in (-1, -2, -3):
            with self.subTest(frame=index):
                events = trace('items')
                duplicate = deepcopy(events[index])
                duplicate['body']['items'] *= 2
                with self.assertRaises(ValueError):
                    self.decide([*events, duplicate])
                duplicate['body']['items'] = []
                with self.assertRaises(ValueError):
                    self.decide([*events, duplicate])

    def test_registered_stream_and_archive_share_the_exact_observation_prefix(self):
        events = trace('access', access=False)
        batches = [(10, [(9, json.dumps(item)) for item in events[:-1]], None),
                   (20, [(10, json.dumps(events[-1]))], None)]
        config = dict(IDENTITY, profile=stream.WORK_CONFIG, period_ns=10, tick_count=2, sources=self.sources)
        capture = stream.InputCapture()
        live = list(stream.decisions(self.observer(), self.sources, capture.observe(batches), measured=True))
        with TemporaryDirectory() as folder:
            pin = capture.write(Path(folder), config, 0)
            self.assertEqual(list(replay(folder, pin)), live)
        self.assertEqual([r['phases'] for r in live], [OPEN, ['q2']])

    def test_old_non_service_input_keeps_the_original_observer_contract(self):
        sources = {'feed': dict(kinds=[INCIDENT, 'access_attempt_recorded', INVENTORY], max_age_ns=25)}
        events = [event('ctx', 'feed', 1, kind=INCIDENT), event('proof', 'feed', 2, kind='access_attempt_recorded'),
                  event('closure', 'feed', 3, kind=INVENTORY, member_ids=['proof'])]
        for measured in (False, True):
            observer = TaskPhaseObserver(KEY, sources, measured_work=measured)
            feed(observer, events)
            row = observer.decide(10)
            self.assertEqual(row['phases'], ['q2'])
            self.assertEqual(row['reason'], 'closed_task_mechanisms')
            self.assertNotIn('service_status', row)
