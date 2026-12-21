"""Passive current-clock task runner checks, including real subprocess I/O on Linux and Windows."""
import hashlib
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import task_stream as stream
from .evaluate import pred_index, roster_index
from .task_replay import replay
from .task_receiver import receive
from .relation import PHASE_REQUIREMENTS


class TaskStreamTests(unittest.TestCase):
    def setUp(self):
        bootfile = Path('/proc/sys/kernel/random/boot_id')
        self.boot = bootfile.read_text().strip() if bootfile.is_file() else 'test-boot'
        self.binding = ['host', 'sid', 'epoch', 'resource', 'CLOCK_MONOTONIC/' + self.boot]
        self.clock = stream.local_clock(self.binding[4], self.boot)
        self.kinds = ['incident_exclusive_task', 'access_attempt_recorded', 'cross_zone_session_verified',
                      'mechanism_inventory_complete']
        self.config = {'profile': stream.CONFIG, 'binding': self.binding, 'task_id': 'job',
                       'period_ns': 25_000_000, 'tick_count': 4,
                       'sources': {'feed': {'kinds': self.kinds, 'max_age_ns': 120_000_000_000}}}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / 'config.json'

    def save(self):
        self.file.write_bytes(json.dumps(self.config).encode())
        return hashlib.sha256(self.file.read_bytes()).hexdigest()

    def event(self, ref, kind, now, **extra):
        body = {'source_id': 'feed', 'task_id': 'job', 'binding': self.binding, 'kind': kind,
                'asof_ns': now, **extra}
        return {'source_id': 'feed', 'evidence_id': ref, 'body': body}

    def command(self):
        return [sys.executable, '-B', '-m', 'workflow_phase_review.task_stream', str(self.file),
                '--config-sha256', self.save(), '--boot', self.boot]

    def run_cli(self, records=()):
        raw = b''.join(json.dumps(record).encode() + b'\n' for record in records)
        cp = subprocess.run(self.command(), cwd=Path(__file__).resolve().parents[1], input=raw,
                            capture_output=True, timeout=15, check=True)
        lines = [json.loads(line) for line in cp.stdout.splitlines()]
        ready, *rows = lines
        self.assertEqual(ready['type'], 'ready')
        version = stream.WORK_VERSION if self.config['profile'] == stream.WORK_CONFIG else stream.VERSION
        self.assertEqual(ready['observer_profile'], version)
        expected = stream.local_clock(self.binding[4], self.boot)
        self.assertEqual((ready['clock_function'], ready['clock_implementation'], ready['clock_resolution_ns']),
                         (expected.function, expected.implementation, expected.resolution_ns))
        self.assertEqual(ready['period_below_clock_resolution'], self.config['period_ns'] < expected.resolution_ns)
        self.assertEqual(len(rows), self.config['tick_count'])
        for i, row in enumerate(rows, 1):
            self.assertEqual(row['tick_ns'], ready['origin_ns'] + i * self.config['period_ns'])
            self.assertGreaterEqual(row['issued_ns'], row['tick_ns'])
            self.assertEqual(row['observer_profile'], version)
        return rows

    def test_silence_and_immediate_eof_keep_the_complete_grid(self):
        rows = self.run_cli()
        self.assertTrue(all(row['phases'] == list(stream.PHASES) for row in rows))

    def test_open_silent_pipe_does_not_block_completion(self):
        with subprocess.Popen(self.command(), cwd=Path(__file__).resolve().parents[1],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                self.assertEqual(child.wait(timeout=10), 0)
                self.assertEqual(len(child.stdout.read().splitlines()), 1 + self.config['tick_count'])
            finally:
                if child.poll() is None:
                    child.kill()

    def test_real_clock_two_mechanisms_and_bound_inventory_yield_the_two_supported_phases(self):
        now = time.monotonic_ns()
        records = [self.event('ctx', self.kinds[0], now), self.event('access', self.kinds[1], now),
                   self.event('cross', self.kinds[2], now),
                   self.event('all', self.kinds[3], now, member_ids=['access', 'cross'])]
        row = self.run_cli(records)[-1]
        self.assertEqual(row['phases'], ['q2', 'q4'])
        self.assertEqual(set(row['evidence_ids']), {'ctx', 'access', 'cross', 'all'})

    def test_registered_work_stream_joins_target_token_and_issues_scorable_output(self):
        self.config['profile'] = stream.WORK_CONFIG
        queue = 'task_queue_snapshot'
        self.config['sources']['service'] = {'kinds': [queue], 'max_age_ns': 120_000_000_000}
        now = self.clock.now_ns()
        for scope, resource, expected in [('post_compromise_inventory_scope','directory','q3'),
                                          ('collection_object_in_goal_registry','file','q5')]:
            with self.subTest(mechanism=scope):
                self.config['sources']['feed']['kinds'] = [self.kinds[0], scope, self.kinds[-1]]
                context = [self.event('ctx', self.kinds[0], now),
                           self.event('mechanism', scope, now, operation_id='token'),
                           self.event('all', self.kinds[-1], now, member_ids=['mechanism'])]
                census = self.event('queue', queue, now, complete=True, items=[
                    {'operation_id':'token','resource_kind':resource,'admitted_units':3,'remaining_units':1}])
                census['source_id'] = census['body']['source_id'] = 'service'
                rows = self.run_cli([*context, census])
                last = rows[-1]
                self.assertEqual((last['phases'], last['context_only_phases']), ([expected],list(stream.PHASES[1:])))
                self.assertTrue(last['work_evidence_used'])
                self.assertEqual(last['work_evidence_ids'], ['queue'])
                self.assertEqual(last['snapshot_ns'], now)
                enrollment = roster_index([{**self.config,'origin_ns':rows[0]['tick_ns']-self.config['period_ns']}],
                                          task_bound=True)
                points, _ = pred_index(rows, enrollment, 'live', task_bound=True)
                self.assertEqual(len(points), self.config['tick_count'])
                census['body']['items'][0]['operation_id'] = 'adjacent-operation'
                mismatch = self.run_cli([*context, census])[-1]
                self.assertEqual(mismatch['phases'], list(stream.PHASES[1:]))
                self.assertFalse(mismatch['work_evidence_used'])
                rejected = self.run_cli([*context, census, {}])[-1]
                self.assertEqual((rejected['phases'], rejected['telemetry'], rejected['work_evidence_ids']),
                                 (list(stream.PHASES), 'unknown', []))
        self.config['profile'] = stream.CONFIG
        with self.assertRaises(ValueError):
            stream.load_config(self.file, self.save(), self.boot)

    def test_live_native_operation_without_queue_depth_supports_bound_inventory(self):
        self.config['profile'] = stream.WORK_CONFIG
        native = 'task_active_operation_snapshot'
        mechanism = 'post_compromise_inventory_scope'
        self.config['sources']['feed']['kinds'] = [self.kinds[0], mechanism, self.kinds[-1]]
        self.config['sources']['service'] = {
            'kinds': [native], 'operation_code_map': {'listDirectory': 'A'}, 'max_age_ns': 120_000_000_000}
        now = self.clock.now_ns()
        observed = self.event('snapshot', native, now, complete=True, items=[
            {'operation_id': 'op-37', 'operation_type': 'listDirectory'}])
        observed['source_id'] = observed['body']['source_id'] = 'service'
        context = [self.event('ctx', self.kinds[0], now),
                   self.event('scope', mechanism, now, operation_id='op-37'),
                   self.event('all', self.kinds[-1], now, member_ids=['scope'])]
        row = self.run_cli([*context, observed])[-1]
        self.assertEqual(row['work_evidence_ids'], ['snapshot'])
        self.assertEqual(row['phases'], ['q3'])
        self.assertEqual(row['telemetry'], 'observed')
        self.assertGreaterEqual(row['issued_ns'], row['tick_ns'])

    def work_feed(self):
        self.config['profile'] = stream.WORK_CONFIG
        self.config['sources']['service'] = {'kinds': ['task_queue_snapshot'], 'max_age_ns': 120_000_000_000}
        self.config['sources']['feed']['kinds'].extend(['benign_exclusive_task', 'task_completion_recorded',
                                                      'collection_object_in_goal_registry'])

    def test_capture_cli_binds_the_original_arrival_and_replays_both_branches(self):
        self.work_feed()
        folder = self.file.parent / 'private'
        event = self.event('../never-a-file', 'benign_exclusive_task', self.clock.now_ns())
        command = [*self.command(), '--capture-inputs', str(folder)]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], check=True,
                                capture_output=True, timeout=15, input=json.dumps(event).encode()+b'\n')
        ready, *actual = [json.loads(row) for row in result.stdout.splitlines()]
        pin = json.loads(result.stderr)['observations_sha256']
        rows = list(replay(folder, pin))
        enrolled, = json.loads((folder / 'roster.json').read_bytes())
        self.assertEqual(enrolled['end_ns'], actual[-1]['tick_ns'] + ready['period_ns'])
        self.assertEqual(len(rows), len(actual))
        self.assertFalse((folder.parent / 'never-a-file').exists())
        receipt = json.loads((folder / 'receipt-0.json').read_bytes())
        self.assertEqual(receipt['evidence_id'], event['evidence_id'])
        self.assertGreaterEqual(receipt['available_ns'], event['body']['asof_ns'])
        self.assertEqual(ready['origin_ns'] + ready['period_ns'], rows[0]['tick_ns'])
        self.assertEqual(actual[-1]['phases'], ['q0'])
        for original, row in zip(actual, rows):
            self.assertIsNone(row['issued_ns'])
            self.assertEqual(original, dict(row, type='decision', issued_ns=original['issued_ns'],
                                            observer_profile=stream.WORK_VERSION))

    def test_capture_never_promotes_a_partial_or_duplicate_input_journal(self):
        self.work_feed()
        event = json.dumps(self.event('item', self.kinds[0], 1)).encode()
        for entries, error in (([(2,event)], 'registration_read_error'), ([(2,event),(3,event)], None)):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as folder:
                journal = stream.InputCapture()
                batch = [(10, entries, error)]
                self.assertEqual(list(journal.observe(batch)), batch)
                with self.assertRaises(ValueError):
                    journal.write(Path(folder), self.config, 0)
                self.assertFalse((Path(folder) / 'observations.json').exists())

    def test_live_six_phase_contract_has_an_independently_replayable_input_per_process(self):
        self.work_feed()
        self.config['sources']['feed']['kinds'] = ['benign_exclusive_task', 'incident_exclusive_task',
            'mechanism_inventory_complete', *(kind for kind, _ in PHASE_REQUIREMENTS.values())]
        for phase in stream.PHASES:
            with self.subTest(phase=phase):
                folder = self.file.parent / phase
                stamp = self.clock.now_ns()
                context = 'benign' if phase == 'q0' else 'incident'
                messages = [self.event('ctx', context + '_exclusive_task', stamp)]
                if phase != 'q0':
                    kind, code = PHASE_REQUIREMENTS[phase]
                    token = {'operation_id': 'unit'} if code else {}
                    messages.extend([self.event('purpose', kind, stamp, **token),
                                     self.event('members', self.kinds[3], stamp, member_ids=['purpose'])])
                    if code:
                        item = dict(token, resource_kind='directory' if code == 'A' else 'file',
                                    admitted_units=3, remaining_units=1)
                        messages.append(self.work_event('sensor', stamp, items=[item]))
                cp = subprocess.run([*self.command(), '--capture-inputs', str(folder)],
                                    cwd=Path(__file__).resolve().parents[1], check=True, capture_output=True,
                                    input=b''.join(json.dumps(m).encode()+b'\n' for m in messages), timeout=15)
                pin = json.loads(cp.stderr)['observations_sha256']
                live = [json.loads(row) for row in cp.stdout.splitlines()[1:]]
                self.assertEqual(live[-1]['phases'], [phase])
                self.assertEqual(len(live), self.config['tick_count'])
                for row, original in zip(replay(folder, pin), live, strict=True):
                    self.assertEqual(original, dict(row, type='decision', issued_ns=original['issued_ns'],
                                                    observer_profile=stream.WORK_VERSION))

    def work_event(self, ref, now, **extra):
        packet = self.event(ref, 'task_queue_snapshot', now, complete=True, **extra)
        packet['source_id'] = packet['body']['source_id'] = 'service'
        return packet

    def test_scoped_work_failure_respects_tick_and_keeps_independent_closure(self):
        self.work_feed()
        good = self.work_event('work', 80, items=[
            {'operation_id':'x','resource_kind':'file','admitted_units':3,'remaining_units':1}])
        broken = self.work_event('broken', 85)
        context = [self.event('ctx', self.kinds[0], 80),
                   self.event('purpose', 'collection_object_in_goal_registry', 80, operation_id='x'),
                   self.event('inventory', 'mechanism_inventory_complete', 80, member_ids=['purpose'])]
        replayed = {**good, 'evidence_id': 'later'}
        done = self.event('end', 'task_completion_recorded', 130)
        batches = iter([[*context, good], [broken], [replayed], [done]])
        samples = iter([100, 110, 110, 120, 120, 130, 130, 140, 140])
        clock = replace(self.clock, now_ns=lambda: next(samples))
        registration = SimpleNamespace(clock=clock, before=lambda tick: (
            [(tick-1, json.dumps(item).encode()) for item in next(batches)], None))
        rows = []
        self.config.update(tick_count=4, period_ns=10)
        stream.produce(self.config, self.save(), registration, rows.append)
        _, healthy, failed, later, closed = rows
        self.assertEqual((healthy['phases'], healthy['work_evidence_used']), (['q5'], True))
        self.assertNotIn('input_error', healthy)
        for row in (failed, later):
            self.assertEqual(row['phases'], list(stream.PHASES[1:]))
            self.assertEqual(row['phases'], row['context_only_phases'])
            self.assertEqual(row['evidence_ids'], row['context_only_evidence_ids'])
            self.assertEqual(row['evidence_ids'], ['ctx', 'inventory', 'purpose'])
            self.assertEqual(row['reason'], 'mechanism_or_work_evidence_incomplete')
            self.assertEqual((row['queue_status'], row['work_evidence_used'], row['work_evidence_ids']),
                             ('work_source_invalid', False, []))
            self.assertEqual((row['snapshot_ns'], row['telemetry']), (None, 'unknown'))
            self.assertEqual(row['work_at_snapshot'], dict.fromkeys(stream.CODES, stream.UNKNOWN))
            self.assertEqual((row['input_error'], row['failed_work_source_id']), ('invalid_work_observation', 'service'))
        self.assertEqual((closed['task_applicability'], closed['reason'], closed['queue_status'], closed['evidence_ids']),
                         ('closed', 'task_completion_recorded', 'task_closed', ['end']))

    def test_real_pipe_independent_context_survives_an_attributable_work_failure(self):
        self.work_feed()
        now = self.clock.now_ns()
        ordinary = self.event('auth', 'benign_exclusive_task', now)
        broken = self.work_event('lost', now)
        for row in self.run_cli([broken, ordinary]):
            self.assertEqual((row['phases'], row['evidence_ids'], row['failed_work_source_id']),
                             (['q0'], ['auth'], 'service'))

    def test_unattributable_faults_and_conflicting_receipts_leave_all_phases_open(self):
        self.work_feed()
        now = self.clock.now_ns()
        broken = self.work_event('lost', now)
        ordinary = self.event('auth', 'benign_exclusive_task', now)
        done = self.event('end', 'task_completion_recorded', now)
        batches = ([ordinary, {}],
                   [ordinary, {**broken, 'body': {**broken['body'], 'task_id': 'another-task'}}],
                   [ordinary, {**broken, 'body': {**broken['body'], 'source_id': 'feed'}}],
                   [ordinary, {**broken, 'evidence_id': 'auth'}],
                   [broken, {**done, 'evidence_id': 'lost'}],
                   [done, {**broken, 'evidence_id': 'end'}])
        for records in batches:
            with self.subTest(records=records):
                last = self.run_cli(records)[-1]
                self.assertEqual((last['phases'], last['input_error'], last['task_applicability']),
                                 (list(stream.PHASES), 'invalid_registration', 'unverified'))
                self.assertEqual((last['evidence_ids'], last['context_only_evidence_ids']), ([], []))
                self.assertEqual(last['queue_status'], 'registration_invalid')

    def test_registration_origin_cutoff_and_issue_use_a_single_injected_clock(self):
        samples = iter([100, 110, 110, 111, 120, 122])
        clock = replace(self.clock, now_ns=lambda: next(samples), resolution_ns=16)
        reg = stream.Registration(clock)
        event = self.event('case', self.kinds[0], 105)
        self.config.update(period_ns=10, tick_count=2)
        rows = []

        def emit(row):
            rows.append(row)
            if row['type'] == 'ready':
                reg.register(json.dumps(event).encode())

        with patch.object(stream.time, 'monotonic_ns', side_effect=AssertionError('unexpected clock')), \
                patch.object(stream.time, 'perf_counter_ns', side_effect=AssertionError('unexpected clock')):
            stream.produce(self.config, self.save(), reg, emit)
        ready, first, second = rows
        self.assertTrue(ready['period_below_clock_resolution'])
        self.assertEqual(ready['origin_ns'], 100)
        self.assertEqual((first['tick_ns'], first['issued_ns'], first['phases']), (110, 111, list(stream.PHASES)))
        self.assertEqual((second['tick_ns'], second['issued_ns'], second['phases']),
                         (120, 122, list(stream.PHASES)[1:]))

    def test_late_start_never_reschedules_an_enrolled_tick_or_backdates_its_issue(self):
        self.work_feed()
        self.config.update(origin_ns=100, period_ns=10, tick_count=3)
        digest = self.save()
        config, _ = stream.load_config(self.file, digest, self.boot)
        samples = iter((125, 126, 126, 127, 128, 129, 130, 131))
        clock = replace(self.clock, now_ns=lambda: next(samples))
        reg = stream.Registration(clock)
        rows = []

        def emit(row):
            rows.append(row)
            if row['type'] == 'ready':
                reg.register(json.dumps(self.event('ctx', 'benign_exclusive_task', 102)).encode())

        journal = stream.InputCapture()
        origin = stream.produce(config, digest, reg, emit, capture=journal)
        self.assertEqual((rows[0]['origin_ns'], rows[0]['started_ns']), (100, 125))
        self.assertEqual([(r['tick_ns'], r['issued_ns']) for r in rows[1:]], [(110,127),(120,129),(130,131)])
        self.assertEqual([r['phases'] for r in rows[1:]], [list(stream.PHASES),list(stream.PHASES),['q0']])
        folder = self.file.parent
        sealed = journal.write(folder, config, origin)
        self.assertEqual([r['phases'] for r in replay(folder, sealed)], [r['phases'] for r in rows[1:]])

    def test_two_processes_preserve_real_arrivals_and_match_the_sealed_source_index(self):
        self.work_feed()
        self.config['origin_ns'] = self.clock.now_ns() + 500_000_000
        root = self.file.parent
        inputs, receiver = root/'inputs', root/'receiver'
        now = self.clock.now_ns()
        event = self.event('auth', 'benign_exclusive_task', now)
        sender = [*self.command(), '--capture-inputs', str(inputs)]
        pin = hashlib.sha256(self.file.read_bytes()).hexdigest()
        target = [sys.executable, '-B', '-m', 'workflow_phase_review.task_receiver', str(self.file), str(receiver),
                  '--config-sha256', pin, '--receiver', 'consumer', '--boot', self.boot]
        cwd = Path(__file__).resolve().parents[1]
        with subprocess.Popen(sender, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(json.dumps(event).encode()+b'\n')
                proc.stdin.close()
                cp = subprocess.run(target, cwd=cwd, stdin=proc.stdout, capture_output=True, timeout=15, check=True)
                self.assertEqual(proc.wait(timeout=10), 0)
                observations = json.loads(proc.stderr.read())['observations_sha256']
            finally:
                if proc.poll() is None:
                    proc.kill()
        end = self.clock.now_ns()
        summary = json.loads(cp.stdout)
        self.assertEqual((summary['planned'], summary['received'], summary['missing']), (4,4,0))
        originals = (receiver/'predictions.jsonl').read_bytes()
        journal = (receiver/'receiver.json').read_bytes()
        self.assertEqual(summary['predictions_sha256'], hashlib.sha256(originals).hexdigest())
        self.assertEqual(summary['receiver_sha256'], hashlib.sha256(journal).hexdigest())
        for line, receipt, row in zip(originals.splitlines(), json.loads(journal)['receipts'],
                                      replay(inputs, observations), strict=True):
            decision = json.loads(line)
            self.assertTrue(row['tick_ns'] <= decision['issued_ns'] <= receipt['received_ns'] <= end)
            self.assertEqual(row['phases'], receipt['observed_phase_sets']['combined'])
            self.assertEqual(row['phases'], decision['phases'])
        self.assertEqual(row['phases'], ['q0'])

    def test_receiver_keeps_gaps_and_rejects_reversed_order_foreign_config_or_bad_clock(self):
        from io import BytesIO
        self.work_feed()
        self.config.update(origin_ns=100, period_ns=10, tick_count=3)
        pin = self.save()
        ready = dict(self.config, type='ready', observer_profile=stream.WORK_VERSION, config_sha256=pin,
                     clock_function=self.clock.function, clock_implementation=self.clock.implementation, started_ns=1)
        first = dict(task_id='job', binding=self.binding, tick_ns=110, issued_ns=111, phases=['q0'],
                     context_only_phases=['q0'], type='decision', observer_profile=stream.WORK_VERSION)
        last = dict(first, tick_ns=130, issued_ns=131)

        def capture(header, rows, reader='consumer'):
            clock = replace(self.clock, now_ns=iter([135, 136]).__next__)
            pipe = BytesIO(b''.join(json.dumps(row).encode()+b'\n' for row in [header,*rows]))
            with tempfile.TemporaryDirectory() as folder:
                return receive(pipe, clock, self.config, pin, reader, Path(folder))

        self.assertEqual(capture(ready, [first,last])['missing'], 1)
        self.assertEqual(capture(ready, [])['missing'], 3)
        for rows in ([last,first], [first,first], [dict(last, issued_ns=136)], [dict(last, tick_ns=122)],
                     [dict(first, task_id='next')], [dict(first, phases=['q5'])]):
            with self.assertRaises(ValueError):
                capture(ready, rows)
        with self.assertRaises(ValueError):
            capture(dict(ready, config_sha256='0'*64), [first])
        for reader in ('feed', ' FEED ', ' ＳＥＲＶＩＣＥ '):
            with self.subTest(reader=reader), self.assertRaisesRegex(ValueError, 'separate receiver'):
                capture(ready, [first], reader=reader)

    def test_grid_origin_is_pinned_before_start_and_must_be_a_natural_clock_value(self):
        self.work_feed()
        self.config['origin_ns'] = 100
        pin = self.save()
        self.config['origin_ns'] = 101
        self.save()
        with self.assertRaises(ValueError):
            stream.load_config(self.file, pin, self.boot)
        for bad in (-1, True, 1.0, None):
            self.config['origin_ns'] = bad
            with self.subTest(origin=bad), self.assertRaises(ValueError):
                stream.load_config(self.file, self.save(), self.boot)

    def test_qpc_requires_windows_and_an_actual_qpc_implementation(self):
        domain = 'QPC/' + self.boot
        with patch.object(stream.sys, 'platform', 'linux'):
            with self.assertRaises(ValueError):
                stream.local_clock(domain, self.boot)
        info = SimpleNamespace(monotonic=True, adjustable=False, implementation='other', resolution=1e-6)
        with patch.object(stream.sys, 'platform', 'win32'), patch.object(stream.time, 'get_clock_info', return_value=info):
            with self.assertRaises(ValueError):
                stream.local_clock(domain, self.boot)
        with self.assertRaises(ValueError):
            stream.local_clock('QPC/' + self.boot + 'other', self.boot)
        self.config['binding'] = [*self.binding[:4], domain]
        with self.assertRaisesRegex(ValueError, 'registration clock'):
            stream.produce(self.config, self.save(), stream.Registration(self.clock), lambda row: None)

    @unittest.skipUnless(sys.platform == 'win32', 'requires Windows QueryPerformanceCounter')
    def test_windows_qpc_smoke_shares_the_actual_counter_between_producer_and_child(self):
        domain = 'QPC/' + self.boot
        self.binding[4] = domain
        self.config['period_ns'] = 10_000_000
        clock = stream.local_clock(domain, self.boot)
        self.assertEqual(clock.function, 'time.perf_counter_ns')
        start = time.perf_counter_ns()
        observed = self.event('case', self.kinds[0], start)
        rows = self.run_cli([observed])
        end = time.perf_counter_ns()
        self.assertEqual(rows[-1]['evidence_ids'], ['case'])
        self.assertTrue(all(start <= row['tick_ns'] <= row['issued_ns'] <= end for row in rows))

    def test_unregistered_source_or_caller_supplied_receipt_time_invalidates_input(self):
        now = time.monotonic_ns()
        benign = 'benign_exclusive_task'
        self.config['sources']['feed']['kinds'].append(benign)
        self.config['period_ns'] = 1_000_000
        for mutation in ({'source_id': 'unregistered'}, {'received_ns': now}):
            with self.subTest(mutation=mutation):
                records = [self.event('permitted', benign, now), {**self.event('bad', benign, now), **mutation}]
                reg = stream.Registration(self.clock)
                for event in records:
                    reg.register(json.dumps(event).encode())
                lines = []
                stream.produce(self.config, self.save(), reg, lines.append)
                self.assertTrue(all(row['phases'] == list(stream.PHASES)
                                    and row['reason'] == 'invalid_registration' for row in lines[1:]))

    def test_registration_cutoff_is_strict_and_queue_overflow_is_permanent(self):
        with patch.object(stream, 'MAX_INPUT_MESSAGES', 1), patch.object(
                stream.time, 'monotonic_ns', side_effect=[10, 11]):
            reg = stream.Registration(stream.local_clock(self.binding[4], self.boot))
            self.assertTrue(reg.register(b'first'))
            self.assertFalse(reg.register(b'overflow'))
            self.assertEqual(reg.before(10), ([], None))
            self.assertEqual(reg.before(11), ([(10, b'first')], None))
            self.assertEqual(reg.before(12), ([], 'registration_queue_overflow'))
            self.assertFalse(reg.register(b'late'))

    def test_bad_input_after_terminal_receipt_preserves_bound_closure(self):
        complete = 'task_completion_recorded'
        self.config['sources']['feed']['kinds'].append(complete)
        self.config['period_ns'] = 1_000_000
        for error in ('registration_read_error', 'invalid_registration'):
            with self.subTest(error=error):
                reg = stream.Registration(self.clock)
                reg.register(json.dumps(self.event('end', complete, time.monotonic_ns())).encode())
                if error == 'registration_read_error':
                    reg.register(failure=error)
                else:
                    reg.register(b'{}')
                lines = []
                stream.produce(self.config, self.save(), reg, lines.append)
                for r in lines[1:]:
                    self.assertEqual((r['task_applicability'], r['reason'], r['evidence_ids'], r['input_error']),
                                     ('closed', complete, ['end'], error))

    def test_receipt_retry_does_not_extend_freshness_or_overwrite_a_different_assertion(self):
        key = (*self.binding, 'job')
        registry = {'feed': {'kinds': self.kinds, 'max_age_ns': 6}}
        observer = stream.TaskPhaseObserver(key, registry)
        body = self.event('one', self.kinds[0], 1)['body']
        observer.receive('one', 'feed', body, 2)
        self.assertEqual(observer.decide(3)['phases'], list(stream.PHASES)[1:])
        observer.receive('one', 'feed', body, 7)
        self.assertEqual(observer.decide(8)['evidence_ids'], [])
        with self.assertRaisesRegex(ValueError, 'conflicting reuse'):
            observer.receive('one', 'feed', {**body, 'asof_ns': 8}, 9)

    def test_failed_pin_clock_or_grid_rejects_configuration(self):
        digest = self.save()
        with self.assertRaises(ValueError):
            stream.load_config(self.file, '0' * 64, self.boot)
        with self.assertRaises(ValueError):
            stream.load_config(self.file, digest, self.boot + 'foreign')
        self.config['tick_count'] = 0
        with self.assertRaises(ValueError):
            stream.load_config(self.file, self.save(), self.boot)

    def test_overlong_line_or_session_limit_explicitly_opens_decisions(self):
        from io import BytesIO

        reg = stream.Registration(self.clock)
        stream.read_input(BytesIO(b'x' * (stream.MAX_LINE_BYTES + 1)), reg)
        self.assertEqual(reg.before(time.monotonic_ns() + 1)[1], 'registration_record_too_large')
        self.config['period_ns'] = 1_000_000
        reg = stream.Registration(self.clock)
        now = time.monotonic_ns()
        for idx in range(2):
            reg.register(json.dumps(self.event(str(idx), self.kinds[0], now)).encode())
        lines = []
        with patch.object(stream, 'MAX_OBSERVATIONS', 1):
            stream.produce(self.config, self.save(), reg, lines.append)
        self.assertTrue(all(row['reason'] == 'registration_observation_limit' for row in lines[1:]))
