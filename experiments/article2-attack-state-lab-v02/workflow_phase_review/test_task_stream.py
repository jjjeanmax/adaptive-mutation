"""Passive current-clock task runner checks, including real subprocess I/O on Linux and Windows."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from . import task_stream as stream


class TaskStreamTests(unittest.TestCase):
    def setUp(self):
        bootfile = Path('/proc/sys/kernel/random/boot_id')
        self.boot = bootfile.read_text().strip() if bootfile.is_file() else 'test-boot'
        self.binding = ['host', 'sid', 'epoch', 'resource', 'CLOCK_MONOTONIC/' + self.boot]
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
        self.assertEqual(len(rows), self.config['tick_count'])
        for i, row in enumerate(rows, 1):
            self.assertEqual(row['tick_ns'], ready['origin_ns'] + i * self.config['period_ns'])
            self.assertGreaterEqual(row['issued_ns'], row['tick_ns'])
            self.assertEqual(row['observer_profile'], stream.VERSION)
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

    def test_unregistered_source_or_caller_supplied_receipt_time_invalidates_input(self):
        now = time.monotonic_ns()
        benign = 'benign_exclusive_task'
        self.config['sources']['feed']['kinds'].append(benign)
        self.config['period_ns'] = 1_000_000
        for mutation in ({'source_id': 'unregistered'}, {'received_ns': now}):
            with self.subTest(mutation=mutation):
                records = [self.event('permitted', benign, now), {**self.event('bad', benign, now), **mutation}]
                reg = stream.Registration()
                for event in records:
                    reg.register(json.dumps(event).encode())
                lines = []
                stream.produce(self.config, self.save(), reg, lines.append)
                self.assertTrue(all(row['phases'] == list(stream.PHASES)
                                    and row['reason'] == 'invalid_registration' for row in lines[1:]))

    def test_registration_cutoff_is_strict_and_queue_overflow_is_permanent(self):
        reg = stream.Registration()
        with patch.object(stream, 'MAX_INPUT_MESSAGES', 1), patch.object(
                stream.time, 'monotonic_ns', side_effect=[10, 11]):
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
                reg = stream.Registration()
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

        reg = stream.Registration()
        stream.read_input(BytesIO(b'x' * (stream.MAX_LINE_BYTES + 1)), reg)
        self.assertEqual(reg.before(time.monotonic_ns() + 1)[1], 'registration_record_too_large')
        self.config['period_ns'] = 1_000_000
        reg = stream.Registration()
        now = time.monotonic_ns()
        for idx in range(2):
            reg.register(json.dumps(self.event(str(idx), self.kinds[0], now)).encode())
        lines = []
        with patch.object(stream, 'MAX_OBSERVATIONS', 1):
            stream.produce(self.config, self.save(), reg, lines.append)
        self.assertTrue(all(row['reason'] == 'registration_observation_limit' for row in lines[1:]))
