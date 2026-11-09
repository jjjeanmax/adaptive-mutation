from pathlib import Path
import base64
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / 'deployment/eve-ng-operator/root_causal_dev_transcript_v5.py'
spec = importlib.util.spec_from_file_location('root_transcript_SOFTWARE_test_v2', P)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FakeChannel:
    closed = False
    def __init__(self, chunks):
        self.chunks, self.sent = list(chunks), []
    def recv_ready(self):
        return bool(self.chunks)
    def recv(self, count):
        raw = self.chunks.pop(0)
        if len(raw) > count:
            self.chunks.insert(0, raw[count:])
        return raw[:count]
    def sendall(self, raw):
        self.sent.append(raw)


class Decoder:
    def feed(self, raw):
        return raw, b''


class Clock:
    def __init__(self):
        self.count = 0
    def __call__(self):
        self.count += 1
        return {'wall_ns': 100000000000 + self.count, 'QPC_ns': self.count,
                'Windows_boot': 12345, 'clock_domain': 'SOFTWARE-test-Root-QPC'}


def frame(name, sequence=1):
    return {'kind': m.PREFIX + name, 'protocol_version': 1, 'nonce': 'abc123',
            'sequence': sequence, 'run_id': 'run', 'binding_hash': 'a' * 64,
            'workflow_instance_id': 'workflow', 'operation_instance_id': 'operation',
            'activity_code': 'inventory', 'control_sha256': 'b' * 64, 'payload': {}}


def control():
    value = frame('CONTROL')
    value.pop('control_sha256')
    value['control'] = 'BEGIN_RELEASE'
    return value


def reader(chunks, clock=None, decoder=None):
    import re
    return m.FrameReader(FakeChannel(chunks), decoder or Decoder(), re.compile(r'\x1b\[[0-9;]*m'), clock or Clock())


class RootTranscriptSoftwareTests(unittest.TestCase):
    def test_same_recv_preserves_BEGIN_READY_and_footer_with_echo_noise(self):
        begin, ready = frame('BEGIN_ACK'), frame('READY_TO_RETURN')
        release = m.canonical(control())
        prefix = '__V5_CAUSAL_DEV_END_abc123__'
        chunk = (b"printf 'not-a-footer\\n'\r\n" + release + b'\r\n' +
                 m.canonical(begin) + b'\r\n' + m.canonical(ready) + b'\r\n' +
                 (prefix + ':0\r\n').encode())
        clock = Clock()
        r = reader([chunk], clock)
        r.register_release_echo(release)
        a = r.read_expected(begin['kind'], timeout_s=.1, expected_fields={'sequence': 1})
        b = r.read_expected(ready['kind'], timeout_s=.1)
        footer = r.read_footer(prefix, timeout_s=.1)
        self.assertEqual(a['frame'], begin)
        self.assertEqual(b['frame'], ready)
        self.assertEqual(a['first_complete_clock'], b['first_complete_clock'])
        self.assertEqual(b['first_complete_clock'], footer['first_complete_clock'])
        self.assertEqual(clock.count, 1)
        self.assertEqual(footer['footer']['exit_code'], 0)
        self.assertFalse(footer['actual_GT_admission'])
        self.assertEqual(len(r.observations()), 5)
        a['frame']['sequence'] = 99
        self.assertEqual(r.observations()[2]['frame']['sequence'], 1)

    def test_partial_line_uses_finishing_recv_clock_and_original_raw(self):
        raw = m.canonical(frame('BEGIN_ACK')) + b'\r\n'
        clock = Clock()
        r = reader([raw[:70], raw[70:]], clock)
        receipt = r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
        self.assertEqual(receipt['first_complete_clock']['QPC_ns'], 2)
        self.assertEqual(base64.b64decode(receipt['raw_decoded_line_base64']), raw)
        self.assertEqual(receipt['raw_sha256'], m.sha(raw))

    def test_duplicate_expected_frame_refused_with_both_raw_observations(self):
        raw = m.canonical(frame('BEGIN_ACK')) + b'\n'
        r = reader([raw + raw])
        with self.assertRaises(m.FrameReadError) as caught:
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
        self.assertEqual(len(r.observations()), 2)
        self.assertEqual(caught.exception.receipt['refusal_detail'], 'duplicate_expected_control_frame')
        with self.assertRaises(m.FrameReadError):
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)

    def test_duplicate_keys_nonfinite_types_and_unknown_JSON_refused(self):
        raw = m.canonical(frame('BEGIN_ACK'))
        bad = [raw.replace(b'"payload":{}', b'"payload":{},"payload":{}'),
               raw.replace(b'"payload":{}', b'"payload":{"x":NaN}'),
               raw.replace(b'"payload":{}', b'"payload":{"x":1e999}'),
               raw.replace(b'"sequence":1', b'"sequence":true'),
               raw.replace(b'BEGIN_ACK', b'UNKNOWN'), b'[]', b'false', b'false ', b'null \t', b'true  ', b'NaN', b'Infinity']
        for data in bad:
            with self.subTest(data=data):
                r = reader([data + b'\n'])
                with self.assertRaises(m.FrameReadError) as caught:
                    r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
                self.assertEqual(base64.b64decode(caught.exception.receipt['raw_decoded_line_base64']), data + b'\n')
                self.assertEqual(caught.exception.receipt['first_complete_clock']['QPC_ns'], 1)

    def test_exact_registered_echo_and_order_guards(self):
        release = m.canonical(control())
        r = reader([release.replace(b'"run"', b'"different"') + b'\n'])
        r.register_release_echo(release)
        with self.assertRaises(m.FrameReadError):
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
        r = reader([m.canonical(frame('READY_TO_RETURN')) + b'\n'])
        with self.assertRaises(m.FrameReadError):
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)

    def test_telnet_replies_use_only_supplied_channel(self):
        class ReplyDecoder:
            def feed(self, raw):
                return raw, b'qualified-Telnet-reply'
        r = reader([m.canonical(frame('BEGIN_ACK')) + b'\n'], decoder=ReplyDecoder())
        r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
        self.assertEqual(r.channel.sent, [b'qualified-Telnet-reply'])

    def test_clock_failure_retains_received_bytes_without_invented_time(self):
        raw = m.canonical(frame('BEGIN_ACK')) + b'\n'
        def bad_clock():
            raise OSError('SOFTWARE-clock-failure')
        r = reader([raw], bad_clock)
        with self.assertRaises(m.FrameReadError):
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.1)
        self.assertEqual(base64.b64decode(r.partial_state()['last_unparsed_recv_base64']), raw)
        self.assertEqual(r.observations(), ())

    def test_explicit_timeout_and_partial_bytes(self):
        r = reader([b'{"incomplete":'])
        with self.assertRaises(m.FrameReadError) as caught:
            r.read_expected(m.PREFIX + 'BEGIN_ACK', timeout_s=.005)
        self.assertEqual(caught.exception.reason, 'control_read_deadline')
        self.assertGreater(r.partial_state()['pending_decoded_bytes'], 0)

    def test_sealed_release_immutable_caller_mutation_and_journal_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'root.jsonl'
            packet, clock = control(), Clock()()
            j = m.RootJournal(path, header={'run': 'SOFTWARE-test'})
            sealed = j.seal_release(packet, clock)
            packet['payload']['mutated'] = True
            clock['wall_ns'] = 0
            self.assertNotIn(b'mutated', sealed.raw_json)
            self.assertEqual(sealed.sha256_raw, m.sha(sealed.raw_json))
            with self.assertRaises(AttributeError):
                sealed.raw_json = b'changed'
            j.close()
            rows = [json.loads(line) for line in path.read_bytes().splitlines()]
            previous = None
            for index, row in enumerate(rows):
                digest = row.pop('record_sha256')
                self.assertEqual(digest, m.sha(m.canonical(row)))
                self.assertEqual(row['ordinal'], index)
                self.assertEqual(row['previous_record_sha256'], previous)
                previous = digest
            self.assertGreater(rows[1]['clock']['wall_ns'], 0)
            with self.assertRaises(FileExistsError):
                m.RootJournal(path, header={})

    def test_failed_fsync_retained_and_no_resume_or_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'root.jsonl'
            j = m.RootJournal(path, header={})
            with patch.object(m.os, 'fsync', side_effect=OSError('SOFTWARE-fsync-failure')):
                with self.assertRaises(OSError):
                    j.append('received', {'metadata': 1}, Clock()())
            self.assertTrue(j.failed)
            self.assertEqual(len(path.read_bytes().splitlines()), 2)
            with self.assertRaises(ValueError):
                j.append('retry', {}, Clock()())
            j.close()

    def test_partial_write_retained_and_never_treated_as_durable_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'root.jsonl'
            j = m.RootJournal(path, header={})
            original = j._stream
            class ShortWriter:
                def write(self, raw):
                    count = len(raw) // 2
                    original.write(raw[:count])
                    original.flush()
                    return count
                def close(self):
                    original.close()
            j._stream = ShortWriter()
            with self.assertRaises(ValueError):
                j.append('received', {'metadata': 1}, Clock()())
            self.assertTrue(j.failed)
            self.assertEqual(path.read_bytes().count(b'\n'), 1)
            self.assertFalse(path.read_bytes().endswith(b'\n'))
            with self.assertRaises(ValueError):
                j.append('retry', {}, Clock()())
            j.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
