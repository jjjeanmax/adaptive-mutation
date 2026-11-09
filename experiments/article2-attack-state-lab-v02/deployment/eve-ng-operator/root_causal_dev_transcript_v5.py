"""Bounded control metadata on an ALREADY OPEN caller-owned console.

No connection, clock sampling, file or network activity occurs on import.
This is NOT an actual GT factory. The timeout is cooperative with the supplied
channel's recv_ready contract; the caller must retain its independently owned
outer process deadline. Only the caller's existing TelnetDecoder/ANSI are used.
"""
from collections import deque
from typing import NamedTuple
import base64
import hashlib
import json
import math
import os
import re
import time

LIMIT = 65536
PREFIX = 'NATIVE_V5_CAUSAL_DEV_'
KINDS = frozenset(PREFIX + name for name in (
    'READY', 'REGISTERED', 'BEGIN_ACK', 'READY_TO_RETURN', 'END_ACK', 'CLOSED', 'ERROR'))
FRAME_KEYS = frozenset(('kind', 'protocol_version', 'nonce', 'sequence', 'run_id',
    'binding_hash', 'workflow_instance_id', 'operation_instance_id', 'activity_code',
    'control_sha256', 'payload'))
CONTROL_KEYS = (FRAME_KEYS - {'control_sha256'}) | {'control'}
FOOTER = re.compile(r'(__V5_CAUSAL_DEV_END_[A-Za-z0-9-]{1,128}__):(0|[1-9][0-9]{0,2})\Z')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(value, reason):
    if not value:
        raise ValueError(reason)


def _json_types(value, depth=0):
    need(depth <= 16, 'control_JSON_depth_limit')
    if type(value) is dict:
        for key, item in value.items():
            need(type(key) is str and len(key) <= 256, 'control_JSON_key_type')
            if item is not None and (key.endswith('_ns') or key in (
                    'sequence', 'seq', 'protocol_version', 'pid', 'start_ticks', 'Windows_boot')):
                need(type(item) is int and item >= 0, 'control_integer_field_type')
            _json_types(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _json_types(item, depth + 1)
    else:
        need(value is None or type(value) in (str, int, bool, float), 'control_JSON_value_type')
        if type(value) is float:
            need(math.isfinite(value), 'control_JSON_nonfinite')


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'control_JSON_duplicate_key')
            result[key] = value
        return result
    def constant(_):
        raise ValueError('control_JSON_nonfinite')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    _json_types(value)
    return value


def clock_copy(clock):
    need(type(clock) is dict and set(clock) == {
        'wall_ns', 'QPC_ns', 'Windows_boot', 'clock_domain'}, 'closed_Root_clock_required')
    need(all(type(clock[k]) is int and clock[k] >= 0 for k in (
        'wall_ns', 'QPC_ns', 'Windows_boot')), 'exact_Root_integer_clock_required')
    need(type(clock['clock_domain']) is str and 0 < len(clock['clock_domain']) <= 256,
         'Root_clock_domain_required')
    return json.loads(canonical(clock))


def validate_common(frame, control=False):
    need(type(frame) is dict and set(frame) == (CONTROL_KEYS if control else FRAME_KEYS),
         'closed_control_frame_required')
    need(type(frame['protocol_version']) is int and frame['protocol_version'] == 1,
         'control_protocol_version_required')
    need(type(frame['nonce']) is str and 0 < len(frame['nonce']) <= 128, 'control_nonce_type')
    need(type(frame['payload']) is dict, 'control_payload_object_required')
    for key in ('run_id', 'workflow_instance_id', 'operation_instance_id', 'activity_code'):
        need(frame[key] is None or type(frame[key]) is str and 0 < len(frame[key]) <= 256,
             'control_identity_field_type')
    for key in ('binding_hash',) if control else ('binding_hash', 'control_sha256'):
        need(frame[key] is None or type(frame[key]) is str and
             re.fullmatch('[0-9a-f]{64}', frame[key]) is not None, 'control_digest_field_type')
    need(frame['sequence'] is None or type(frame['sequence']) is int and frame['sequence'] >= 0,
         'control_sequence_type')
    if control:
        need(frame['kind'] == PREFIX + 'CONTROL' and frame['control'] in (
            'REGISTER', 'BEGIN_RELEASE', 'RETURN_RELEASE') and type(frame['sequence']) is int,
            'closed_release_control_required')
    else:
        need(frame['kind'] in KINDS, 'unknown_control_JSON_kind')


class FrameReadError(ValueError):
    def __init__(self, reason, receipt=None):
        super().__init__(reason)
        self.reason = reason
        self.receipt = receipt


class FrameReader:
    def __init__(self, channel, decoder, ansi_regex, clock_sample):
        self.channel, self.decoder, self.ansi = channel, decoder, ansi_regex
        self.clock_sample = clock_sample
        self._buffer = bytearray()
        self._queue, self._records = deque(), []
        self._record_bytes = self._wire_bytes = self._line_index = self._recv_index = 0
        self._seen, self._echoes, self._echo_seen = set(), set(), set()
        self._unparsed_recv = b''
        self.failed = None

    def _fail(self, reason, receipt=None):
        self.failed = reason
        raise FrameReadError(reason, receipt)

    def register_release_echo(self, packetbytes):
        need(type(packetbytes) is bytes and 0 < len(packetbytes) <= LIMIT, 'sealed_release_bytes_required')
        raw = packetbytes[:-1] if packetbytes.endswith(b'\n') else packetbytes
        value = strict_json(raw)
        validate_common(value, control=True)
        need(raw == canonical(value), 'release_echo_must_be_exact_canonical_preimage')
        digest = sha(raw)
        need(digest not in self._echoes, 'release_echo_preimage_already_registered')
        self._echoes.add(digest)

    def _retain(self, receipt):
        raw = canonical(receipt)
        if len(self._records) >= 64 or self._record_bytes + len(raw) > LIMIT:
            self._fail('bounded_control_receipt_limit')
        self._records.append(raw)
        self._record_bytes += len(raw)
        return json.loads(raw)

    def observations(self):
        return tuple(json.loads(raw) for raw in self._records)

    def partial_state(self):
        return {'pending_decoded_bytes': len(self._buffer),
                'pending_decoded_base64': base64.b64encode(self._buffer).decode('ascii'),
                'last_unparsed_recv_base64': base64.b64encode(self._unparsed_recv).decode('ascii'),
                'received_wire_bytes': self._wire_bytes, 'failed': self.failed,
                'actual_GT_admission': False}

    def _line(self, raw, received):
        self._line_index += 1
        receipt = {'kind': 'ROOT_FIRST_COMPLETE_CONTROL_LINE_V1',
            'line_index': self._line_index, 'receive_index': self._recv_index,
            'first_complete_clock': received, 'raw_decoded_line_base64': base64.b64encode(raw).decode('ascii'),
            'raw_sha256': sha(raw), 'raw_bytes': len(raw), 'actual_GT_admission': False}
        try:
            text = self.ansi.sub('', raw.decode('utf8')).rstrip('\r\n')
        except (UnicodeError, ValueError, TypeError):
            receipt['category'] = 'invalid_encoding'
            self._fail('control_line_encoding_invalid', self._retain(receipt))
        match = FOOTER.fullmatch(text)
        if match:
            receipt.update(category='footer', footer={'prefix': match[1], 'exit_code': int(match[2])})
            key = ('footer', match[1])
            if int(match[2]) > 255 or key in self._seen:
                self._fail('footer_invalid_or_duplicate', self._retain(receipt))
            self._seen.add(key)
            self._queue.append(self._retain(receipt))
            return
        stripped = text.strip()
        looks_json = bool(stripped) and (stripped[0] in '{["-0123456789' or stripped in ('true', 'false', 'null', 'NaN', 'Infinity', '-Infinity'))
        if not looks_json:
            # Shell command/printf echoes are not frames or normal-exit proof.
            receipt.pop('raw_decoded_line_base64')
            receipt['category'] = 'non_JSON_console_noise'
            self._retain(receipt)
            return
        try:
            frame = strict_json(text)
            need(type(frame) is dict, 'control_JSON_top_level_object_required')
            if frame.get('kind') == PREFIX + 'CONTROL':
                validate_common(frame, control=True)
                digest = sha(text.encode('utf8'))
                need(digest in self._echoes and digest not in self._echo_seen,
                     'release_echo_unknown_preimage_or_duplicate')
                self._echo_seen.add(digest)
                receipt.update(category='exact_registered_release_echo', frame=frame)
                self._retain(receipt)
                return
            validate_common(frame)
            key = (frame['kind'], frame['sequence'], frame['workflow_instance_id'], frame['operation_instance_id'])
            need(key not in self._seen, 'duplicate_expected_control_frame')
            self._seen.add(key)
        except (ValueError, TypeError, RecursionError) as error:
            receipt['category'] = 'refused_JSON_control'
            receipt['refusal_detail'] = str(error) if str(error) in {
                'control_JSON_depth_limit', 'control_JSON_key_type', 'control_integer_field_type',
                'control_JSON_value_type', 'control_JSON_nonfinite', 'control_JSON_duplicate_key',
                'control_JSON_top_level_object_required', 'closed_control_frame_required',
                'control_protocol_version_required', 'control_nonce_type', 'control_payload_object_required',
                'control_identity_field_type', 'control_digest_field_type', 'control_sequence_type',
                'closed_release_control_required', 'unknown_control_JSON_kind',
                'release_echo_unknown_preimage_or_duplicate', 'duplicate_expected_control_frame'
            } else 'control_JSON_decode_or_type_invalid'
            self._fail('control_JSON_schema_kind_duplicate_or_value_refused', self._retain(receipt))
        receipt.update(category='frame', frame=frame)
        self._queue.append(self._retain(receipt))

    def _next(self, timeout_s):
        if self.failed:
            self._fail(self.failed)
        need(type(timeout_s) in (int, float) and math.isfinite(timeout_s) and 0 < timeout_s <= 300,
             'explicit_bounded_read_timeout_required')
        deadline = time.monotonic() + timeout_s
        while not self._queue:
            if time.monotonic() >= deadline:
                self._fail('control_read_deadline')
            if self.channel.recv_ready():
                try:
                    raw = self.channel.recv(4096)
                except Exception:
                    self._fail('control_recv_failed')
                if type(raw) is not bytes or not raw:
                    self._fail('control_channel_closed')
                self._unparsed_recv = raw
                self._wire_bytes += len(raw)
                if self._wire_bytes > LIMIT:
                    self._fail('bounded_control_text_limit')
                try:
                    received = clock_copy(self.clock_sample())  # before decode/parse; once per recv
                except Exception:
                    self._fail('Root_clock_sample_invalid_or_unavailable')
                self._recv_index += 1
                try:
                    plain, replies = self.decoder.feed(raw)
                    need(type(plain) is bytes and type(replies) is bytes, 'TelnetDecoder_feed_contract_required')
                    if replies:
                        self.channel.sendall(replies)
                except Exception:
                    self._fail('TelnetDecoder_or_supplied_channel_contract_failed')
                self._buffer.extend(plain)
                while b'\n' in self._buffer:
                    index = self._buffer.index(10) + 1
                    line = bytes(self._buffer[:index])
                    del self._buffer[:index]
                    self._line(line, received)
                self._unparsed_recv = b''
            elif getattr(self.channel, 'closed', False):
                self._fail('control_channel_closed')
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._fail('control_read_deadline')
                time.sleep(min(.03, remaining))
            if time.monotonic() >= deadline and not self._queue:
                self._fail('control_read_deadline')
        return self._queue.popleft()

    def read_expected(self, kind, *, timeout_s, expected_fields=None):
        need(kind in KINDS, 'known_expected_frame_kind_required')
        receipt = self._next(timeout_s)
        frame = receipt.get('frame')
        if receipt['category'] != 'frame' or frame['kind'] != kind:
            self._fail('unexpected_ordered_control_frame', receipt)
        if expected_fields is not None:
            need(type(expected_fields) is dict and set(expected_fields) <= FRAME_KEYS,
                 'expected_fields_must_be_control_fields')
            if any(canonical(frame[key]) != canonical(value) for key, value in expected_fields.items()):
                self._fail('expected_control_fields_differ', receipt)
        return json.loads(canonical(receipt))

    def read_footer(self, expected_prefix, *, timeout_s):
        need(type(expected_prefix) is str, 'exact_footer_prefix_required')
        receipt = self._next(timeout_s)
        if receipt['category'] != 'footer' or receipt['footer']['prefix'] != expected_prefix:
            self._fail('unexpected_ordered_footer', receipt)
        return json.loads(canonical(receipt))


class SealedRelease(NamedTuple):
    raw_json: bytes
    wire_bytes: bytes
    sha256_raw: str
    journal_ordinal: int
    journal_record_sha256: str


class RootJournal:
    """New-only file, bounded hash chain and file fsync. Not directory/GT admission."""
    def __init__(self, path, *, header):
        self._stream = open(path, 'xb')
        self._last_sha, self._ordinal, self._total = None, 0, 0
        self.failed = False
        try:
            self._append('header', header, None)
        except BaseException:
            self._stream.close()
            raise

    def _append(self, event, payload, clock):
        need(not self.failed, 'root_journal_failed_no_resume_or_retry')
        need(type(event) is str and re.fullmatch('[A-Za-z0-9_.-]{1,80}', event), 'journal_event_type_required')
        _json_types(payload)
        row = {'schema_version': 1, 'kind': 'ROOT_CAUSAL_DEV_TRANSCRIPT_JOURNAL_V1',
               'ordinal': self._ordinal, 'event': event, 'clock': clock,
               'payload': payload, 'previous_record_sha256': self._last_sha, 'actual_GT_admission': False}
        digest = sha(canonical(row))
        raw = canonical({**row, 'record_sha256': digest}) + b'\n'
        need(self._total + len(raw) <= LIMIT, 'bounded_root_journal_limit')
        try:
            need(self._stream.write(raw) == len(raw), 'root_journal_short_write')
            self._stream.flush()
            os.fsync(self._stream.fileno())
        except BaseException:
            self.failed = True
            raise
        self._last_sha, self._ordinal = digest, self._ordinal + 1
        self._total += len(raw)
        return json.loads(raw)

    def append(self, event, payload, clock):
        return self._append(event, payload, clock_copy(clock))

    def seal_release(self, packet, clock):
        _json_types(packet)
        validate_common(packet, control=True)
        raw = canonical(packet)
        record = self.append('release_sealed_before_send', {
            'raw_json_base64': base64.b64encode(raw).decode('ascii'),
            'sha256_raw': sha(raw), 'wire_sha256': sha(raw + b'\n')}, clock)
        return SealedRelease(raw, raw + b'\n', sha(raw), record['ordinal'], record['record_sha256'])

    def close(self):
        self._stream.close()
