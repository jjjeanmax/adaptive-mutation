"""Passively estimate phases of one enrolled task from a trusted local registration pipe."""
import argparse
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import threading
import time

from workflow_queue_v2.stream import MAX_INPUT_MESSAGES, MAX_LINE_BYTES
from .evaluate import PHASES, binding, binding_fields, natural, parse, pinned, require
from .relation import CODES, UNKNOWN
from .task_replay import WORK_INPUT, WORK_SOURCES, TaskPhaseObserver, validate_sources


VERSION = 'Lab02-context-task-stream/1'
CONFIG = 'Lab02-task-stream-config/1'
WORK_CONFIG = 'Lab02-task-stream-config/2'
WORK_VERSION = 'Lab02-context-task-stream/2'
MAX_OBSERVATIONS = 4096


@dataclass(frozen=True)
class LocalClock:
    domain: str
    function: str
    implementation: str
    resolution_ns: float
    now_ns: Callable[[], int]


def local_clock(domain, boot):
    require(isinstance(boot, str) and boot.strip(), 'missing current boot identifier')
    if domain == 'CLOCK_MONOTONIC/' + boot:
        function = 'monotonic'
        now = time.monotonic_ns
    elif domain == 'QPC/' + boot and sys.platform == 'win32':
        function = 'perf_counter'
        now = time.perf_counter_ns
    else:
        raise ValueError('unsupported clock domain or foreign boot identifier')
    info = time.get_clock_info(function)
    require(info.monotonic and not info.adjustable and info.resolution > 0, 'invalid local clock properties')
    if function == 'perf_counter':
        require(info.implementation in ('QueryPerformanceCounter', 'QueryPerformanceCounter()'),
                'requested QPC clock is unavailable in this runtime')
    return LocalClock(domain, 'time.' + function + '_ns', info.implementation, info.resolution * 1e9, now)


def load_config(path, digest, boot):
    doc = parse(pinned(path, digest))
    required = {'profile', 'binding', 'task_id', 'period_ns', 'tick_count', 'sources'}
    require(isinstance(doc, dict) and set(doc) in (required, required | {'origin_ns'})
            and doc['profile'] in (CONFIG, WORK_CONFIG), 'invalid task stream configuration')
    if 'origin_ns' in doc:
        require(doc['profile'] == WORK_CONFIG and natural(doc['origin_ns']), 'expected a registered /2 origin')
    key = binding(doc, task_bound=True)
    clock = local_clock(key[4], boot)
    for field in ('period_ns', 'tick_count'):
        require(natural(doc[field]) and doc[field] > 0, 'expected a positive ' + field)
    validate_sources(doc['sources'], version_two=True, measured_work=doc['profile'] == WORK_CONFIG)
    return doc, clock


class Registration:
    """Atomic local registration time. An overrun invalidates subsequent decisions."""

    def __init__(self, clock):
        self.clock = clock
        self.lock = threading.Lock()
        self.pending = deque()
        self.failure = None

    def register(self, line=None, *, failure=None):
        with self.lock:
            if self.failure:
                return False
            now = self.clock.now_ns()
            if len(self.pending) >= MAX_INPUT_MESSAGES or failure:
                self.failure = (now, failure or 'registration_queue_overflow')
                return False
            self.pending.append((now, line))
            return True

    def before(self, tick):
        with self.lock:
            batch = []
            while self.pending and self.pending[0][0] < tick:
                batch.append(self.pending.popleft())
            error = self.failure[1] if self.failure and self.failure[0] < tick else None
            return batch, error


def read_input(pipe, registration):
    with pipe:
        try:
            while True:
                line = pipe.readline(MAX_LINE_BYTES + 1)
                if not line:
                    return
                if len(line) > MAX_LINE_BYTES:
                    registration.register(failure='registration_record_too_large')
                    return
                if not registration.register(line):
                    return
        except OSError:
            registration.register(failure='registration_read_error')


def envelope(line, sources):
    event = parse(line)
    require(isinstance(event, dict) and set(event) == {'evidence_id', 'source_id', 'body'}
            and isinstance(event['source_id'], str) and event['source_id'] in sources
            and isinstance(event['evidence_id'], str) and event['evidence_id'].strip()
            and isinstance(event['body'], dict), 'invalid registration envelope')
    return event


def source_kind(event, key, sources):
    """Attribute a damaged payload only when its intact routing fields agree."""
    body, source = event['body'], event['source_id']
    kind = body.get('kind')
    if (body.get('source_id') == source and isinstance(kind, str)
            and kind in sources[source]['kinds'] and binding(body, task_bound=True) == key):
        return kind
    return None


def produce(config, digest, registration, emit, *, capture=None):
    key = binding(config, task_bound=True)
    clock = registration.clock
    require(clock.domain == key[4], 'registration clock differs from configured task clock')
    require(config.get('profile') in (CONFIG, WORK_CONFIG), 'invalid task stream profile')
    measured = config['profile'] == WORK_CONFIG
    version = WORK_VERSION if measured else VERSION
    observer = TaskPhaseObserver(key, config['sources'], measured_work=measured)
    started = clock.now_ns()
    # Late startup must not move any enrolled tick. The actual issue time
    # remains on the original clock even when several deadlines have passed.
    origin = config.get('origin_ns', started)
    require(natural(origin), 'invalid enrolled origin')
    emit({'type': 'ready', 'observer_profile': version, **binding_fields(key),
          'started_ns': started,
          'origin_ns': origin, 'period_ns': config['period_ns'], 'tick_count': config['tick_count'],
          'config_sha256': digest, 'max_input_messages': MAX_INPUT_MESSAGES,
          'max_line_bytes': MAX_LINE_BYTES, 'max_observations': MAX_OBSERVATIONS,
          'clock_function': clock.function, 'clock_implementation': clock.implementation,
          'clock_resolution_ns': clock.resolution_ns,
          'period_below_clock_resolution': config['period_ns'] < clock.resolution_ns})
    batches = timed_batches(registration, origin, config['period_ns'], config['tick_count'])
    if capture is not None:
        batches = capture.observe(batches)
    for row in decisions(observer, config['sources'], batches, measured=measured):
        emit({**row, 'type': 'decision', 'observer_profile': version, 'issued_ns': clock.now_ns()})
    return origin


def timed_batches(registration, origin, period, count):
    clock = registration.clock
    for i in range(1, count + 1):
        tick = origin + period * i
        remaining = tick - clock.now_ns()
        while remaining > 0:
            time.sleep(min(remaining, 1_000_000_000) / 1e9)
            remaining = tick - clock.now_ns()
        yield tick, *registration.before(tick)


def decisions(observer, sources, batches, *, measured):
    """Consume only the registered prefix. Issue times belong to the live writer."""
    key = observer.key
    received = 0
    failure = None
    # A missing work observation breaks token continuity for this registration.
    # Other issuers may still establish context or positively confirm completion.
    work_failure = None
    rejected_work_ids = set()
    conflicting_id = None
    for tick, batch, read_error in batches:
        for arrived, line in batch:
            if failure:
                break
            if received == MAX_OBSERVATIONS:
                failure = 'registration_observation_limit'
                break
            received += 1
            kind = None
            ref = None
            try:
                event = envelope(line, sources)
                if measured:
                    ref = event['evidence_id']
                    prior = observer.assertions.get(ref)
                    require(prior is None or prior[0] == event['source_id'], 'conflicting evidence issuer')
                    require(ref not in rejected_work_ids or event['source_id'] == work_failure,
                            'reused ID from unavailable work source')
                    kind = source_kind(event, key, sources)
                    if work_failure and kind in WORK_SOURCES:
                        # Do not let an independent issuer reuse a discarded evidence ID.
                        rejected_work_ids.add(ref)
                        continue
                observer.receive(event['evidence_id'], event['source_id'], event['body'], arrived)
            except (ValueError, RecursionError):
                if kind in WORK_SOURCES:
                    work_failure = event['source_id']
                    rejected_work_ids.add(ref)
                else:
                    failure = 'invalid_registration'
                    if ref in observer.assertions:
                        conflicting_id = ref
        # A reader fault follows the successfully registered prefix. Preserve a
        # terminal receipt from that prefix even when subsequent input is lost.
        failure = failure or read_error
        row = observer.decide(tick, work_source_invalid=work_failure is not None)
        if failure:
            row['input_error'] = failure
            for field in ('mandate_status', 'mandate_evidence_ids', 'mandate_code', 'withdrawal_notice',
                          'service_status', 'execution_evidence_id', 'service_cut_ns', 'service_evidence',
                          'service_queue_id', 'secondary_code', 'usage', 'usage_status',
                          'lineage_status','lineage_evidence'):
                row.pop(field, None)
            if 'operation_binding' in row:
                row.update(operation_binding=dict(status=failure), unbound=None)
            if row['task_applicability'] != 'closed' or conflicting_id in row['evidence_ids']:
                row.update(phases=list(PHASES), context_only_phases=list(PHASES),
                           task_applicability='unverified', reason=failure, evidence_ids=[])
                if measured:
                    row.update(work_evidence_used=False, valid_until_ns=None, work_at_snapshot=dict.fromkeys(CODES, UNKNOWN),
                               snapshot_ns=None, queue_status='registration_invalid', work_evidence_ids=[],
                               context_only_evidence_ids=[], telemetry='unknown')
        elif work_failure:
            row.update(input_error='invalid_work_observation', failed_work_source_id=work_failure)
        yield row


class InputCapture:
    """Keep the original registration stamps in memory. Publish an index only after the last tick."""

    def __init__(self):
        self.events = []
        self.failure = None

    def observe(self, batches):
        for tick, batch, failure in batches:
            if not self.failure:
                if failure or len(self.events) + len(batch) > MAX_OBSERVATIONS:
                    self.failure = failure or 'registration_observation_limit'
                else:
                    self.events.extend(batch)
            yield tick, batch, failure

    def write(self, folder, config, origin):
        require(not self.failure, 'incomplete registration journal')
        require(config['profile'] == WORK_CONFIG, 'capture requires a measured-work stream')
        key = binding(config, task_bound=True)
        roster = [{**binding_fields(key), 'origin_ns': origin, 'period_ns': config['period_ns'],
                   'tick_count': config['tick_count'],
                   'end_ns': origin + (config['tick_count'] + 1) * config['period_ns']}]

        def put(name, value):
            raw = (json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n').encode()
            with (folder / name).open('xb') as f:
                f.write(raw)
            return sha256(raw).hexdigest()

        index = {}
        for number, (arrived, line) in enumerate(self.events):
            event = envelope(line, config['sources'])
            ref, source = event['evidence_id'], event['source_id']
            require(ref not in index and source_kind(event, key, config['sources']) is not None,
                    'journal requires unique and attributable events')
            # Never use a supplied identifier as a file name.
            payload = f'observation-{number}.json'
            receipt = dict(profile='Lab02-task-observation-receipt/1', **binding_fields(key),
                           source_id=source, evidence_id=ref, available_ns=arrived,
                           observation_sha256=put(payload, event['body']))
            name = f'receipt-{number}.json'
            index[ref] = dict(file=name, sha256=put(name, receipt), source_id=source, observation_file=payload)
        return put('observations.json', dict(profile=WORK_INPUT, roster_sha256=put('roster.json', roster),
                                             online_evidence=index, sources=config['sources']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('--config-sha256', required=True)
    parser.add_argument('--capture-inputs', type=Path, help='new local folder for registered /2 input receipts')
    parser.add_argument('--boot', help='operator-supplied local boot identifier when the OS does not expose it')
    args = parser.parse_args()
    boot = args.boot
    boot_file = Path('/proc/sys/kernel/random/boot_id')
    if boot_file.is_file():
        local = boot_file.read_text().strip()
        if boot is not None and boot != local:
            parser.error('supplied boot identifier differs from the local boot')
        boot = local
    try:
        config, clock = load_config(args.config, args.config_sha256, boot)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    capture = None
    if args.capture_inputs is not None:
        if config['profile'] != WORK_CONFIG:
            parser.error('input capture requires /2')
        args.capture_inputs.mkdir(mode=0o700, exist_ok=False)
        capture = InputCapture()
    registration = Registration(clock)
    pipe = os.fdopen(os.dup(sys.stdin.fileno()), 'rb', buffering=0)
    threading.Thread(target=read_input, args=(pipe, registration), daemon=True).start()
    origin = produce(config, args.config_sha256, registration,
                     lambda row: print(json.dumps(row, separators=(',', ':'), allow_nan=False), flush=True),
                     capture=capture)
    if capture is not None:
        pin = capture.write(args.capture_inputs, config, origin)
        print(json.dumps({'observations_sha256': pin}), file=sys.stderr)


if __name__ == '__main__':
    main()
