"""Passively estimate phases of one enrolled task from a trusted local registration pipe."""
import argparse
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import threading
import time

from workflow_queue_v2.stream import MAX_INPUT_MESSAGES, MAX_LINE_BYTES
from .evaluate import PHASES, binding, binding_fields, natural, parse, pinned, require
from .relation import CODES, UNKNOWN
from .task_replay import TaskPhaseObserver, validate_sources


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
    require(isinstance(doc, dict) and set(doc) ==
            {'profile', 'binding', 'task_id', 'period_ns', 'tick_count', 'sources'}
            and doc['profile'] in (CONFIG, WORK_CONFIG), 'invalid task stream configuration')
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


def produce(config, digest, registration, emit):
    key = binding(config, task_bound=True)
    clock = registration.clock
    require(clock.domain == key[4], 'registration clock differs from configured task clock')
    require(config.get('profile') in (CONFIG, WORK_CONFIG), 'invalid task stream profile')
    measured = config['profile'] == WORK_CONFIG
    version = WORK_VERSION if measured else VERSION
    observer = TaskPhaseObserver(key, config['sources'], measured_work=measured)
    origin = clock.now_ns()
    emit({'type': 'ready', 'observer_profile': version, **binding_fields(key),
          'origin_ns': origin, 'period_ns': config['period_ns'], 'tick_count': config['tick_count'],
          'config_sha256': digest, 'max_input_messages': MAX_INPUT_MESSAGES,
          'max_line_bytes': MAX_LINE_BYTES, 'max_observations': MAX_OBSERVATIONS,
          'clock_function': clock.function, 'clock_implementation': clock.implementation,
          'clock_resolution_ns': clock.resolution_ns,
          'period_below_clock_resolution': config['period_ns'] < clock.resolution_ns})
    received = 0
    failure = None
    for i in range(1, config['tick_count'] + 1):
        tick = origin + config['period_ns'] * i
        remaining = tick - clock.now_ns()
        while remaining > 0:
            time.sleep(min(remaining, 1_000_000_000) / 1e9)
            remaining = tick - clock.now_ns()
        batch, read_error = registration.before(tick)
        for arrived, line in batch:
            if failure:
                break
            if received == MAX_OBSERVATIONS:
                failure = 'registration_observation_limit'
                break
            try:
                event = parse(line)
                require(isinstance(event, dict) and set(event) == {'evidence_id', 'source_id', 'body'}
                        and isinstance(event['source_id'], str) and event['source_id'] in config['sources']
                        and isinstance(event['body'], dict), 'invalid registration envelope')
                observer.receive(event['evidence_id'], event['source_id'], event['body'], arrived)
                received += 1
            except (ValueError, RecursionError):
                failure = 'invalid_registration'
        # A reader fault follows the successfully registered prefix. Preserve a
        # terminal receipt from that prefix even when subsequent input is lost.
        failure = failure or read_error
        row = observer.decide(tick)
        if failure:
            row['input_error'] = failure
            if row['task_applicability'] != 'closed':
                row.update(phases=list(PHASES), context_only_phases=list(PHASES),
                           reason=failure, evidence_ids=[])
                if measured:
                    row.update(work_evidence_used=False, work_at_snapshot=dict.fromkeys(CODES, UNKNOWN),
                               snapshot_ns=None, queue_status='registration_invalid', work_evidence_ids=[],
                               telemetry='unknown')
        emit({**row, 'type': 'decision', 'observer_profile': version, 'issued_ns': clock.now_ns()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('--config-sha256', required=True)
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
    registration = Registration(clock)
    pipe = os.fdopen(os.dup(sys.stdin.fileno()), 'rb', buffering=0)
    threading.Thread(target=read_input, args=(pipe, registration), daemon=True).start()
    produce(config, args.config_sha256, registration,
            lambda row: print(json.dumps(row, separators=(',', ':'), allow_nan=False), flush=True))


if __name__ == '__main__':
    main()
