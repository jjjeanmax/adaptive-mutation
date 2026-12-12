"""Passive same-host use-time status experiment with an ordinary three-line file read."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
import random
from tempfile import TemporaryDirectory
from threading import Event, Lock
import time
from uuid import uuid4

from workflow_phase_guard.consumer_guard import CONSUMER_PROFILE, ConsumerGuard
from workflow_phase_guard.estimator import ALL, Guard, LOCAL_PROFILE


CONDITIONS = ('ended_before_probe', 'ended_after_probe_before_use', 'active_at_use')
CONTENTS = b'first\nsecond\nthird\n'
CLOCK = time.perf_counter_ns
MAX_AGE_NS = 2_000_000_000
CARD_VALID_NS = 4_000_000_000
WAIT_S = 5


def get_schedule(seed, repeats):
    if repeats < 1:
        raise ValueError('repeats must be positive')
    order = list(CONDITIONS) * repeats
    random.Random(seed).shuffle(order)
    return order


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def append(stream, value):
    line = encode(value)
    stream.write(line + b'\n')
    stream.flush()
    os.fsync(stream.fileno())
    return sha256(line).hexdigest()


class Service:
    """The status interface reads the live queue; recording of real work has a separate channel."""

    def __init__(self):
        self.lock = Lock()
        self.active = {}
        self.incoming = Queue()
        self.admission = Queue()
        self.reply = Queue()
        self.finish_notices = Queue()
        self.release_remaining_reads = Event()

    def read(self, file):
        binding, task = self.incoming.get(timeout=WAIT_S)
        with file.open('rb') as stream:
            pending = deque([stream.readline] * 3)
            with self.lock:
                begin = CLOCK()
                self.active[(tuple(binding), task)] = pending
                depth = len(pending)
                snapshot = CLOCK()
            receipt = [binding[1], binding[2], 'B', task, depth, begin, 1]
            self.admission.put((binding, task, begin, snapshot, [['B', task, depth, receipt]]))
            read_begin = CLOCK()
            parts = [pending.popleft()()]
            if not self.release_remaining_reads.wait(WAIT_S):
                raise TimeoutError('service read barrier')
            while pending:
                parts.append(pending.popleft()())
            read_end = CLOCK()
            with self.lock:
                del self.active[(tuple(binding), task)]
                end = CLOCK()
        self.finish_notices.put({'binding': binding, 'task_id': task, 'kind': 'finish',
                                 'seq': 3, 'source_ns': end})
        self.reply.put((task, b''.join(parts)))
        return {'binding': binding, 'task_id': task, 'service_begin_ns': begin,
                'service_end_ns': end, 'read_begin_ns': read_begin, 'read_end_ns': read_end,
                'service_bytes_read': sum(map(len, parts)),
                'service_content_sha256': sha256(b''.join(parts)).hexdigest()}

    def status(self, binding, task, request_id):
        with self.lock:
            active = (tuple(binding), task) in self.active
            observed = CLOCK()
        return {'binding': list(binding), 'task_id': task, 'request_id': request_id,
                'active': active, 'source_ns': observed}


def caller(service, binding, task, done):
    begin = CLOCK()
    service.incoming.put((list(binding), task))
    returned_task, payload = service.reply.get(timeout=WAIT_S)
    end = CLOCK()
    if returned_task != task:
        raise ValueError('wrong client response')
    done.set()
    return {'caller_begin_ns': begin, 'caller_end_ns': end, 'bytes_read': len(payload),
            'content_sha256': sha256(payload).hexdigest()}


def assess_status(baseline, reply, *, binding, task, request_id, sent, used):
    if len(baseline['phases']) != 1:
        return list(ALL), 'baseline_withheld'
    if reply is None:
        return list(ALL), 'probe_unavailable'
    if (not isinstance(reply, dict) or reply.get('request_id') != request_id
            or reply.get('task_id') != task or reply.get('binding') != binding
            or type(reply.get('active')) is not bool):
        return list(ALL), 'probe_identity_mismatch'
    if not (type(reply.get('source_ns')) is int and type(reply.get('received_ns')) is int and
            sent <= reply['source_ns'] <= reply['received_ns'] <= used and
            used - reply['source_ns'] <= MAX_AGE_NS):
        return list(ALL), 'probe_time_invalid'
    if reply['active']:
        return list(baseline['phases']), 'probe_confirmed_active'
    return list(ALL), 'probe_reports_inactive'


def initial_estimate(service):
    binding, task, begin, snapshot, items = service.admission.get(timeout=WAIT_S)
    available = CLOCK()
    validity = [begin, begin + CARD_VALID_NS]
    guard = Guard(*binding, task, max_age_ns=MAX_AGE_NS,
                  evidence_profile=LOCAL_PROFILE, context_phases=('q3','q5'))
    guard.card(binding=binding, task_token=task, work_token=task, ticket='exercise',
               mechanisms=('inventory','readout'), start_ns=begin, end_ns=validity[1],
               available_ns=available)
    guard.snapshot(binding=binding, source_ns=snapshot, available_ns=available,
                   revision=1, items=items)
    tick = CLOCK()
    while tick <= available:
        tick = CLOCK()
    row = guard.decide(tick)
    issued = CLOCK()
    consumer = ConsumerGuard(binding, task, period_ns=MAX_AGE_NS, max_age_ns=MAX_AGE_NS,
                             evidence_profile=CONSUMER_PROFILE)
    for kind, seq, source, interval in [('open', 1, begin, validity), ('progress', 2, snapshot, None)]:
        consumer.lifecycle(kind=kind, binding=binding, task_token=task, seq=seq,
                           source_ns=source, received_ns=CLOCK(), interval=interval)
    received = CLOCK()
    arrived = consumer.receive(row, task_token=task, issued_ns=issued, received_ns=received)
    return consumer, row, issued, received, arrived


def finish_call(service, done):
    service.release_remaining_reads.set()
    if not done.wait(WAIT_S):
        raise TimeoutError('client did not return')


def episode(idx, condition, file, clock_name, predictions, references):
    task, sid, epoch, nonce = (uuid4().hex for _ in range(4))
    binding = ['local-service', sid, epoch, 'booked/' + task, clock_name]
    service = Service()
    done = Event()
    with ThreadPoolExecutor(max_workers=2) as workers:
        server_record = workers.submit(service.read, file)
        client_record = workers.submit(caller, service, binding, task, done)
        try:
            consumer, row, issued, received, arrived = initial_estimate(service)
            if condition == 'ended_before_probe':
                finish_call(service, done)
            sent = CLOCK()
            reply = service.status(binding, task, nonce)
            reply['received_ns'] = CLOCK()
            if condition == 'ended_after_probe_before_use':
                finish_call(service, done)
            used = CLOCK()
            baseline = consumer.use(used)
            args = dict(binding=binding, task=task, request_id=nonce, sent=sent, used=used)
            probe, why = assess_status(baseline, reply, **args)
            unavailable, missing = assess_status(baseline, None, **args)
            pred = {
                'index': idx, 'condition': condition, 'binding': binding, 'clock': clock_name,
                'task_id': task, 'request_id': nonce, 'snapshot_ns': row['snapshot_ns'],
                'tick_ns': row['tick_ns'], 'issued_ns': issued, 'received_ns': received,
                'request_sent_ns': sent, 'probe_reply': reply, 'used_ns': used,
                'initial_phases': arrived['phases'],
                'decisions': {'baseline': baseline['phases'], 'probe': probe, 'unavailable': unavailable},
                'reasons': {'baseline': baseline['reason'], 'probe': why, 'unavailable': missing},
            }
            pred_hash = append(predictions, pred)
            fixed = CLOCK()
        finally:
            service.release_remaining_reads.set()
        if not done.wait(WAIT_S):
            raise TimeoutError('missing final client response')
        opened = CLOCK()
        source = server_record.result(timeout=WAIT_S)
        client = client_record.result(timeout=WAIT_S)
        # The instrumented loss discards the terminal notice for every consumer arm.
        # Its content is opened through the scoring channel only after decision fixation.
        suppressed = service.finish_notices.get(timeout=WAIT_S)
        append(references, {**source, **client, 'index': idx, 'prediction_sha256': pred_hash,
                            'prediction_fixed_ns': fixed, 'reference_opened_ns': opened,
                            'suppressed_finish': suppressed})


def collect(out_dir, seed, repeats):
    output = Path(out_dir)
    conditions = get_schedule(seed, repeats)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise FileExistsError('collection directory is not empty')
    clock = time.get_clock_info('perf_counter').implementation
    with (output/'schedule.json').open('xb') as schedule_file:
        append(schedule_file, {'seed': seed, 'repeats': repeats, 'conditions': conditions, 'clock': clock,
                               'study_sha256': sha256(Path(__file__).read_bytes()).hexdigest()})
    with TemporaryDirectory() as working, (output/'predictions.jsonl').open('xb') as predictions, \
            (output/'references.jsonl').open('xb') as references:
        file = Path(working)/'plain.txt'
        file.write_bytes(CONTENTS)
        for idx, condition in enumerate(conditions):
            episode(idx, condition, file, clock, predictions, references)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=131226)
    parser.add_argument('--repeats', type=int, default=8)
    args = parser.parse_args()
    collect(args.collect, args.seed, args.repeats)
