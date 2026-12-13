"""Collect benign, paired local reads with isolated measurement channels."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
import platform
import random
import sys
import tempfile
import threading
import time
import uuid

from .estimator import CLASSES, PROFILES, serve_observer


HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / 'protocol.json').read_bytes())
CLOCK = time.perf_counter_ns
MS = 1_000_000
CONTENTS = b'purpose-study-public-fixture'
DIGEST = sha256(CONTENTS * 2).hexdigest()


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()


def token():
    return uuid.uuid4().hex


def receiver(conn, folder, role):
    """Receives actual payload; its local destination supplies the reference category."""
    with (folder / (role + '.jsonl')).open('xb') as archive:
        conn.send('ready')
        while True:
            msg = conn.recv()
            if msg is None:
                return
            binding, payload = msg
            receipt = {'binding': binding, 'received_ns': CLOCK(), 'sha256': sha256(payload).hexdigest()}
            archive.write(canonical(receipt))
            archive.flush()


def issuer(conn):
    conn.send('ready')
    while True:
        requested = conn.recv()
        if requested is None:
            return
        stamp = CLOCK()
        conn.send([dict(target=target, binding=b, kind='agreement', purpose=purpose, source_ns=stamp,
                        expires_ns=stamp + 2_000 * MS) for target, b, purpose in requested])


def observe(conn):
    conn.send('ready')
    serve_observer(conn)


def start(ctx, function, args):
    main, peer = ctx.Pipe()
    process = ctx.Process(target=function, args=(peer, *args))
    process.start()
    peer.close()
    if not main.poll(15) or main.recv() != 'ready':
        raise RuntimeError(f'{function.__name__} failed to become ready')
    return main, process


def do_read(path, binding, gate, endpoint, records):
    start_ns = CLOCK()
    first = path.read_bytes()
    records.append(dict(kind='reading', target=binding['task'], binding=binding, source_ns=CLOCK()))
    gate.wait(5)
    time.sleep(PLAN['worker_interread_hold_ms'] / 1000)
    second = path.read_bytes()
    end_ns = CLOCK()
    endpoint.send((binding, first + second))
    return {'binding': binding, 'start_ns': start_ns, 'end_ns': end_ns,
            'sha256': sha256(first + second).hexdigest()}


def bindings():
    common = dict(session=token(), parent=token(), epoch=token(), executor=token(), resource='sample',
                  operation='read', admission='general', history='empty')
    return [dict(common, task=token()) for _ in range(2)]


def episode(pool, path, source, observer, sinks, condition, predictions, service):
    items = bindings()
    assignments = list(CLASSES)
    random.SystemRandom().shuffle(assignments)
    requests = []
    for i, binding in enumerate(items):
        j = 1 - i if condition == 'neighbor_agreement' else i
        purpose = assignments[1-j] if condition == 'wrong_purpose' else assignments[j]
        requests.append((binding['task'], items[j], purpose))
    source.send(requests)
    if not source.poll(5):
        raise TimeoutError('issuer')
    tickets = source.recv()
    observer.send(('begin', items))
    if condition not in ('missing_agreement', 'late_agreement'):
        observer.send(('ingest', tickets))
    events = []
    gate = threading.Barrier(3)
    readers = [pool.submit(do_read, path, b, gate, sinks[role], events) for b, role in zip(items, assignments)]
    gate.wait(5)
    if condition != 'missing_queue':
        observer.send(('ingest', events))
    observer.send(('predict', None))
    if not observer.poll(5):
        raise TimeoutError('observer')
    tick, rows = observer.recv()
    delivered = CLOCK()
    if condition == 'late_agreement':
        observer.send(('ingest', tickets))
    observer.send(('audit', None))
    evidence = observer.recv()
    predictions.write(canonical(dict(condition=condition, bindings=items, evidence=evidence, tick_ns=tick,
                                     delivered_ns=delivered, predictions=rows)))
    for job in readers:
        service.write(canonical(job.result(timeout=5)))


def registered():
    pins = json.loads((HERE / 'registration.json').read_bytes())
    for filename, digest in pins.items():
        if sha256((HERE / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f'file differs from registration: {filename}')
    return sha256((HERE / 'registration.json').read_bytes()).hexdigest()


def run(output, commit):
    digest = registered()
    if len(commit) != 40 or any(c not in 'abcdef0123456789' for c in commit):
        raise ValueError('supply the published protocol commit')
    output.mkdir()
    schedule = PLAN['conditions'] * PLAN['pairs_per_condition']
    random.Random(PLAN['schedule_seed']).shuffle(schedule)
    ctx = mp.get_context('spawn')
    origin = time.time_ns()
    with tempfile.TemporaryDirectory() as working, ExitStack() as stack:
        folder = Path(working)
        path = folder / 'sample'
        path.write_bytes(CONTENTS)
        actors = []
        for fn, args in [(issuer, ()), (observe, ()), *((receiver, (folder, role)) for role in CLASSES)]:
            channel, proc = start(ctx, fn, args)
            stack.callback(channel.close)
            stack.callback(proc.terminate)
            actors.append((channel, proc))
        source, observer = [entry[0] for entry in actors[:2]]
        sinks = {role: entry[0] for role, entry in zip(CLASSES, actors[2:])}
        with (output / 'predictions.jsonl').open('xb') as predictions, (folder / 'intervals').open('xb') as service:
            with ThreadPoolExecutor(max_workers=2) as pool:
                for condition in schedule:
                    episode(pool, path, source, observer, sinks, condition, predictions, service)
        frozen = sha256((output / 'predictions.jsonl').read_bytes()).hexdigest()
        freeze_time = CLOCK()
        freeze = dict(registration_commit=commit, registration_sha256=digest, predictions_sha256=frozen,
                      frozen_ns=freeze_time, run_started_utc_ns=origin, pairs_planned=len(schedule),
                      os_family=platform.system(), python=sys.version.split()[0], clock=time.get_clock_info('perf_counter').implementation)
        (output / 'freeze.json').write_bytes(canonical(freeze))
        for i, (conn, process) in enumerate(actors):
            conn.send(('stop', None) if i == 1 else None)
            process.join(8)
            if process.exitcode != 0:
                raise RuntimeError(f'process {i} failed')
        opened_ns = CLOCK()
        intervals = [json.loads(line) for line in (folder / 'intervals').read_bytes().splitlines()]
        receipts = [{**json.loads(line), 'actual_destination': role} for role in CLASSES
                    for line in (folder / (role + '.jsonl')).read_bytes().splitlines()]
        reference = dict(opened_ns=opened_ns, predictions_sha256=frozen, intervals=intervals, receipts=receipts)
        (output / 'reference.json').write_bytes(canonical(reference))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--published-commit', required=True)
    args = parser.parse_args()
    run(args.output, args.published_commit)
