"""Observe an actual local transport peer and an independent queue census for two concurrent reads."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import queue
import random
import socket
import tempfile
import threading
import time
from uuid import uuid4

from workflow_phase_review.relation import PHASE_REQUIREMENTS
from workflow_phase_review.task_replay import INVENTORY, PROVENANCE, QUEUE, TaskPhaseObserver

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / 'plan.json').read_bytes())
NOW = time.perf_counter_ns
ROLES = ('service_record', 'exercise_record')
FRAME = b'public-research-page\n'
DEPTH = 3
HOLD_S = 0.06
SOURCES = {'queue': {'kinds': [QUEUE], 'max_age_ns': PLAN['max_age_ns']},
           'egress': {'kinds': [INVENTORY, PROVENANCE, 'benign_exclusive_task', 'incident_exclusive_task',
                                PHASE_REQUIREMENTS['q3'][0], PHASE_REQUIREMENTS['q5'][0]],
                      'max_age_ns': PLAN['max_age_ns']}}


def encode(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def write(path, data):
    with path.open('xb') as f:
        f.write(data)
    return sha256(data).hexdigest()


def listener(resources):
    sock = resources.enter_context(socket.socket())
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    sock.settimeout(4)
    return sock


def accept_payload(endpoint, ledger):
    # The receiver does not see the ticket, prediction, injection mode or queue.
    conn, _ = endpoint.accept()
    with conn, conn.makefile('rb') as f:
        conn.settimeout(4)
        op = f.readline(80).decode().strip()
        data = f.read()
    write(ledger, encode({'operation_id': op, 'pages': data.count(FRAME), 'digest': sha256(data).hexdigest(),
                          'received_ns': NOW()}))


def record_routes(incoming, count):
    """Local egress recorder sees the enrolled socket handle, without the ticket or work queue."""
    records = {}
    for _ in range(count):
        op, duplicate, done = incoming.get(timeout=4)
        try:
            with duplicate:
                if op in records:
                    raise ValueError('duplicate local socket enrollment')
                records[op] = {'peer': list(duplicate.getpeername()), 'asof_ns': NOW()}
        finally:
            done.set()
    return records


def read_task(op, path, port, barrier, feed, route_input):
    pages = queue.Queue()
    for i in range(DEPTH):
        pages.put(i)
    admitted = pages.qsize()
    start = NOW()
    with socket.create_connection(('127.0.0.1', port), timeout=4) as conn:
        conn.sendall(op.encode() + b'\n')
        for index in range(admitted):
            pages.get_nowait()
            if path.is_dir():
                if str(index) not in {p.name for p in path.iterdir()}:
                    raise ValueError('missing directory entry')
                block = (path / str(index)).read_bytes()
            else:
                with path.open('rb') as f:
                    f.seek(index * len(FRAME))
                    block = f.read(len(FRAME))
            if block != FRAME:
                raise ValueError('incomplete page')
            conn.sendall(block)
            if index == 0:
                registered = threading.Event()
                route_input.put((op, conn.dup(), registered))
                if not registered.wait(4):
                    raise TimeoutError('egress observer')
                snapshot = {'admitted_units': admitted, 'remaining_units': pages.qsize(),
                            'resource_kind': 'directory' if path.is_dir() else 'file', 'asof_ns': NOW()}
                feed.put((op, snapshot))
                barrier.wait(timeout=4)
                time.sleep(HOLD_S)
    return {'operation_id': op, 'start_ns': start, 'end_ns': NOW()}


def interpret_route(role, operation_id, resource_kind):
    """Fixed local mapping for a single-purpose sink and one catalogued resource."""
    if role is None:
        return [('provenance', PROVENANCE, {})]
    if role == 'service_record':
        return [('service', 'benign_exclusive_task', {})]
    mechanism = PHASE_REQUIREMENTS['q3' if resource_kind == 'directory' else 'q5'][0]
    return [('case', 'incident_exclusive_task', {}), ('mechanism', mechanism, {'operation_id': operation_id}),
            ('inventory', INVENTORY, {'member_ids': ['mechanism-' + operation_id]})]


def estimate(key, events, cutoff):
    observer = TaskPhaseObserver(key, SOURCES, measured_work=True)
    for record in events:
        observer.receive(record['id'], record['body']['source_id'], record['body'], record['received_ns'])
    row = observer.decide(cutoff)
    issued = NOW()
    return {'phases': row['phases'], 'context_only': row['context_only_phases'],
            'evidence_ids': row['evidence_ids'], 'issued_ns': issued}


def pair(path, condition, pool, sequence, ledgers):
    sid, epoch = uuid4().hex, uuid4().hex
    domain = 'local-perf-counter/' + epoch
    ops = [uuid4().hex for _ in ROLES]
    roles = list(ROLES)
    random.SystemRandom().shuffle(roles)
    binding = ['file-service', sid, epoch, path.name, domain]
    feed, route_input, barrier = queue.Queue(), queue.Queue(), threading.Barrier(2)
    with ExitStack() as stack:
        endpoints = {r: listener(stack) for r in ROLES}
        registry = {s.getsockname(): r for r, s in endpoints.items()}
        receivers = [pool.submit(accept_payload, s, ledgers / f'{sequence}-{r}.json') for r, s in endpoints.items()]
        egress = pool.submit(record_routes, route_input, len(ops))
        workers = [pool.submit(read_task, op, path, endpoints[role].getsockname()[1], barrier, feed, route_input)
                   for op, role in zip(ops, roles)]
        observed = {op: [] for op in ops}
        inputs = {}
        routes = egress.result(timeout=5)
        for _ in ops:
            op, snapshot = feed.get(timeout=5)
            if op not in observed or op in inputs:
                raise ValueError('unknown or duplicate operation')
            inputs[op] = (routes[op], snapshot)
        kind = 'directory' if path.is_dir() else 'file'
        deferred = []
        ticket_rows = {}
        for i, op in enumerate(ops):
            route, snapshot = inputs[op]
            if condition == 'shared_endpoint':
                route = {'peer_host': route['peer'][0], 'asof_ns': route['asof_ns']}
                inputs[op] = route, snapshot
            reported_op = ops[1-i] if condition == 'foreign_operation' else op
            dest = registry.get(tuple(route.get('peer', ()))) if reported_op == op else None

            def append(kind_, source, at, tag, extra, records, member_op=op):
                owner = {'binding': binding, 'task_id': op}
                body = {**owner, 'source_id': source, 'asof_ns': at, 'kind': kind_, **extra}
                records.append({'id': tag + '-' + member_op, 'body': body, 'received_ns': NOW()})

            for tag, record_kind, extra in interpret_route(dest, op, kind):
                records = [] if condition == 'late_route' else observed[op]
                append(record_kind, 'egress', route['asof_ns'], tag, extra, records)
                if condition == 'late_route':
                    deferred.append((op, records[0]))
            declared_role = roles[1-i] if condition == 'wrong_ticket' else roles[i]
            ticket_rows[op] = []
            for tag, record_kind, extra in interpret_route(declared_role, op, kind):
                append(record_kind, 'egress', route['asof_ns'], tag, extra, ticket_rows[op])
            if condition != 'queue_unavailable':
                item = {'operation_id': op, **{k: snapshot[k] for k in ('resource_kind','admitted_units','remaining_units')}}
                append(QUEUE, 'queue', snapshot['asof_ns'], 'queue', {'complete': True, 'items': [item]}, observed[op])
                ticket_rows[op].append(observed[op][-1])
        cutoff = NOW()
        predictions = {}
        for op in ops:
            key = (*binding, op)
            predictions[op] = {'observed': estimate(key, observed[op], cutoff),
                               'ticket': estimate(key, ticket_rows[op], cutoff)}
        for op, record in deferred:
            record['received_ns'] = NOW()
            observed[op].append(record)
        jobs = [future.result(timeout=5) for future in workers]
        for future in receivers:
            future.result(timeout=5)
    prediction = {'sequence': sequence, 'binding': binding, 'resource_kind': kind, 'condition': condition,
                  'inputs': {op: {'route': inputs[op][0], 'queue': inputs[op][1],
                                  'reported_operation_id': ops[1-i] if condition == 'foreign_operation' else op,
                                  'ticket_role': roles[1-i] if condition == 'wrong_ticket' else roles[i]}
                             for i, op in enumerate(ops)}, 'endpoint_registry': [
                      [list(ep), role] for ep,role in sorted(registry.items())],
                  'observed_events': observed, 'ticket_events': ticket_rows, 'cutoff_ns': cutoff,
                  'predictions': predictions}
    write(ledgers / f'{sequence}-execution.json', encode(jobs))
    return prediction


def run(folder):
    folder.mkdir(parents=True, exist_ok=False)
    grid = [(kind, condition) for kind in PLAN['resources'] for condition in PLAN['conditions']
            for _ in range(PLAN['pairs_per_cell'])]
    random.Random(PLAN['shuffle_seed']).shuffle(grid)
    with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=5) as pool:
        resource = Path(temp)
        ledgers = resource / 'private-receivers'
        ledgers.mkdir()
        directory, file = resource / 'catalog', resource / 'document'
        directory.mkdir()
        for i in range(DEPTH):
            (directory / str(i)).write_bytes(FRAME)
        file.write_bytes(FRAME * DEPTH)
        with (folder / 'predictions.jsonl').open('xb') as out:
            for sequence, (kind, condition) in enumerate(grid):
                prediction = pair(directory if kind == 'directory' else file, condition, pool, sequence, ledgers)
                out.write(encode(prediction))
        freeze = {'predictions_sha256': sha256((folder / 'predictions.jsonl').read_bytes()).hexdigest(),
                  'plan_sha256': sha256((HERE / 'plan.json').read_bytes()).hexdigest(), 'frozen_ns': NOW(),
                  'clock': time.get_clock_info('perf_counter').implementation}
        write(folder / 'freeze.json', encode(freeze))
        opened_ns = NOW()
        references = [{'sequence': i, 'execution': json.loads((ledgers / f'{i}-execution.json').read_bytes()),
                       'receivers': {r: json.loads((ledgers / f'{i}-{r}.json').read_bytes()) for r in ROLES}}
                      for i in range(len(grid))]
        write(folder / 'reference.json', encode({'opened_ns': opened_ns, 'predictions_sha256': freeze['predictions_sha256'],
                                                'records': references}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output)
