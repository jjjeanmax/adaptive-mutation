"""Paired, non-actuating EVE-NG measurement. No credentials or guest addressing here."""
from concurrent.futures import ThreadPoolExecutor
from random import Random
import sys
from uuid import uuid4

from . import assignment, run
from ..evaluate import binding_fields, require
from ..task_assignment import make_registration
from ..task_delivery import confirm
from ..task_replay import TaskPhaseObserver

PLAN = '8bc06110353c63d5b8d96cf5d1da398176e3df09'
CONDITIONS = ('stable', 'common', 'switch', 'future', 'missing', 'foreign', 'stale')
METHODS = ('registered', 'first', 'latest')
MS = run.MS
SOURCES = {k: dict(v, max_age_ns=700 * MS) for k, v in assignment.SOURCES.items()}
BUDGET = 500 * MS
RESOURCES = ('directory', 'file')


def schedule():
    rng = Random(211745)
    for _ in range(4):
        items = [(condition, resource) for condition in CONDITIONS for resource in RESOURCES]
        rng.shuffle(items)
        for condition, resource in items:
            yield condition, resource, rng.randrange(2)


def route(lane, exercise_lane, condition, part):
    switched = (condition == 'switch' and part >= 2) or (condition == 'future' and part == 3)
    return 'exercise' if (lane == exercise_lane) != switched else 'service'


def context(key, operation, resource, claimed, start):
    identity = binding_fields(key)
    index = RESOURCES.index(resource) + 1
    batch = run.events(identity, 'routine' if claimed == 'service' else 'exercise',
                       'healthy', index, start, operation)
    batch.append(make_registration(identity, operation, 1, start, batch))
    return batch


def dispatch(peer, row, part, role, now):
    query = dict(session=row['session'], task=row['task'], operation=row['operation'],
                 resource=row['resource'], part=part, nonce=uuid4().hex)
    started = now()
    source = peer['source'].call(query)
    data = source.pop('data')
    read = now()
    require(source['role'] == 'source' and all(source[k] == v for k, v in query.items())
            and source['sha256'] == run.digest(bytes.fromhex(data)), 'invalid source reply')
    sent = now()
    sink = peer[role].call(dict(query, data=data))
    arrived = now()
    return dict(started_ns=started, read_ns=read, sent_ns=sent, arrived_ns=arrived,
                source=source, channel=role, sink=sink)


def inputs(rows, lane):
    row = rows[lane]
    first, second = row['transfers'][:2]
    fault = row['condition']
    observed = (rows[1-lane]['transfers'][1] if fault == 'foreign' else
                first if fault == 'stale' else None if fault == 'missing' else second)

    def send(t):
        src = t['source']
        return dict(sent_ns=t['sent_ns'], **{k: src[k] for k in (
            'session', 'task', 'operation', 'part', 'resource', 'nonce', 'sha256')})

    def proof(t):
        return None if t is None else dict(record=t['sink'], channel=t['channel'], available_ns=t['arrived_ns'])

    return [(send(first), proof(first)), (send(second), proof(observed))]


def decide(key, batch, available, operation, resource, receipts, tick):
    """No fault name, expected label, final receipt or address from the scenario."""
    observer = TaskPhaseObserver(key, SOURCES, measured_work=True)
    for event in batch:
        observer.receive(event['evidence_id'], event['source_id'], event['body'], available)
    state = observer.decide(tick)
    registered = state['phases'][0] if len(state['phases']) == 1 else None
    outputs = dict(registered=dict(phase=registered, status=state['reason'],
                                   valid_until_ns=state['valid_until_ns'],
                                   automatic_defender_action_authorized=False))
    for method, (sent, proof) in zip(METHODS[1:], receipts, strict=True):
        outputs[method] = confirm(state, key=key, token=operation, resource=resource, sent=sent,
                                  proof=proof, lifetime_ns=500 * MS)
    return dict(state=state, methods=outputs)


def observe(rows, lane, now):
    row = rows[lane]
    receipts = inputs(rows, lane)
    tick = now()
    result = decide(tuple(row['key']), row['batch'], row['available_ns'], row['operation'], row['resource'],
                    receipts, tick)
    wire = run.encode(result)
    issued = now()
    # Local diagnostic consumer, after serialization and decoding of the complete message.
    result = run.parse(wire)
    received = now()
    return dict(tick_ns=tick, issued_ns=issued, received_ns=received, result=result)


def collect(folder, peers, *, cases=None):
    """Freeze each pair of decisions before sending the last parts. Fetch peer logs separately."""
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain, ident).now_ns
    with ThreadPoolExecutor(2) as pool, (folder / 'raw.jsonl').open('xb') as log, (
            folder / 'frozen.jsonl').open('xb') as frozen:
        for pair, (condition, resource, exercise) in enumerate(schedule() if cases is None else cases):
            session = uuid4().hex
            rows = []
            start = now()
            for lane in (0, 1):
                task, operation = uuid4().hex, uuid4().hex
                key = ['paired-reader', session, 'one', 'pages', domain, task]
                claimed = route(lane, exercise, condition, 1)
                if condition == 'common':
                    claimed = 'exercise' if claimed == 'service' else 'service'
                batch = context(key, operation, resource, claimed, start)
                rows.append(dict(plan=PLAN, pair=pair, lane=lane, condition=condition, session=session,
                                 task=task, operation=operation, key=key, resource=resource, start_ns=start,
                                 batch=batch, available_ns=now(), transfers=[]))
            for part, delay in enumerate((0, 200, 550), 1):
                run.wait_until(now, start + delay * MS)
                jobs = [pool.submit(dispatch, peers[i], row, part, route(i, exercise, condition, part), now)
                        for i, row in enumerate(rows)]
                for row, job in zip(rows, jobs, strict=True):
                    row['transfers'].append(job.result(timeout=30))
                if part == 2:
                    run.wait_until(now, start + 350 * MS)
                    for lane, row in enumerate(rows):
                        row.update(observe(rows, lane, now))
                        frozen.write(run.encode(row))
                    frozen.flush()
            for row in rows:
                log.write(run.encode(row))
            log.flush()
            print(pair, condition, resource, flush=True)
