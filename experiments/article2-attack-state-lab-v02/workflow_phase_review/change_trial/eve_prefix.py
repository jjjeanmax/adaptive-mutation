"""Paired fixture trial. Before further transfer, observe actual processing of part 1."""
from random import Random
import sys
from uuid import uuid4

from . import eve_purpose as p, run
from ..task_prefix import process, METHODS, permits_continuation
from ..evaluate import require

PLAN = '6034a2c6ec8b529cc5babb8aa3d7beac16cf52e9'
CASES = ('direct', 'invert', 'missing', 'lost', 'foreign', 'switch', 'switch_invert')
POLICIES = ('control', *METHODS)


def schedule():
    jobs = [(block, count, case, resource, policy) for block in (1, 2) for count in range(3)
            for case in CASES for resource in ('directory', 'file') for policy in POLICIES]
    Random(211913).shuffle(jobs)
    yield from jobs


def decide(pair, lane, tick, *, adapter=None):
    row = pair[lane]
    case, record, probe = row['condition'], row['reservation'], row['probe']
    if adapter is not None:
        record, probe = adapter(pair, lane)
    elif case.endswith('invert'):
        record = dict(record, stream={'count': 'buffer', 'buffer': 'count'}[record['stream']])
    elif case == 'missing':
        record = None
    elif case == 'foreign':
        probe = pair[1-lane]['probe']
    elif case == 'lost':
        probe = None
    first = row['parts'][0]
    return process(row['request'], record, probe, first=first['sink'], start=row['start_ns'],
                   admitted=row['admitted_ns'], arrived=first['arrived_ns'], asked=row['asked_ns'],
                   challenge=row['challenge'], available=row['available_ns'], tick=tick, ttl=p.TTL)


def authorized(row, now):
    return permits_continuation(row, now, p.BUDGET)


def collect(folder, source, receiver, probe, *, design=None):
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain, ident).now_ns
    folder.mkdir(exist_ok=False)
    with (folder / 'raw.jsonl').open('xb') as log, (folder / 'frozen.jsonl').open('xb') as frozen:
        jobs = design.schedule() if design else schedule()
        for i, (block, count, case, resource, policy) in enumerate(jobs):
            session = uuid4().hex
            tasks, ops = [[uuid4().hex for _ in range(2)] for _ in range(2)]
            start = now()
            result = receiver.call(dict(op='enroll', session=session, mode='both', resource=resource,
                                        tasks=tasks, operations=ops, retain_count=count,
                                        switch=case.startswith('switch')))
            admitted = now()
            require(len(result['requests']) == len(result['reservations']) == 2, 'missing reservation')
            rows = []
            for lane, req in enumerate(result['requests']):
                require(req['task'] == tasks[lane] and req['operation'] == ops[lane]
                        and req['resource'] == resource and req['session'] == session, 'wrong enrollment')
                first = p.send_part(dict(request=req, policy='control'), 1, now, source, receiver)
                rows.append(dict(plan=design.PLAN if design else PLAN, clock=domain, block=block, pair=i, lane=lane, condition=case,
                                 mode='both', policy=policy, request=req, reservation=result['reservations'][lane],
                                 start_ns=start, admitted_ns=admitted, parts=[first]))
            for row in rows:
                challenge = uuid4().hex
                asked = now()
                answer = probe.call(dict(row['request'], challenge=challenge, nonce=row['parts'][0]['sink']['nonce']))
                row.update(challenge=challenge, asked_ns=asked, available_ns=now(), probe=answer)
            run.wait_until(now, start + 100*p.MS)
            for lane, row in enumerate(rows):
                tick = now()
                wire = run.encode((design.decide if design else decide)(rows, lane, tick))
                issued = now()
                decision = run.parse(wire)
                received = now()
                row.update(tick_ns=tick, decision=decision, issued_ns=issued, received_ns=received)
                frozen.write(run.encode(row))
                row['attempts'] = []
            frozen.flush()
            for part in (2, 3):
                for row in rows:
                    if len(row['parts']) != part-1:
                        continue
                    event = p.send_part(row, part, now, source, receiver, check=authorized)
                    row['attempts'].append(dict(at_ns=event['started_ns'], status=event['status']))
                    if event['status'] == 'sent':
                        row['parts'].append(event)
                    if event['status'] == 'expired_after_read':
                        row['undelivered'] = event
            closing = now()
            require(receiver.call(dict(op='close', session=session)) == {'closed': True}, 'missing closure')
            closed = now()
            for row in rows:
                log.write(run.encode(dict(row, closing_ns=closing, closed_ns=closed)))
            log.flush()
            if i % 24 == 23:
                print(i+1, 'sessions', flush=True)


def execute(folder, dmz, internal):
    p.execute(folder, dmz, internal, prefix_trial=collect)
