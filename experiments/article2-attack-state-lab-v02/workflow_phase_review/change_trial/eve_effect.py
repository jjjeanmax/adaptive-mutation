"""Paired physical reassembly study. Acts only on the next local fixture read."""
from concurrent.futures import ThreadPoolExecutor
from random import Random
import sys
from uuid import uuid4

from . import eve_trial as trial, run
from ..task_delivery import recover

PLAN = '7bf2bf0aa5cb460b2b3a29d9fc1597c0dd25d7b1'
POLICIES = ('control', 'registered', 'latest', 'retry')
CONDITIONS = (*trial.CONDITIONS, 'outage')
MS = run.MS


def schedule():
    rng = Random(211812)
    for block in (1, 2):
        pairs = []
        for condition in CONDITIONS:
            for resource in trial.RESOURCES:
                exercise = rng.randrange(2)
                pairs.extend((block, condition, resource, exercise, policy) for policy in POLICIES)
        rng.shuffle(pairs)
        yield from pairs


def request(peer, sent, now):
    queries = []
    for channel in ('service', 'exercise'):
        challenge = uuid4().hex
        asked = now()
        reply = peer[channel].call(dict(lookup=sent['nonce'], challenge=challenge))
        queries.append(dict(channel=channel, challenge=challenge, asked_ns=asked, available_ns=now(), reply=reply))
    return queries


def visible(rows, lane):
    transfers = trial.inputs(rows, lane)
    if rows[lane]['condition'] == 'outage':
        transfers[1] = transfers[1][0], None
    return transfers


def assess(row, transfers, tick, replies=None):
    """Only public task facts and time-stamped receipts cross this interface."""
    if replies is not None:
        sent, _ = transfers[1]
        transfers = [transfers[0], (sent, recover(sent, replies, tick))]
    result = trial.decide(tuple(row['key']), row['batch'], row['available_ns'], row['operation'],
                          row['resource'], transfers, tick)
    return result['methods']


def messages(row, queries):
    return [] if row['condition'] == 'outage' else queries


def measure(rows, lane, peer, now):
    row = rows[lane]
    prefix = visible(rows, lane)
    initial = now()
    provisional = assess(row, prefix, initial)['latest']
    queried = row['policy'] == 'retry' and provisional['phase'] is None
    queries = request(peer, prefix[1][0], now) if queried else []
    replies = messages(row, queries) if queried else None
    run.wait_until(now, row['start_ns'] + 350 * MS)
    tick = now()
    wire = run.encode(assess(row, prefix, tick, replies))
    issued = now()
    result = run.parse(wire)
    received = now()
    return dict(preliminary_ns=initial, provisional=provisional, queries=queries, tick_ns=tick,
                issued_ns=issued, received_ns=received, result=result)


def selected(policy):
    # The unprotected control only records the registered diagnostic.
    return 'registered' if policy in ('control', 'registered') else 'latest'


def late(row):
    decision = row['result'][selected(row['policy'])]
    return (row['received_ns'] >= row['start_ns'] + trial.BUDGET or
            (decision['phase'] is not None and row['received_ns'] >= decision['valid_until_ns']))


def hold_fixture(row, at):
    if row['policy'] == 'control':
        return False
    decision = row['result'][selected(row['policy'])]
    return (late(row) or decision['phase'] != 'q0'
            or not row['received_ns'] <= at < decision['valid_until_ns'])


def collect(folder, peers, *, study=None, forecast=None):
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain, ident).now_ns
    with ThreadPoolExecutor(2) as pool, (folder / 'raw.jsonl').open('xb') as log, (
            folder / 'frozen.jsonl').open('xb') as frozen:
        if forecast is not None and study is not None:
            raise ValueError('incompatible profiles')
        cases = (study or forecast).schedule() if study or forecast else schedule()
        for pair, (block, condition, resource, exercise, policy) in enumerate(cases):
            comparison = policy if study is not None else None
            if study is not None:
                policy = 'retry'
            session = uuid4().hex
            rows = []
            start = now()
            for lane in (0, 1):
                task, operation = uuid4().hex, uuid4().hex
                key = ['paired-reader', session, 'one', 'pages', domain, task]
                claim = trial.route(lane, exercise, condition, 1)
                if condition == 'common':
                    claim = 'exercise' if claim == 'service' else 'service'
                batch = trial.context(key, operation, resource, claim, start)
                rows.append(dict(plan=PLAN, block=block, policy=policy, pair=pair, lane=lane, condition=condition,
                                 session=session, task=task, operation=operation, key=key, resource=resource,
                                 start_ns=start, batch=batch, available_ns=now(), transfers=[]))
            if study is not None:
                for row in rows:
                    row.update(plan=study.PLAN, comparison=comparison)
            if forecast is not None:
                for row in rows:
                    row.update(plan=forecast.PLAN)
            for part, delay in enumerate((0, 200), 1):
                run.wait_until(now, start + delay * MS)
                channels = [dict(peer) for peer in peers]
                jobs = [pool.submit(trial.dispatch, channels[i], row, part, trial.route(i, exercise, condition, part), now)
                        for i, row in enumerate(rows)]
                for row, job in zip(rows, jobs, strict=True):
                    row['transfers'].append(job.result(timeout=30))
            run.wait_until(now, start + 300 * MS)
            jobs = [pool.submit(measure, rows, lane, peers[lane], now) for lane in (0, 1)]
            for row, job in zip(rows, jobs, strict=True):
                row.update(job.result(timeout=30))
                if forecast is not None:
                    row.update(predictions=forecast.predict(policy, row['result'][selected(policy)]['phase'],
                                                            late(row)), forecast_ns=now())
                frozen.write(run.encode(row))
            frozen.flush()
            run.wait_until(now, start + 550 * MS)
            for lane, row in enumerate(rows):
                if study is not None:
                    study.release(rows, lane, channels[lane], peers[lane],
                                  trial.route(lane, exercise, condition, 3), now)
                else:
                    at = now()
                    row.update(use_ns=at, hold=hold_fixture(row, at))
                    if not row['hold']:
                        dest = trial.route(lane, exercise, condition, 3)
                        row['transfers'].append(trial.dispatch(peers[lane], row, 3, dest, now))
                log.write(run.encode(row))
            log.flush()
            print(pair, condition, resource, policy, flush=True)
