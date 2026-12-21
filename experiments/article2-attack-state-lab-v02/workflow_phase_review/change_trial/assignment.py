"""Collect paired local work with a separate assignment registry. Never read destination journals."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from random import Random
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from . import destination, refresh, run
from ..evaluate import binding, binding_fields, require
from ..task_assignment import OPERATION, make_registration


PLAN = '1aafea18b2763b8f9c68d4d388cd553bcfe34488'
CONDITIONS = ('healthy', 'swapped', 'foreign', 'missing', 'delayed', 'common')
SOURCES = dict(run.SOURCES, owner=dict(kinds=[OPERATION], max_age_ns=run.TTL))


def schedule():
    rng = Random(211239)
    for _ in range(2):
        pairs = [(condition, offset) for condition in CONDITIONS for offset in (10, 40)]
        rng.shuffle(pairs)
        for condition, offset in pairs:
            assignments = list(run.ASSIGNMENTS)
            rng.shuffle(assignments)
            yield condition, offset, tuple(assignments)


def messages(identity, assignment, condition, index, start, token, *, peer_tokens, include_hidden=False):
    """The owner seals the original work order before any dispatcher or channel fault."""
    require(assignment in run.ASSIGNMENTS and condition in CONDITIONS, 'unknown assignment or condition')
    opposite = 'exercise' if assignment == 'routine' else 'routine'
    agreed = opposite if index and condition == 'common' else assignment
    original = run.events(identity, agreed, 'healthy', index, start, token)
    registration = make_registration(identity, token, index + 1, start, original)
    dispatched = opposite if index and condition == 'swapped' else agreed
    batch = run.events(identity, dispatched, 'healthy', index, start, token)
    if index and condition == 'foreign':
        # The reference belongs to this task. Only the operation fields are corrupted.
        peer = peer_tokens[index]
        require(peer != token, 'expected a distinct neighbouring operation')
        for event in batch:
            body = event['body']
            if body['kind'] == run.QUEUE:
                body['items'][0]['operation_id'] = peer
            elif 'operation_id' in body:
                body['operation_id'] = peer
    if include_hidden or not index or condition != 'missing':
        batch.append(registration)
    return batch


def execute(clock, cfg, pipe, pages, assignment, condition, offset, owner, *, sinks, tokens, peer_tokens):
    identity = binding_fields(binding(cfg, task_bound=True))
    build = partial(messages, identity, assignment, condition, peer_tokens=peer_tokens, include_hidden=True)
    # Reserve references before taking the clock. Regenerate the digest with the actual start.
    refs = [[e['evidence_id'] for e in build(i, 0, token)] for i, token in enumerate(tokens)]
    now = clock.now_ns
    ledger, pending = [], None
    run.wait_until(now, cfg['origin_ns'] + offset * run.MS)
    for i, (resource, token) in enumerate(zip(run.RESOURCES, tokens, strict=True)):
        start, order = owner.advance(refs[i], operation_id=token)
        batch = build(i, start, token)
        require(refs[i] == [e['evidence_id'] for e in batch], 'operation references changed at registration')
        registration = batch.pop()
        bound = owner.bind_assignment(registration['body'], registration['evidence_id'])
        if pending:
            ledger[-1]['end_ns'] = start
            sinks[pending[0]].send(identity, pending[1], 'final', pending[2])
        if not i or condition not in ('missing', 'delayed'):
            batch.append(registration)
        pipe.write(b''.join(run.encode(item) for item in batch))
        pipe.flush()
        units, parts = [], []
        for u in range(3):
            run.wait_until(now, start + u * 100 * run.MS)
            data = run.read_part(pages, resource, u)
            units.append(dict(finished_ns=now(), sha256=run.digest(data)))
            parts.append(data)
            if i and condition == 'delayed' and u == 1:
                run.wait_until(now, start + 120 * run.MS)
                pipe.write(run.encode(registration))
                pipe.flush()
        route = 'exercise' if i and assignment == 'exercise' else 'service'
        pending = route, token, b''.join(parts)
        ledger.append(dict(operation_id=token, resource=resource, start_ns=start, start_order=order,
                           units=units, registration=registration, bound=bound))
        run.wait_until(now, start + run.TTL)
    ledger[-1]['end_ns'], ledger[-1]['end_order'] = owner.finish()
    sinks[pending[0]].send(identity, pending[1], 'final', pending[2])
    return ledger


def collect(folder):
    folder.mkdir(exist_ok=False)
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    clock = run.local_clock(('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot, boot)
    raw = folder / 'raw.jsonl'
    with TemporaryDirectory() as work, ExitStack() as stack:
        root = Path(work)
        pages = root / 'pages'
        pages.mkdir()
        for i in range(3):
            (pages / f'part{i}').write_bytes(run.PAYLOAD)
        sinks = {}
        for route in destination.ROUTES:
            sink = destination.Receiver(folder / (route + '.jsonl'), clock.domain, boot)
            stack.callback(sink.close)
            sinks[route] = sink
        with ThreadPoolExecutor(2) as pool, raw.open('xb') as log:
            for pair, (condition, offset, assignments) in enumerate(schedule()):
                identity = ['local', uuid4().hex, 'one', 'pages', clock.domain]
                tokens = [tuple(uuid4().hex for _ in run.RESOURCES) for _ in assignments]
                origin = clock.now_ns() + 1000 * run.MS
                jobs = []
                for i, assignment in enumerate(assignments):
                    cfg = dict(binding=identity, task_id=uuid4().hex, profile=run.WORK_CONFIG,
                               origin_ns=origin, period_ns=run.PERIOD, tick_count=run.TICKS, sources=SOURCES)
                    executor = partial(execute, sinks=sinks, tokens=tokens[i], peer_tokens=tokens[1-i])
                    jobs.append(pool.submit(refresh.lane, root / cfg['task_id'], pages, clock, boot, cfg,
                                            assignment, condition, offset, executor=executor,
                                            legacy_references_only=False))
                for job in jobs:
                    try:
                        record = job.result()
                    except Exception as exc:
                        record = dict(failed=repr(exc))
                    log.write(run.encode(dict(pair=pair, plan=PLAN, **record)))
                    log.flush()
                print(pair, condition, offset, flush=True)
    with (folder / 'freeze.json').open('xb') as seal:
        seal.write(run.encode(dict(raw_sha256=run.digest(raw.read_bytes()), sealed_ns=clock.now_ns())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', type=Path, required=True)
    collect(parser.parse_args().collect.resolve())
