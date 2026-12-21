"""Exercise the delivery callback and owner checks during live local reads. No network or actuator."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
from random import Random
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from . import run
from ..evaluate import binding, binding_fields, require
from ..task_receiver import receive
from ..task_refresh import TaskRefresh

PLAN = '45b79998f92e43342b78a41661c2b8ee9ccbda7b'
SOURCES = {k: dict(v, max_age_ns=325 * run.MS) for k, v in run.SOURCES.items()}
CONDITIONS = ('healthy', 'file_loss', 'swapped')
WAIT = 130 * run.MS
SLOTS = 16


def schedule():
    rng = Random(215130)
    for block in range(3):
        items = [(condition, offset) for condition in CONDITIONS for offset in (10, 40)]
        rng.shuffle(items)
        yield from items


def messages(identity, assignment, condition, index, start, token):
    if condition == 'swapped':
        assignment = 'routine' if assignment == 'exercise' else 'exercise'
    fault = 'silent_loss' if condition == 'file_loss' and index == 2 else 'healthy'
    return run.events(identity, assignment, fault, index, start, token)


def execute(clock, cfg, pipe, pages, assignment, condition, offset, owner):
    identity = binding_fields(binding(cfg, task_bound=True))
    tokens = [uuid4().hex for _ in run.RESOURCES]
    bundles = [messages(identity, assignment, condition, i, 0, token) for i, token in enumerate(tokens)]
    now = clock.now_ns
    ledger = []
    run.wait_until(now, cfg['origin_ns'] + offset * run.MS)
    for i, (resource, token, batch) in enumerate(zip(run.RESOURCES, tokens, bundles, strict=True)):
        start, order = owner.advance([x['evidence_id'] for x in batch])
        if ledger:
            ledger[-1]['end_ns'] = start
        for event in batch:
            event['body']['asof_ns'] = start
        pipe.write(b''.join(run.encode(item) for item in batch))
        pipe.flush()
        units = []
        for u in range(3):
            run.wait_until(now, start + u * 100 * run.MS)
            data = run.read_part(pages, resource, u)
            units.append(dict(finished_ns=now(), sha256=run.digest(data)))
        ledger.append(dict(operation_id=token, resource=resource, start_ns=start, start_order=order, units=units))
        run.wait_until(now, start + run.TTL)
    ledger[-1]['end_ns'], ledger[-1]['end_order'] = owner.finish()
    return ledger


def follow(owner, clock, requests):
    results = []
    while True:
        job = requests.get(timeout=10)
        if job is None:
            return results
        issued_for, deadline = job
        run.wait_until(clock.now_ns, deadline)
        results.append(dict(initial_tick_ns=issued_for, **owner.inspect()))


def lane(path, pages, clock, boot, cfg, assignment, condition, offset, *, executor=execute,
         legacy_references_only=True):
    owner = TaskRefresh(cfg, clock, legacy_references_only=legacy_references_only)
    requests, accepted = Queue(), []

    def delivered(row, receipt):
        accepted.append(owner.accept(row, receipt))
        if row['tick_ns'] <= cfg['origin_ns'] + SLOTS * run.PERIOD:
            requests.put((row['tick_ns'], receipt['received_ns'] + WAIT))

    with ExitStack() as stack:
        path.mkdir()
        (path / 'output').mkdir()
        config = path / 'config.json'
        raw = run.encode(cfg)
        config.write_bytes(raw)
        pin = run.digest(raw)
        command = [sys.executable, '-B', '-m', 'workflow_phase_review.task_stream', str(config),
                   '--config-sha256', pin, '--boot', boot, '--capture-inputs', str(path / 'input')]
        observer = stack.enter_context(subprocess.Popen(command, cwd=run.LAB, stdin=subprocess.PIPE,
                                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        pool = stack.enter_context(ThreadPoolExecutor(2))
        runner = pool.submit(follow, owner, clock, requests)
        receiver = pool.submit(receive, observer.stdout, clock, cfg, pin, 'receiver', path / 'output',
                               on_delivery=delivered)
        try:
            with observer.stdin as pipe:
                ledger = executor(clock, cfg, pipe, pages, assignment, condition, offset, owner)
            require(observer.wait(timeout=10) == 0, 'observer failed')
            pins = {**run.parse(observer.stderr.read()), **receiver.result(timeout=10)}
        finally:
            requests.put(None)
            if observer.poll() is None:
                observer.terminate()
        checks = runner.result(timeout=10)
        files = {f.relative_to(path).as_posix(): f.read_bytes().decode() for f in path.rglob('*') if f.is_file()}
        return dict(assignment=assignment, condition=condition, offset_ms=offset, ledger=ledger,
                    accepted=accepted, checks=checks, pins=pins, files=files)


def collect(path):
    path.mkdir(exist_ok=False)
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    clock = run.local_clock(('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot, boot)
    with TemporaryDirectory() as work, ThreadPoolExecutor(2) as pool, (path / 'raw.jsonl').open('xb') as log:
        root = Path(work)
        pages = root / 'pages'
        pages.mkdir()
        for i in range(3):
            (pages / f'part{i}').write_bytes(run.PAYLOAD)
        for pair, (condition, offset) in enumerate(schedule()):
            identity = ['local', uuid4().hex, 'one', 'pages', clock.domain]
            origin = clock.now_ns() + 1000 * run.MS
            jobs = []
            for assignment in run.ASSIGNMENTS:
                cfg = dict(binding=identity, task_id=uuid4().hex, profile=run.WORK_CONFIG,
                           origin_ns=origin, period_ns=run.PERIOD, tick_count=run.TICKS, sources=SOURCES)
                jobs.append(pool.submit(lane, root / cfg['task_id'], pages, clock, boot, cfg,
                                        assignment, condition, offset))
            for job in jobs:
                try:
                    record = job.result()
                except Exception as exc:
                    record = dict(failed=repr(exc))
                log.write(run.encode(dict(pair=pair, plan=PLAN, **record)))
                log.flush()
            print(pair, condition, offset, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', required=True, type=Path)
    collect(parser.parse_args().collect.resolve())
