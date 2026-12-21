"""Local verification of early delivery against the destination of the complete result."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import partial
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from tempfile import TemporaryDirectory
from threading import Lock
from uuid import uuid4

from . import refresh, run
from ..evaluate import binding, binding_fields, require

PLAN = '61b1c7a50251a8afdd9b08043298cdaaeca64c45'
CONDITIONS = ('healthy', 'file_loss', 'swapped', 'redirect', 'no_confirmation')
ROUTES = ('service', 'exercise')


def schedule():
    rng = Random(215131)
    for _ in range(3):
        pairs = [(c, shift) for c in CONDITIONS for shift in (10, 40)]
        rng.shuffle(pairs)
        yield from pairs


def messages(identity, assignment, condition, index, start, token):
    return refresh.messages(identity, assignment, condition, index, start, token)


def receive_parts(conn, path, domain, boot):
    """The receiving process knows only the delivered bytes, their routing key and leg."""
    now = run.local_clock(domain, boot).now_ns
    with conn, path.open('xb') as f:
        conn.send('ready')
        while True:
            package = conn.recv()
            if package is None:
                break
            stamp = now()
            identity, op, kind, data, return_receipt = package
            receipt = dict(identity, operation_id=op, kind=kind, received_ns=stamp, sha256=run.digest(data))
            f.write(run.encode(receipt))
            f.flush()
            if return_receipt:
                require(kind == 'first', 'final records are not visible to the consumer')
                conn.send(receipt)


class Receiver:
    def __init__(self, path, domain, boot):
        ctx = mp.get_context('spawn')
        self.conn, child = ctx.Pipe()
        self.lock = Lock()
        self.process = ctx.Process(target=receive_parts, args=(child, path, domain, boot))
        self.process.start()
        child.close()
        if not self.conn.poll(10) or self.conn.recv() != 'ready':
            self.close()
            raise ValueError('destination failed to start')

    def send(self, identity, op, kind, data, *, receipt=False):
        with self.lock:
            self.conn.send((identity, op, kind, data, receipt))
            if receipt:
                require(self.conn.poll(5), 'receipt timeout')
                return self.conn.recv()

    def close(self):
        try:
            if self.process.is_alive():
                self.conn.send(None)
            self.process.join(10)
        finally:
            self.conn.close()
            if self.process.is_alive():
                self.process.terminate()
                self.process.join(5)
        require(self.process.exitcode == 0, 'destination did not finalize')


def execute(clock, cfg, pipe, pages, assignment, condition, offset, owner, *, sinks):
    identity = binding_fields(binding(cfg, task_bound=True))
    tokens = [uuid4().hex for _ in run.RESOURCES]
    batches = [messages(identity, assignment, condition, i, 0, token) for i, token in enumerate(tokens)]
    now = clock.now_ns
    ledger, pending = [], None
    run.wait_until(now, cfg['origin_ns'] + offset * run.MS)
    for i, (resource, token, batch) in enumerate(zip(run.RESOURCES, tokens, batches, strict=True)):
        start, order = owner.advance([x['evidence_id'] for x in batch], operation_id=token)
        if pending:
            ledger[-1]['end_ns'] = start
            sinks[pending[0]].send(identity, pending[1], 'final', pending[2])
        for event in batch:
            event['body']['asof_ns'] = start
        pipe.write(b''.join(run.encode(item) for item in batch))
        pipe.flush()
        units, parts, admission = [], [], None
        route = int(i > 0 and assignment == 'exercise')
        for u in range(3):
            run.wait_until(now, start + u * 100 * run.MS)
            data = run.read_part(pages, resource, u)
            units.append(dict(finished_ns=now(), sha256=run.digest(data)))
            parts.append(data)
            if not u:
                early = ROUTES[route]
                response = sinks[early].send(identity, token, 'first', data, receipt=condition != 'no_confirmation')
                if response is not None:
                    admission = owner.acknowledge(response, route=early, expected_sha256=run.digest(data))
        recipient = ROUTES[1 - route if i and condition == 'redirect' else route]
        pending = recipient, token, b''.join(parts)
        ledger.append(dict(operation_id=token, resource=resource, start_ns=start, start_order=order,
                           units=units, admission=admission))
        run.wait_until(now, start + run.TTL)
    ledger[-1]['end_ns'], ledger[-1]['end_order'] = owner.finish()
    sinks[pending[0]].send(identity, pending[1], 'final', pending[2])
    return ledger


def collect(folder):
    folder.mkdir(exist_ok=False)
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    clock = run.local_clock(('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot, boot)
    rng = Random(6215131)
    raw = folder / 'raw.jsonl'
    with TemporaryDirectory() as work, ExitStack() as stack:
        root = Path(work)
        pages = root / 'pages'
        pages.mkdir()
        for i in range(3):
            (pages / f'part{i}').write_bytes(run.PAYLOAD)
        sinks = {}
        for route in ROUTES:
            receiver = Receiver(folder / (route + '.jsonl'), clock.domain, boot)
            stack.callback(receiver.close)
            sinks[route] = receiver
        with ThreadPoolExecutor(2) as pool, raw.open('xb') as log:
            for pair, (condition, offset) in enumerate(schedule()):
                identity = ['local', uuid4().hex, 'one', 'pages', clock.domain]
                origin = clock.now_ns() + 1000 * run.MS
                assignments = list(run.ASSIGNMENTS)
                rng.shuffle(assignments)
                jobs = []
                for assignment in assignments:
                    cfg = dict(binding=identity, task_id=uuid4().hex, profile=run.WORK_CONFIG,
                               origin_ns=origin, period_ns=run.PERIOD, tick_count=run.TICKS, sources=refresh.SOURCES)
                    jobs.append(pool.submit(refresh.lane, root / cfg['task_id'], pages, clock, boot, cfg,
                                            assignment, condition, offset, executor=partial(execute, sinks=sinks)))
                for job in jobs:
                    try:
                        record = job.result()
                    except Exception as exc:
                        record = dict(failed=repr(exc))
                    log.write(run.encode(dict(pair=pair, plan=PLAN, **record)))
                    log.flush()
                print(pair, condition, offset, flush=True)
    pin = run.digest(raw.read_bytes())
    with (folder / 'freeze.json').open('xb') as seal:
        seal.write(run.encode(dict(raw_sha256=pin, sealed_ns=clock.now_ns())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', type=Path, required=True)
    collect(parser.parse_args().collect.resolve())
