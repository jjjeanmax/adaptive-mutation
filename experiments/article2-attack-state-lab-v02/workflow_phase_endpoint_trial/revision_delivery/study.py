"""Measure periodic defensive revisions at a separate local consumer, during benign reads."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import queue
import random
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

from workflow_phase_endpoint_trial.study import (
    DEPTH, FRAME, ROLES, SOURCES, accept_payload, encode, interpret_route, listener,
    read_task, record_routes, write,
)
from workflow_phase_review.task_replay import COMPLETION, QUEUE
from workflow_phase_review.task_stream import WORK_CONFIG, local_clock


PERIOD = 5_000_000
TICKS = 80
DEADLINE = 40_000_000
CONDITIONS = ('late_route', 'shared_endpoint', 'damaged_work')
REPEATS = 3
LAB = Path(__file__).resolve().parents[2]


class Monitor:
    def __init__(self, resources, pool, folder, binding, op, boot, now):
        self.now = now
        self.op = op
        self.binding = binding
        self.received = queue.Queue()
        self.sent = []
        config = {'profile': WORK_CONFIG, 'binding': binding, 'task_id': op, 'period_ns': PERIOD,
                  'tick_count': TICKS, 'sources': {**SOURCES, 'lifecycle': {
                      'kinds': [COMPLETION], 'max_age_ns': 2_000_000_000}}}
        path = folder / (op + '.json')
        pin = write(path, encode(config))
        command = [sys.executable, '-B', '-m', 'workflow_phase_review.task_stream', str(path),
                   '--config-sha256', pin, '--boot', boot]
        self.proc = resources.enter_context(subprocess.Popen(
            command, cwd=LAB, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        self.reader = pool.submit(self.read)

    def read(self):
        rows = []
        for raw in self.proc.stdout:
            at = self.now()
            row = json.loads(raw)
            if row['task_id'] != self.op or row['binding'] != self.binding:
                raise ValueError('foreign task at consumer')
            if row['type'] == 'ready':
                result = {'ready': row['origin_ns'], 'received_ns': at}
            else:
                result = {k: row[k] for k in ('tick_ns','issued_ns','phases','reason','task_applicability')}
                result['received_ns'] = at
                if row.get('input_error'):
                    result['input_error'] = row['input_error']
                rows.append(result)
            self.received.put(result)
        return rows

    def send(self, source, tag, kind, at, fields):
        body = {'source_id': source, 'binding': self.binding, 'task_id': self.op,
                'kind': kind, 'asof_ns': at, **fields}
        event = {'source_id': source, 'evidence_id': tag + '-' + self.op, 'body': body}
        before = self.now()
        self.proc.stdin.write(encode(event))
        self.proc.stdin.flush()
        self.sent.append({'before_ns': before, 'sent_ns': self.now(), 'event': event})

    def first_after(self, cut):
        while True:
            row = self.received.get(timeout=5)
            if row.get('tick_ns', -1) > cut:
                return row

    def finish(self):
        self.proc.stdin.close()
        rows = self.reader.result(timeout=5)
        if self.proc.wait(timeout=5):
            raise RuntimeError(self.proc.stderr.read().decode(errors='replace')[:500])
        return rows


def pair(index, path, condition, pool, private, boot, clock):
    ops = [uuid4().hex for _ in ROLES]
    roles = list(ROLES)
    random.SystemRandom().shuffle(roles)
    binding = ['file-service', uuid4().hex, uuid4().hex, path.name, clock.domain]
    kind = 'directory' if path.is_dir() else 'file'
    feed, route_input, barrier = queue.Queue(), queue.Queue(), threading.Barrier(2)
    with ExitStack() as stack:
        sinks = {r: listener(stack) for r in ROLES}
        registry = {s.getsockname(): role for role,s in sinks.items()}
        monitors = {op: Monitor(stack, pool, private, binding, op, boot, clock.now_ns) for op in ops}
        origin = {op: m.received.get(timeout=5)['ready'] for op,m in monitors.items()}
        sinks_done = [pool.submit(accept_payload, s, private / f'{index}-{r}.json') for r,s in sinks.items()]
        egress = pool.submit(record_routes, route_input, 2)
        workers = [pool.submit(read_task, op, path, sinks[role].getsockname()[1], barrier, feed, route_input)
                   for op,role in zip(ops, roles, strict=True)]
        routes = egress.result(timeout=5)
        for _ in ops:
            op, snapshot = feed.get(timeout=5)
            item = {k: snapshot[k] for k in ('admitted_units','remaining_units','resource_kind')}
            fields = {'complete': True}
            if condition != 'damaged_work':
                fields['items'] = [{'operation_id': op, **item}]
            monitors[op].send('queue', 'work', QUEUE, snapshot['asof_ns'], fields)
        baseline = {op: m.first_after(m.sent[-1]['sent_ns'])['tick_ns'] for op,m in monitors.items()}
        for op,m in monitors.items():
            observation = routes[op]
            role = registry.get(tuple(observation['peer'])) if condition != 'shared_endpoint' else None
            for tag, ev_kind, fields in interpret_route(role, op, kind):
                m.send('egress', tag, ev_kind, observation['asof_ns'], fields)
        # Each worker returns its own measured lifetime and signals the independent lifecycle feed.
        jobs = [job.result(timeout=5) for job in workers]
        for job in jobs:
            monitors[job['operation_id']].send('lifecycle','done', COMPLETION,job['end_ns'], {})
        for job in sinks_done:
            job.result(timeout=5)
        write(private / f'{index}-execution.json', encode(jobs))
        tasks = {op: {'rows': m.finish(), 'origin_ns': origin[op], 'baseline_tick': baseline[op],
                      'sent': m.sent} for op,m in monitors.items()}
    return {'sequence': index, 'binding': binding, 'condition': condition, 'kind': kind, 'tasks': tasks}


def run(folder):
    folder.mkdir(parents=True, exist_ok=False)
    linux_boot = Path('/proc/sys/kernel/random/boot_id')
    boot = linux_boot.read_text().strip() if linux_boot.is_file() else uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot
    clock = local_clock(domain, boot)
    if time.get_clock_info('perf_counter').implementation != clock.implementation:
        raise ValueError('workload and stream must use the same OS clock')
    grid = [(kind,c) for kind in ('directory','file') for c in CONDITIONS for _ in range(REPEATS)]
    random.Random(41302).shuffle(grid)
    with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=9) as pool:
        base = Path(temp)
        directory, document, private = base / 'catalog', base / 'document', base / 'private'
        private.mkdir()
        directory.mkdir()
        for i in range(DEPTH):
            (directory / str(i)).write_bytes(FRAME)
        document.write_bytes(FRAME * DEPTH)
        preds = folder / 'predictions.jsonl'
        with preds.open('xb') as f:
            for i,(kind,condition) in enumerate(grid):
                f.write(encode(pair(i, directory if kind == 'directory' else document,
                                    condition, pool, private, boot, clock)))
        frozen = {'predictions_sha256': sha256(preds.read_bytes()).hexdigest(),
                  'frozen_ns': clock.now_ns(), 'clock': clock.implementation}
        write(folder / 'freeze.json', encode(frozen))
        opened = clock.now_ns()
        refs = [{'sequence': i, 'execution': json.loads((private / f'{i}-execution.json').read_bytes()),
                 'receivers': {r: json.loads((private / f'{i}-{r}.json').read_bytes()) for r in ROLES}}
                for i in range(len(grid))]
        write(folder / 'reference.json', encode({'opened_ns': opened,
              'predictions_sha256': frozen['predictions_sha256'], 'sessions': refs}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    run(parser.parse_args().folder)
