"""Check both pre-read outputs against the original stream, including gaps."""
import asyncio
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from equality367 import require, a, safe, models, verify_or_write
from phase_request_factored import Fused, factor


async def check(source, table, line, mode, report, digest):
    w = Fused(table)
    queue = asyncio.Queue()

    async def client():
        for i, (query, _) in enumerate(line):
            ticket, estimate = w.publish(*query)
            if mode == 'gap' and i % 79 in (11, 12, 13, 14):
                w.discard(ticket)
                continue
            queue.put_nowait((ticket, estimate))
            await ticket

    task = asyncio.create_task(client())
    w.register(task)
    ref = source.stream()
    plain = table.stream()
    for i, (query, status) in enumerate(line):
        if mode == 'gap' and i % 79 in (11, 12, 13, 14):
            report['hidden'] += 1
            continue
        if mode == 'missing_status' and i % 79 in (30, 31):
            status = None
        ticket, early = await asyncio.wait_for(queue.get(), 10)
        value = w.inspect(ticket, *query)
        expected = ref.issue(i, *query)
        require(value is early and value.task is task and value.number == i)
        require(expected == plain.issue(i, *query) == value.mask)
        report[mode] += 1
        digest.update(bytes((expected,)))
        ref.finish(status)
        plain.finish(status)
        w.deliver(ticket, value, None, status=status)
    await task
    w.close(task)


async def verify(source, table):
    summary = {}
    for path, checksum in a.PINS.items():
        data = safe(a.BASE/path).read_bytes()
        require(sha256(data).hexdigest() == checksum)
        report = Counter()
        digest = sha256()
        for rec in json.loads(zlib.decompress(data)):
            if rec['split'] not in ('held_out_test', 'test'):
                continue
            report['records'] += 1
            by_actor = [[], []]
            for row in rec['rows']:
                k = ('legit', 'agent').index(row[5])
                by_actor[k].append((a.request(a.operation(row)), row[4]))
            for line in by_actor:
                if not line:
                    continue
                report['streams'] += 1
                for mode in ('full', 'gap', 'missing_status'):
                    await check(source, table, line, mode, report, digest)
        summary[Path(path).stem] = dict(**report, masks=digest.hexdigest())
        print(path, report, flush=True)
    require(summary == json.loads((HERE/'equality367.json').read_bytes()))
    return summary


if __name__ == '__main__':
    source, compiled, timing = models()
    start = perf_counter_ns()
    table = factor(compiled)
    print(timing, perf_counter_ns()-start, flush=True)
    results = asyncio.run(verify(source, table))
    verify_or_write('equality368b.json', dict(archives=results,
                    exact=len(table.rows.exact), methods=len(table.rows.methods)))
