"""Paired local readings. Predict online with the current task before queue service.

Study on the known 403 histories. No raw records are written to disk.
"""
import asyncio
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture403 import DATA, a, c, digest, records, require
from calibration369 import fit
from phase_response_branches import ResponseBranches
from phase_coupled408 import Coupled, TaskChannel

ARMS = ('control', 'full', 'loss')


async def run(model, batch, arm):
    """One outstanding request per task. The first clock precedes publication."""
    loop = asyncio.get_running_loop()
    inbox = asyncio.Queue()
    channel = None if arm == 'control' else TaskChannel(model)
    order = []
    outcomes = [[] for _ in batch]
    high = 0

    async def client(slot, operations):
        for i, (method, op) in enumerate(operations):
            marker = object()
            begin = now()
            if channel is None:
                ticket = loop.create_future()
                forecast = None
            else:
                ticket, forecast = channel.publish(method, op)
            published = now()
            inbox.put_nowait((ticket, marker, method, op, slot, i))
            returned, payload, enter, received, read, bound, size = await ticket
            end = now()
            require(returned is marker and payload == DATA)
            if forecast is not None:
                require(bound is not None and bound.task is asyncio.current_task()
                        and bound.number == i and bound.mask == forecast.coupled)
            outcomes[slot].append((forecast, published-begin, enter-begin,
                                   received-begin, read-begin, end-begin, size))

    tasks = []
    for j, (_, _, _, ops, codes) in enumerate(batch):
        task = asyncio.create_task(client(j, ops))
        tasks.append(task)
        if channel is not None:
            channel.register(task)
    for _ in range(sum(len(x[3]) for x in batch)):
        ticket, marker, method, op, slot, i = await inbox.get()
        enter = now()
        bound = channel.inspect(ticket, method, op) if channel is not None else None
        received = now()
        read = now()
        payload = memoryview(DATA).tobytes()
        high = max(high, inbox.qsize()+1)
        order.append((slot, i))
        _, _, shift, _, codes = batch[slot]
        status = codes[i]
        hide = arm == 'loss' and (i+shift) % 32 < 4
        size = len(channel._lanes[tasks[slot]].cursor.states) if channel else 0
        reply = (marker, payload, enter, received, read, bound, size)
        if channel is None:
            ticket.set_result(reply)
        else:
            require(bound is not None)
            channel.deliver(ticket, bound, reply, status=None if hide else status)
    await asyncio.gather(*tasks)
    require(inbox.empty() and high == len(batch))
    for task in tasks:
        if channel is not None:
            channel.close(task)
    return outcomes, order, high


async def collect():
    rng = Random(408)
    model = Coupled(ResponseBranches(*fit()), c.training()[0])
    sources = list(records())
    work = []
    rows = [[[], []] for _ in sources]
    for j, (_, key, lines) in enumerate(sources):
        shift = sha256(('403/'+key).encode()).digest()[0]
        for side, line in enumerate(lines):
            if line:
                work.append((j, side, shift, [a.request(x[1]) for x in line],
                             [x[2] for x in line]))
    rng.shuffle(work)
    stats = Counter(tasks=len(work), observations=sum(len(x[3]) for x in work))
    orders = []
    for pos in range(0, len(work), 21):
        batch = work[pos:pos+21]
        order = list(ARMS)
        rng.shuffle(order)
        all_arms = {}
        schedule = None
        for arm in order:
            value, seq, high = await run(model, batch, arm)
            require(schedule is None or seq == schedule)
            schedule = seq
            all_arms[arm] = value
        orders.append(digest((order, schedule)))
        stats['groups'] += 1
        stats['peak'] = max(stats['peak'], high)
        for k, (j, side, _, ops, _) in enumerate(batch):
            for control, full, loss in zip(*(all_arms[x][k] for x in ARMS), strict=True):
                x, y = full[0], loss[0]
                require(x.coupled == x.pooled and x.coupled & y.coupled == x.coupled)
                stats['pooled_lost'] += int(x.coupled & y.pooled != x.coupled)
                stats['different'] += int(y.coupled != y.pooled)
                stats['peak_states'] = max(stats['peak_states'], loss[-1])
                rows[j][side].append((control, full, loss))
            require(len(ops) == len(rows[j][side]))
        if stats['groups'] % 8 == 0:
            print('Measured', stats['groups'], flush=True)
    require(len(rows) == 276 and stats['observations'] == 202466)
    signatures = [digest((name, key, value))
                  for (name, key, _), value in zip(sources, rows, strict=True)]
    summary = dict(checks=stats, schedule=digest(orders), forecasts=digest(signatures))
    c.commit(signatures, dict(summary=summary), 'seal408.json')
    from score408 import score
    result = score(sources, rows)
    require(signatures == [digest((name, key, value))
                           for (name, key, _), value in zip(sources, rows, strict=True)])
    c.verify_or_write('results408.json', dict(summary=summary, **result))
    print('Scored', result['groups']['diff']['loss'])


if __name__ == '__main__':
    asyncio.run(collect())
