"""One-way local measurement on artificial rows. Independent completion."""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import SystemRandom
from secrets import token_hex
from time import perf_counter_ns as clock, sleep
import json
import sys


def take(channel):
    if not channel.poll(15):
        raise TimeoutError('no local response')
    return channel.recv()


def worker(private, wire):
    raw = bytes(range(64))
    private.send('ready')
    while True:
        job = private.recv()
        if job is None:
            return
        call, width, role, onset, pause, lost = job
        records = []
        start = clock()
        for i in range(1, 5):
            if i > 1 and pause:
                sleep(pause / 1000)
            rows = memoryview(raw).tobytes()
            needed = {width}
            if i >= onset and role:
                needed.add(4 if role == 3 else 16)
            out = []
            for n in sorted(needed):
                if n:
                    out.append(b''.join(rows[j:j+n] for j in range(0, 64, 16)).hex())
                else:
                    out.append(bytes([len(rows)//16]).hex())
            done = clock()
            flushed = None
            if lost != i:
                wire.send((call, i, out))
                flushed = clock()
            records.append(dict(i=i, products=out, computed=done, flushed=flushed))
        finish = clock()
        # The worker waits only outside the measured operation.
        if private.recv() != call:
            raise RuntimeError('invalid reveal')
        private.send(dict(call=call, width=width, role=role, onset=onset, pause=pause,
                          lost=lost, begin=start, finish=finish, blocks=records))


def observer(wire, replies):
    sys.path.insert(0, str((Path(__file__).resolve().parents[2] /
                            'experiments/article2-attack-state-lab-v02')))
    from phase_product_prefix import Prefix, Invocation
    raw = bytes(range(64))
    replies.send('ready')
    while True:
        msg = wire.recv()
        if msg is None:
            return
        call, i, value = msg
        seen = clock()
        key = Invocation('private', 'task', 1, call)
        if i == 0:
            state = Prefix(key, value)
            replies.send(call)
        else:
            answer = state.update(key, i, raw, value)
            replies.send((call, dict(i=i, seen=seen, full=answer.full,
                                     early=answer.early, issued=clock())))


def collect(dest):
    schedule = list(product((0, 4, 16), (0, 3, 5), (1, 4), (0, 1), (0, 1, 4))) * 15
    SystemRandom().shuffle(schedule)
    ctx = get_context('spawn')
    private, child = ctx.Pipe()
    wire_in, wire_out = ctx.Pipe(False)
    replies, source = ctx.Pipe(False)
    # The parent and worker never write to the same channel concurrently.
    # Parent sends setup only between completed calls.
    children = [ctx.Process(target=worker, args=(child, wire_out)),
                ctx.Process(target=observer, args=(wire_in, source))]
    try:
        for p in children:
            p.start()
        if (take(private), take(replies)) != ('ready', 'ready'):
            raise RuntimeError('initialization')
        with dest.open('x', encoding='ascii', newline='\n') as f:
            for index, row in enumerate(schedule, 1):
                call = token_hex(8)
                wire_out.send((call, 0, row[0]))
                if take(replies) != call:
                    raise RuntimeError('registration')
                private.send((call, *row))
                reads = []
                for i in range(1, 5):
                    if i != row[-1]:
                        echoed, reply = take(replies)
                        reply['received'] = clock()
                        if echoed != call or reply['i'] != i:
                            raise RuntimeError('result order')
                        reads.append(reply)
                private.send(call)
                log = take(private)
                if log['call'] != call:
                    raise RuntimeError('worker scope')
                log['reads'] = reads
                f.write(json.dumps(log, separators=(',', ':')) + '\n')
                if index % 540 == 0:
                    print(index, flush=True)
        private.send(None)
        wire_out.send(None)
        for p in children:
            p.join(15)
            if p.exitcode != 0:
                raise RuntimeError('child exit')
    finally:
        for p in children:
            if p.is_alive():
                p.terminate()
                p.join()
        for conn in (private, child, wire_in, wire_out, replies, source):
            conn.close()


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('specify a NEW output file')
    collect(Path(sys.argv[1]))
