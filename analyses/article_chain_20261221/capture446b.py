"""Two concurrent local readers. No archived content is executed or sent.

Blindly construct a challenge for every closed-prefix double admission,
without checking the response codes, the phases or the retroactive pairing.
Only the aggregate digest and summary are written. No disk-backed work files.
"""
from pathlib import Path
from queue import SimpleQueue
from random import Random
from threading import Thread
from time import perf_counter_ns as now
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture445 import c, training, Stream, notice, require, sequence, commit, seal_digest, load
from phase_coissue446 import candidates, Pair, METHODS, MODES

PAGE = bytes(range(256))*256
CHECK = zlib.crc32(PAGE)


def observations(row):
    # No current codes, identity of issuing task, timings or roles.
    for t, i, e in sequence(row):
        if i is None:
            yield None, c.ref.ACTORS.index(e["actor"]), None
        else:
            route = (e["target"], e["method"], e["path"])
            yield i, (c.operation(e), route), notice(row, e)


def predict(params, events):
    ref, answer = params
    stream = Stream(*params)
    pending = 0
    positions, pairs = [], []
    for k, (i, event, flag) in enumerate(events):
        if i is None:
            stream.returned(event)
            pending -= 1
            continue
        op = event[0]
        if pending == 0 and k+1 < len(events) and events[k+1][0] is not None:
            j, second, _ = events[k+1]
            states = tuple(stream.cursor.stream.states)
            begin = now()
            tables = (candidates(answer, states, op, second[0]),
                      candidates(answer, states, second[0], op))
            elapsed = now() - begin
            pairs.append((i, j, (event, second), tables, elapsed))
        response = stream.issue(op)
        values = tuple((b, f) for b, f in zip(response[3], response[1], strict=True))
        positions.append((i, values))
        stream.observe(flag)
        pending += 1
        require(pending in (1, 2))
    stream.check_end()
    require(pending == 0)
    # No intervening completion. Either line can still be assigned either job.
    by_index = dict(positions)
    for i, j, _, tables, _ in pairs:
        for index, table in zip((i, j), tables, strict=True):
            require(tuple(r[:2] for r in table) == by_index[index])
    return positions, pairs


class Workers:
    """Fixed queues are service threads, never source task identities."""
    def __init__(self):
        self.queues = [SimpleQueue(), SimpleQueue()]
        self.results = SimpleQueue()
        self.threads = [Thread(target=self.consume, args=(q,)) for q in self.queues]
        for worker in self.threads:
            worker.start()

    def consume(self, queue):
        for args in iter(queue.get, None):
            start = now()
            pair, slot, handle, command, submitted = args
            try:
                reply = None if pair is None else pair.accept(slot, handle, command)
                # Timestamp only after storing the accepted result at the
                # consuming worker. Equal clock readings cannot prove a lead.
                record = (slot, handle, reply, submitted, start)
                accepted = now()
                reading = now()
                result = zlib.crc32(PAGE)
                done = now()
                self.results.put((*record, accepted, reading, done, result))
            except Exception as exc:
                self.results.put(exc)

    def close(self):
        for q in self.queues:
            q.put(None)
        for worker in self.threads:
            worker.join()

    def run(self, mode, commands, tables, first, lost, slot_flip):
        at = now()
        keys = (object(), object())
        visible = list(keys)
        if mode == "missing":
            visible[lost] = None
        pairing = None if mode == "off" else Pair(mode, commands, visible, tables)
        # One job per queue. Submission order is independent of task assignment.
        for slot, lane in enumerate((first, 1-first)):
            self.queues[slot ^ slot_flip].put(
                (pairing, slot, keys[lane], commands[lane], now()))
        rows = [None, None]
        for _ in range(2):
            event = self.results.get(timeout=10)
            if isinstance(event, Exception):
                raise event
            slot, key, reply, sent, begin, used, read, end, result = event
            lane = first ^ slot
            require(key is keys[lane] and result == CHECK and rows[lane] is None)
            require(at <= sent <= begin <= used <= read <= end)
            require((reply is None) == (mode == "off"))
            rows[lane] = (reply, sent-at, begin-at, used-at, read-at, end-at)
        return rows


def exercise(workers, rng, commands, tables):
    variants = []
    order = [(a, b) for a in range(2) for b in range(2)]
    rng.shuffle(order)
    for reverse, first in order:
        flip = rng.randrange(2)
        jobs = tuple(commands[j ^ flip ^ reverse] for j in (0, 1))
        masked = tuple(tuple(tables[j ^ flip ^ reverse][i ^ flip] for i in (0, 1))
                       for j in (0, 1))
        slots = rng.randrange(2)
        lost = rng.randrange(2)
        modes = ["off", *MODES]
        rng.shuffle(modes)
        sample = {}
        for mode in modes:
            rows = workers.run(mode, jobs, masked, first ^ flip, lost ^ flip, slots)
            if flip:
                rows = [(None if v is None else v[::-1], *timing)
                        for v, *timing in rows[::-1]]
            sample[mode] = rows
        variants.append((reverse, first, lost, sample))
    return variants


def capture(smoke):
    rng = Random(446111 if smoke else 446113)
    params, summary = training()
    blocks, pins, static = [], [], []
    workers = Workers()
    try:
        count = pairs_count = 0
        for src, _, row, rec in c.inputs(False):
            positions, pairs = predict(params, list(observations(row)))
            count += len(positions)
            pairs_count += len(pairs)
            local, pure = [], []
            for i, j, cmds, tables, cost in pairs:
                data = exercise(workers, rng, cmds, tables)
                local.append((i, j, tables, cost, data))
                pure.append((i, j, tables))
            block = (src, rec["id"], positions, local)
            static.append(seal_digest((src, rec["id"], positions, pure)))
            pins.append(seal_digest(block))
            blocks.append(zlib.compress(json.dumps(block, separators=(",", ":")).encode(), 1))
            if smoke and len(blocks) == 6:
                break
    finally:
        workers.close()
    require(smoke or (count == 204889 and pairs_count >= 1160 and len(pins) == 276))
    return blocks, pins, dict(summary, methods=list(METHODS), modes=list(MODES),
                             static=seal_digest(static), calls=count, pairs=pairs_count)


def main():
    require(sys.argv[1:] in (["--collect"], ["--smoke"], ["--verify-model"]))
    smoke = sys.argv[1] == "--smoke"
    if sys.argv[1] == "--verify-model":
        frozen = load("seal446b.json")
        params = training()[0]
        static = []
        for src, _, row, rec in c.inputs(False):
            positions, pairs = predict(params, list(observations(row)))
            pure = [(i, j, table) for i, j, _, table, _ in pairs]
            static.append(seal_digest((src, rec["id"], positions, pure)))
        require(frozen["static"] == seal_digest(static) and frozen["blocks"] == len(static))
        print("Matched untimed outputs", len(static))
        return
    require(smoke or not (HERE/"results446b.json").exists())
    blocks, pins, info = capture(smoke)
    seal = None if smoke else commit(pins, info, "seal446b.json")
    from score446b import score
    results = dict(seal=seal, **score(blocks, pins, smoke))
    if not smoke:
        with (HERE/"results446b.json").open("x", encoding="utf8", newline="\n") as f:
            json.dump(results, f, sort_keys=True, indent=1)
            f.write("\n")
    print(info, results["disputed"]["total"]["handle"]["invariant"]["all"])


if __name__ == "__main__":
    main()
