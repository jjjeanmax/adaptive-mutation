"""Two local reporting workers. Only the scheduler has the five role codes."""
from base64 import b64encode
from itertools import product
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import sys
import uuid
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "experiments/article2-attack-state-lab-v02"))
from phase_request_history import Query
from phase_request_tasks import Call, Scope
from phase_request_joint_view import Catalog, Field, estimate

TABLE = tuple(product(range(2), repeat=4))
PAIRS = (((0, 1), (2, 3)), ((0, 2), (1, 3)), ((0, 3), (1, 2)))
KIND = (0, 1, 2, 1, 2)
NAMES = ("report", "index", "values")
CAT = Catalog(2, 0, "table1", tuple(
    (NAMES[m], tuple(2 * row[i] + row[j] for row in TABLE))
    for m, pairs in enumerate(PAIRS) for i, j in pairs))


def plan(role, variant, order):
    fields = PAIRS[KIND[role]][variant]
    return fields[::-1] if order else fields


def worker(conn):
    conn.send("ready")
    while True:
        job = conn.recv()
        if job is None:
            return
        session, task, request, first, start = job
        admit = now()
        query = Query(request, "table", 2, "GET")
        # A single immutable table fetch per task. The assignment can change
        # while holding the same rows. The worker never sees the role.
        rows = tuple(TABLE)
        for version in (1, 2):
            if version == 1:
                spec = first
            else:
                ref, spec, start = conn.recv()
                admit = now()
                if ref != request:
                    raise RuntimeError("unmatched update")
            call = Call(Scope(session, task, version), query, 0)
            fields = tuple(Field(call, "table1", tuple(row[i] for row in rows), now())
                           for i in spec)
            at = now()
            answer = estimate(call, CAT, fields, start=start, at=at, classroom=True)
            received = now()  # return to the in-process consumer
            record = [request, spec, admit, fields[0].received, fields[1].received,
                      at, received, answer.matches, answer.phases]
            if version == 1:
                conn.send(record)
        # Production of the report does not inspect the classifier output.
        groups = [0] * 4
        use = now()
        for index, row in enumerate(rows):
            bin_id = row[spec[0]] + 2 * row[spec[1]]
            groups[bin_id] += 1 << index
        done = now()
        conn.send(record + [use, done, groups])


def capture():
    ctx = mp.get_context("spawn")
    jobs = list(product(range(2), range(2), *[range(5)] * 4))
    Random(225).shuffle(jobs)
    rows, pipes, processes = [], [], []
    try:
        for _ in range(2):
            parent, child = ctx.Pipe()
            p = ctx.Process(target=worker, args=(child,))
            p.start()
            child.close()
            pipes.append(parent)
            processes.append(p)
        if not all(c.poll(30) and c.recv() == "ready" for c in pipes):
            raise RuntimeError("workers unavailable")
        zero = now()
        for v, order, a, b, c, d in jobs:
            session = uuid.uuid4().hex
            keys = [uuid.uuid4().hex for _ in pipes]
            first, final = [], []
            for t, role in enumerate((a, c)):
                request = plan(role, v, order)
                start = now()
                pipes[t].send((session, str(t), keys[t], request, start))
                first.append([start, request])
            for t, pipe in enumerate(pipes):
                first[t].extend(pipe.recv())
            for t, role in enumerate((b, d)):
                request = plan(role, v, order)
                start = now()
                pipes[t].send((keys[t], request, start))
                final.append([start, request])
            for t, pipe in enumerate(pipes):
                final[t].extend(pipe.recv())
                rows.append([session, t, keys[t], v, order, (a, c)[t], (b, d)[t],
                             first[t], final[t]])
        return dict(clock="perf_counter_ns", zero=zero, rows=rows)
    finally:
        for pipe in pipes:
            try:
                pipe.send(None)
            except (OSError, EOFError):
                pass
            pipe.close()
        for p in processes:
            p.join(5)
            if p.is_alive():
                p.terminate()
                p.join()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("use live225.py NEW_OUTPUT_FILE")
    path = Path(sys.argv[1])
    if path.exists():
        raise FileExistsError(path)
    data = capture()
    raw = json.dumps(data, separators=(",", ":")).encode("ascii")
    # Compact plain text for review through Git. Decode with score225.load.
    blob = b64encode(zlib.compress(raw, 9)).decode("ascii")
    with path.open("x", encoding="ascii", newline="\n") as out:
        for i in range(0, len(blob), 120):
            print(blob[i:i+120], file=out)
    print(len(data["rows"]), path.stat().st_size)
