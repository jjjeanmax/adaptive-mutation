"""Reconstruct the loss schedules and verify both measured score channels."""
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure113 as b
from score109 import HERE, pack, sha, stats, read, p, require
from verify104 import recalculate


def restore(raw, condition, loss, delay):
    """Independent random draw order. No reference labels are consulted."""
    require(condition in b.CONDITIONS, 'condition')
    run = condition == 'bursts'
    skip = run and loss.random() < 0.1
    kept = []
    for i, event in enumerate(raw):
        if not run:
            skip = loss.random() < 0.1
        if not skip:
            stamp = event['received_s'] + delay.randint(0, 50000)/1e6
            kept.append((stamp, i, dict(event, received_s=stamp)))
        if run and loss.random() < (1/5 if skip else 1/45):
            skip = not skip
    return [e for _, _, e in sorted(kept)]


def archived(root, mode):
    trace = read(mode+'113_trace')
    require(trace['mode'] == mode and trace['files'] == {f: sha(HERE/f) for f in b.FILES},
            'different study files')
    loss = random.Random(1132026 if mode=='single' else 1132027)
    delay = random.Random(1133026 if mode=='single' else 1133027)
    for record, saved in zip(p.runs(root, 'r06'), trace['runs'], strict=True):
        uid, counts, commitment, data, pins = saved
        raw, grid, factor = b.transform(record, 'clean')
        require(grid == b.DENSE and factor == 1, 'grid')
        events = b.attach(restore(raw, mode, loss, delay), [record], 1.)
        expected = [len(raw), len(raw)-len(events), sum(e['received_s'] >= 24 for e in events)]
        require(uid == record['run_id'] and counts == expected and set(pins) == set(b.RULES),
                'record identity')
        batches = sha256()
        for (_, batch),(_, exact) in zip(b.slices(events, grid),b.slices(events,b.GRID),strict=True):
            require(batch==exact,'arithmetic grid mismatch')
            batches.update(pack(batch))
        require(batches.hexdigest() == commitment, 'input digest differs')
        rows = p.decode(data)
        require(len(rows) == len(grid) and all(len(r) == 6 for r in rows), 'incomplete observations')
        yield record, events, counts, rows, pins


def verify(root, mode, workers):
    batches = [(events, rows) for _, events, _, rows, _ in archived(root, mode)]
    require(len(batches) == 216, 'stream count')
    with ProcessPoolExecutor(max_workers=workers) as pool:
        checks = list(pool.map(recalculate, [batches[i:i+12] for i in range(0, 216, 12)]))
    n = sum(count for count, _ in checks)
    require(n == 103032, 'missing scores')
    return dict(ticks=n, trace=sha(HERE/(mode+'113_trace.json')),
                inputs_sha256=sha256(pack(checks)).hexdigest())


if __name__ == '__main__':
    folder, workers, *flags = sys.argv[1:]
    result = {}
    for mode in b.CONDITIONS:
        result[mode] = verify(Path(folder), mode, int(workers))
        print(mode, result[mode]['ticks'], flush=True)
    stats.write('verify113_result', result, flags)
