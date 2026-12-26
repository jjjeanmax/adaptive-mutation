"""Capture the seventh output on the same archives at all loss positions."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
import capture178 as run
from capture178 import HERE, c, check, digest, save, source
from phase_request_gap_policy import Observer, fill
from cross177 import SHIFT
import shift176 as prior

NAMES = (*run.NAMES, 'fill')


def pins():
    paths = (Path(__file__), HERE/'PLAN178B.md', c.model.LAB/'phase_request_gap_policy.py')
    return run.pins() | prior.pins() | {v.name: digest(v) for v in paths}


def replay(raw, width, offset, old):
    lost = prior.hidden(len(raw), width, offset)
    a, b, _, d = c.recover(old, 4)
    obs, tape = Observer(*c.setup()), []
    for t, batch in c.r.batches(raw):
        calls = tuple(source.sensor(obs.windows, x) if j in lost else x for j, x, _ in batch)
        out = obs.begin(t, calls, complete=True)
        check(obs.valid and obs.finish(tuple(link for _, _, link in batch)))
        for (j, _, _), row in zip(batch, out, strict=True):
            check(j == len(tape) and row[:3] == (a[j], b[j], d[j]))
            check(row[6] == fill(row[2], row[4]))
            tape.append(row)
    check(len(tape) == len(raw) == len(d))
    return c.model.stored(tape)


def capture(root):
    manifest = pins()
    check(digest(HERE/'shifts176.json') == SHIFT)
    known = c.read('shifts176')
    check(known['pins'] == prior.pins() and tuple(known['names']) == prior.NAMES)
    jobs = {}
    with ProcessPoolExecutor(max_workers=6) as pool:
        for i, rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            for w in prior.WIDTHS:
                for offset in range(10*w):
                    name = f'{i}/{w}/{offset}'
                    jobs[name] = pool.submit(replay, raw, w, offset, known['entries'].pop(name))
        entries = {name: job.result() for name, job in jobs.items()}
    check(not known['entries'] and len(entries) == 720 and pins() == manifest)
    return dict(pins=manifest, source=SHIFT, names=NAMES, entries=entries)


if __name__ == '__main__':
    save('offset178', capture(Path(sys.argv[1])), sys.argv[2:])
