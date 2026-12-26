"""Frozen, paired sensitivity study on already inspected passive traces."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
import capture179 as prior
import score179 as fixed
import offsetscore178 as shifts
from capture179 import HERE, c, check, digest, save, source
from phase_request_frontier import Observer, decide
from phase_request_resilient import Hint

NAMES = ('last', 'lineage', 'method', 'service', 'projected', 'inverted')


def pins():
    paths = (Path(__file__), HERE/'PLAN181.md', c.model.LAB/'phase_request_frontier.py',
             HERE/'score179.py',c.model.LAB/'phase_request_omission_ready.py')
    return prior.pins() | {v.name: digest(v) for v in paths}


def replay(groups, lost, renamed=False):
    obs, tape = Observer(*c.setup()), []
    for t, batch in groups:
        if renamed:
            t, batch = t + 1234567, c.rename(batch)
        calls = tuple(source.sensor(obs.model.windows, x) if j in lost else x for j, x, _ in batch)
        out = obs.begin(t, calls, complete=True)
        out = [(*v,decide(obs.tables.get(field.before),t,field.method,field.service,
                          repeated=not field.repeated) if type(field) is Hint else v[-1])
               for field,v in zip(calls,out,strict=True)]
        check(obs.model.valid and len(out) == len(calls))
        check(obs.finish(tuple(link for _, _, link in batch)))
        for (j, _, _), answer in sorted(zip(batch, out, strict=True)):
            check(j == len(tape))
            tape.append(answer)
    return tape


def compare(raw, i, primary=False):
    groups = c.r.batches(raw)
    output = {}
    for mode in c.MODES:
        lost = {j for j, v in enumerate(c.r.losses(len(raw), mode, i)) if v}
        tape = replay(groups, lost)
        check(len(tape) == len(raw))
        if primary:
            check(tape == replay(groups, lost, True))
        output[mode] = [len(lost), *c.model.stored(tape)]
    return output


def sweep(raw, w, offset):
    groups = c.r.batches(raw)
    lost = shifts.offset.prior.hidden(len(raw), w, offset)
    return c.model.stored(replay(groups, lost))


def parity(new,old):
    last,early,verb,pair,active,inverted = c.recover(new,len(NAMES))
    check(last == c.recover(old,4)[2])
    for values in zip(early,verb,pair,active,strict=True):
        check(all(x==63 or x==y for x,y in zip(values,values[1:])))


def fixed_check(entries, earlier):
    check(set(entries) == set(earlier) == set(c.MODES))
    for mode in c.MODES:
        check(entries[mode][0] == earlier[mode][0])
        parity(entries[mode][1:], earlier[mode][1:])


def verify(doc):
    before = fixed.forecasts()
    offsets = before['offsets']
    check(tuple(doc['names']) == NAMES and doc['pins'] == pins() and
          doc['parents'] == [fixed.PIN])
    check(doc['entries'].keys() == before['entries'].keys())
    for name, (missing, entries) in doc['entries'].items():
        previous, earlier = before['entries'][name]
        check(previous == missing)
        fixed_check(entries, earlier)
    check(doc['external'].keys() == before['external'].keys())
    for name, records in doc['external'].items():
        for record, old in zip(records, before['external'][name], strict=True):
            fixed_check(record, old)
    check(doc['offsets'].keys() == offsets.keys())
    for key, entry in doc['offsets'].items():
        parity(entry, offsets[key])
    return doc


def capture(folder, root, outside):
    manifest = pins()
    entries, extras, offsets = {}, {}, {}
    with ProcessPoolExecutor(max_workers=5) as pool:
        for i, rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            entries[f'r08b/{i}'] = (0, pool.submit(compare, raw, i, True))
            for w in (1, 5):
                for j in range(10*w):
                    offsets[f'{i}/{w}/{j}'] = pool.submit(sweep, raw, w, j)
        for part in ('test', 'r06'):
            for i, rec in enumerate(c.model.partition(folder, part)):
                raw, _, missing = c.model.w.p.assigned(rec)
                entries[f'{part}/{i}'] = (missing, pool.submit(compare, raw, i))
        for part, seq in c.model.controls(outside):
            tasks = extras.setdefault(part, [])
            tasks.append(pool.submit(compare, c.model.external(seq), len(tasks)))
        frozen = {k: [n, f.result()] for k, (n, f) in entries.items()}
        extra = {part: [f.result() for f in jobs] for part, jobs in extras.items()}
        shifted = {k: job.result() for k, job in offsets.items()}
    return verify(dict(pins=manifest, parents=[fixed.PIN], names=NAMES,
                       entries=frozen, external=extra, offsets=shifted))


if __name__ == '__main__':
    save('sealed181', capture(*map(Path, sys.argv[1:4])), sys.argv[4:])
