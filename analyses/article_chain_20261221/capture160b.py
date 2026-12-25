"""Second, separately frozen development comparison. No result or role inputs."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture160 as f
from capture160 import (b, c, check, digest, read, save, HERE, LAB, freeze, partition,
                        groupby, perf_counter_ns, encoded, stored, controls, external,
                        MIN_SUPPORT, w)
from phase_request_series_boundary import History, Model, Observer, VIEWS, NAMES

BASE = 'cbf59a49e4c05e1968e47d81476a8f811a291c50da3f36c245f49c6e824ca05e'


def pins():
    paths = (HERE / 'PLAN160B.md', Path(__file__), LAB / 'phase_request_series_boundary.py',
             HERE / 'model160.json', HERE / 'score160.json')
    return {f.name: digest(f) for f in paths} | f.pins()


def samples(folder, part):
    check(part in ('train', 'validation'))
    for run in partition(folder, part):
        raw, labels, _ = w.p.assigned(run)
        previous = -1
        hist = {}
        for (tick, call, link), label in zip(encoded(raw), labels, strict=True):
            check(previous < tick and call.query.before == link.after)
            previous = tick
            state = hist.get(link.after, History()).append(call)
            yield run['family'], state, label
            hist[link.after] = state


def fit(folder):
    hist = [defaultdict(Counter) for _ in VIEWS]
    families = [defaultdict(set) for _ in VIEWS]
    train = Counter()
    seen = set()
    for family, state, y in samples(folder, 'train'):
        train[y] += 1
        seen.add(family)
        for i, keys in enumerate(state.inputs()):
            for k in keys:
                hist[i][k][y] += 1
                families[i][k].add(family)
    tables = [{k: tuple(counts[i] for i in range(6)) for k, counts in h.items()
               if counts.total() >= MIN_SUPPORT and len(f[k]) >= 2}
              for h, f in zip(hist, families)]
    model = Model(tables, [500000]*3)
    validation = [Counter() for _ in VIEWS]
    others = set()
    for family, state, y in samples(folder, 'validation'):
        others.add(family)
        for cell, counts in zip(validation, model.cells(state)):
            cell[counts, y] += 1
    check(len(seen) == len(others) == 18 and not seen & others)
    check(train.total() == 24434 and all(v.total() == 24428 for v in validation))
    cuts, stats = zip(*(b.threshold(x) for x in validation))
    return dict(pins=pins(), train=[train[q] for q in range(6)], cutoffs=cuts,
                validation=stats, tables=[sorted(t.items()) for t in tables])


def fitted():
    spec = read('model160b')
    check(spec['pins'] == pins())
    return f.fitted(), Model([{freeze(k): tuple(c) for k, c in rows} for rows in spec['tables']],
                 spec['cutoffs'])



def replay(model, rows, clocks=None, permute=False):
    obs = Observer(model)
    result = []
    for tick, batch in groupby(encoded(rows), lambda r:r[0]):
        g = tuple(batch)
        if permute:
            g = g[::-1]
        calls = tuple(row[1] for row in g)
        links = tuple(row[2] for row in g)
        if clocks is not None:
            start = perf_counter_ns()
        masks = obs.begin(tick, calls, complete=True)
        if clocks is not None:
            boundary = perf_counter_ns()
        check(obs.finish(links) and obs.valid)
        if clocks is not None:
            clocks[0].append(boundary-start)
            clocks[1].append(perf_counter_ns()-boundary)
        result.extend(masks[::-1] if permute else masks)
    return result



def verify(result, previous):
    check([x.previous for x in result] == [x[0] for x in f.p.unpack(previous[-1])])
    return stored(result)


def capture(folder, root, outside, timed):
    fitted_model = fitted()
    check(digest(HERE / 'sealed160.json') == BASE)
    old = read('sealed160')
    check(old['model'] == digest(HERE / 'model160.json'))
    tape = {}
    clocks = ([], []) if timed else None
    for part, i, record, rows, missing in c.batches(folder, root):
        raw = b.m.incoming(record) if part == 'r08b' else w.p.assigned(record)[0]
        check(len(rows) == len(raw))
        result = replay(fitted_model, raw, clocks if part == 'r08b' else None)
        if part == 'r08b':
            check(result == replay(fitted_model, raw, permute=True))
        key = f'{part}/{i}'
        previous = old['entries'].pop(key)
        check(previous[0] == missing)
        tape[key] = [missing, *verify(result, previous)]
    check(not old['entries'] and len(tape)==264)
    outside_tape = defaultdict(list)
    for name, seq in controls(outside):
        previous = old['external'][name][len(outside_tape[name])]
        outside_tape[name].append(verify(replay(fitted_model, external(seq)), previous))
    check({k:len(v) for k,v in outside_tape.items()} ==
          {k:len(v) for k,v in old['external'].items()})
    if timed:
        def summary(v):
            n = len(v)
            check(n == 5120)
            return [n, sorted(v)[(95*n-1)//100], max(v), sum(t>=250000000 for t in v)]
        save('local160b', dict(begin=summary(clocks[0]), finish=summary(clocks[1])), ['--write'])
    return dict(model=digest(HERE / 'model160b.json'), names=NAMES, base=BASE, entries=tape,
                external=outside_tape)


if __name__ == '__main__':
    folder, root, outside = map(Path, sys.argv[1:4])
    save('model160b', fit(folder), sys.argv[4:])
    save('sealed160b', capture(folder, root, outside, '--write' in sys.argv), sys.argv[4:])
