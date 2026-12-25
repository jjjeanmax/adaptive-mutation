"""Fit and replay passive series on archives. Keep references out of begin()."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from time import perf_counter_ns
from urllib.parse import urlsplit
import json
import re
import sys

from prepare135 import check, digest, read, save, HERE, LAB, freeze, partition
import capture159b as prior
from capture159b import w, c, b, p
import outside140 as ext
from phase_request_series import (Query, Intake, Link, State, Observer, Model, NAMES,
                                  VIEWS, ALL, MIN_SUPPORT)

BASE = '322ae3496ed69a464b64721bcd52d1c8d71048c9046915c55c38727f79777911'


def pins():
    paths = (HERE / 'PLAN160.md', Path(__file__), LAB / 'phase_request_series.py',
             HERE / 'capture159b.py', HERE / 'capture158b.py',
             HERE / 'sources140.json', HERE / 'outside140.py', HERE / 'request139.py')
    return {f.name: digest(f) for f in paths} | prior.pins()


def encoded(rows):
    services, objects = {}, {}
    for tick, (req, old, (host, obj), verb), (new, _) in rows:
        svc = services.setdefault(host, len(services))
        value = objects.setdefault((host, obj), len(objects))
        yield tick, Intake(Query(req, old, value, verb), svc), Link(req, new)


def samples(folder, part):
    check(part in ('train', 'validation'))
    for run in partition(folder, part):
        raw, labels, _ = w.p.assigned(run)
        previous = -1
        hist = {}
        for (tick, call, link), label in zip(encoded(raw), labels, strict=True):
            check(previous < tick and call.query.before == link.after)
            previous = tick
            state = hist.get(link.after, State()).append(call)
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
    spec = read('model160')
    check(spec['pins'] == pins())
    return Model([{freeze(k): tuple(c) for k, c in rows} for rows in spec['tables']],
                 spec['cutoffs'])


def controls(folder):
    # Reuse the exact sample selection from 140 and recover opaque host equality.
    for name in ext.PACKAGES:
        original = ext.azure(folder, name)
        with ext.checked(folder, name) as z:
            seen = set()
            for path in sorted(z.namelist()):
                if ext.DELIMITER not in path:
                    continue
                key = path.split(ext.DELIMITER, 1)[1]
                if key not in original:
                    continue
                check(key not in seen)
                seen.add(key)
                old = original[key]
                entries = json.loads(z.read(path).decode('utf-8-sig'))['Entries']
                sequence = []
                for item, (method, obj, _) in zip(entries, old, strict=True):
                    uri = urlsplit(item['RequestUri'])
                    check(method == item['RequestMethod'] and uri.hostname)
                    sequence.append((method, uri.hostname, obj))
                yield 'azure', sequence
            check(seen == set(original))
    pairs = defaultdict(dict)
    tasks = defaultdict(list)
    with ext.checked(folder, 'TaskSet') as z:
        for f in z.infolist():
            if f.filename.startswith('__MAC') or not f.filename.endswith('.txt'):
                continue
            t, j, kind, k = re.fullmatch(r'Task-([0-9]+)/\[([0-9]+)\] (Request|Response) - (.+)\.txt',
                                         f.filename).groups()
            entry = pairs[int(t), int(j), k]
            check(kind not in entry)
            entry[kind] = f
        for (t, j, k), members in pairs.items():
            (host, path), _ = ext.pair(z, members)
            tasks[t].append((j, k, host, path))
    check(len(tasks) == 18 and len(pairs) == 349)
    for reverse, view in enumerate(('agent', 'agent_tie')):
        for _, seq in sorted(tasks.items()):
            ordered = sorted(sorted(seq, key=lambda x:x[1], reverse=bool(reverse)),
                             key=lambda x:x[0])
            yield view, [('POST', host, path) for _, _, host, path in ordered]


def external(seq):
    return [(j, (str(j), 's', (host, obj), method), ('s', None))
            for j, (method, host, obj) in enumerate(seq)]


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


def stored(answers):
    return [c.fingerprint(answers), p.coded(answers)]


def capture(folder, root, outside, timed):
    fitted_model = fitted()
    check(digest(HERE / 'sealed159b.json') == BASE)
    old = read('sealed159b')
    check(old['program'] == prior.pins())
    tape = {}
    clocks = ([], []) if timed else None
    for part, i, record, rows, missing in c.batches(folder, root):
        if part == 'r08b':
            raw = b.m.incoming(record)
        else:
            raw, _, gaps = w.p.assigned(record)
            check(gaps == missing)
        check(len(rows) == len(raw))
        for (tick, q, end), (at, (req, sid, _, verb), (new, _)) in zip(rows, raw):
            check((tick, q.request, q.before, q.method, end.after) == (at, req, sid, verb, new))
        result = replay(fitted_model, raw, clocks if part == 'r08b' else None)
        if part == 'r08b':
            check(result == replay(fitted_model, raw, permute=True))
        n, base, _ = old['entries'][f'{part}/{i}/clean']
        check(n == missing and base[0] == len(result))
        tape[f'{part}/{i}'] = [missing, *stored(result)]
    check(len(tape) == 264)
    outside_tape = defaultdict(list)
    for name, seq in controls(outside):
        outside_tape[name].append(stored(replay(fitted_model, external(seq))))
    if timed:
        def summary(v):
            n = len(v)
            check(n == 5120)
            return [n, sorted(v)[(95*n-1)//100], max(v), sum(t>=250000000 for t in v)]
        save('local160', dict(begin=summary(clocks[0]), finish=summary(clocks[1])), ['--write'])
    return dict(model=digest(HERE / 'model160.json'), names=NAMES, base=BASE, entries=tape,
                external=outside_tape)


if __name__ == '__main__':
    folder, root, outside = map(Path, sys.argv[1:4])
    save('model160', fit(folder), sys.argv[4:])
    save('sealed160', capture(folder, root, outside, '--write' in sys.argv), sys.argv[4:])
