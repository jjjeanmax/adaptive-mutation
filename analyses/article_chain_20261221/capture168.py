"""Freeze passive, causal predictions before applying any reference."""
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import sys

import capture167 as previous
from capture167 import (check, digest, read, save, model, r, HERE, ALL, MODES, Missing,
                        recover, rename)
from score167 import PIN
from phase_request_continuity import Forecast, Observer

NAMES = Forecast._fields
DURATION = 'be13105adff2d45c98edf1ce69baccc7927b20173fbba70e71eabde08976cbef'


def pins():
    paths = (Path(__file__), HERE / 'PLAN168.md', HERE / 'model160b.json',
             HERE / 'score167.py', model.LAB / 'phase_request_continuity.py',
             model.LAB / 'phase_request_visible_ready.py')
    return previous.pins() | model.pins() | {p.name:digest(p) for p in paths}


@lru_cache(maxsize=1)
def setup():
    check(digest(HERE / 'times146.json') == DURATION)
    return (*model.fitted(), model.old.fitted()[1], tuple(read('times146')['limits']))


def observer(prepared=True):
    return Observer(*setup(), prepared=prepared)


def replay(groups, lost, *, transform=False, prepared=False, scale=1):
    obs = observer(prepared)
    out = []
    for t, g in groups:
        batch = rename(g) if transform else g
        calls = tuple(Missing(c.query.request, c.query.before) if i in lost else c
                      for i, c, _ in batch)
        tick = (t + 1234567 if transform else t) * scale
        values = obs.begin(tick, calls, complete=True)
        check(obs.valid and len(values)==len(batch))
        check(obs.finish(tuple(link for _, _, link in batch)))
        out.extend(values[::-1] if transform else values)
    return out


def predict(raw, idx, prior, *, full=False):
    groups = r.batches(raw)
    result = {}
    for case in MODES:
        lost = {j for j, b in enumerate(r.losses(len(raw), case, idx)) if b}
        n, *trace = prior[case]
        check(n == len(lost))
        bound, _, _ = recover(trace, len(previous.NAMES))
        answers = replay(groups, lost)
        check(len(answers) == len(bound))
        for j, (old, value) in enumerate(zip(bound, answers, strict=True)):
            check(all(type(z) is int and 0 < z <= ALL for z in value))
            check(value.reserve & old == value.reserve and value.history in (1, value.reserve))
            check(value.history & old == value.history and value.chosen & value.history == value.history)
            if value.history != value.reserve:
                check(value.reserve.bit_count()>1)
            if old.bit_count() == 1:
                check(old == value.history == value.reserve)
            if j in lost:
                check(value == Forecast())
        if full:
            check(answers == replay(groups, lost, prepared=True, transform=True))
        result[case] = [n, *model.stored(answers)]
    return result


def capture(folder, root, outside):
    check(digest(HERE / 'sealed167.json') == PIN)
    sealed = read('sealed167')
    check(sealed['pins'] == previous.pins() and tuple(sealed['names']) == previous.NAMES)
    entries, extras = {}, defaultdict(list)
    manifest = pins()
    for part in ('r08b','test','r06'):
        source = model.b.m.source(root) if part == 'r08b' else model.partition(folder, part)
        for i, rec in enumerate(source):
            if part == 'r08b':
                raw, unbound = model.b.m.incoming(rec), 0
            else:
                raw, _, unbound = model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n, prior = sealed['entries'].pop(key)
            check(n == unbound)
            entries[key] = [n, predict(raw, i, prior, full=part=='r08b')]
        print('captured', part, i+1, flush=True)
    for part, seq in model.controls(outside):
        i = len(extras[part])
        prior = sealed['external'][part][i]
        extras[part].append(predict(model.external(seq), i, prior, full=True))
    check(not sealed['entries'] and len(entries)==264 and manifest == pins())
    check({k:len(v) for k,v in extras.items()}=={k:len(v) for k,v in sealed['external'].items()})
    return dict(pins=manifest, parent=PIN, duration=DURATION, limits=setup()[-1],
                names=NAMES, entries=entries, external=extras)


if __name__ == '__main__':
    save('sealed168',capture(*map(Path,sys.argv[1:4])),sys.argv[4:])
