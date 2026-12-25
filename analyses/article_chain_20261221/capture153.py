"""Freeze passive per-lane hypotheses before reading current ownership or any labels."""
from itertools import groupby
from pathlib import Path
import sys

import capture152b as b
from capture152b import a, check, digest, save, HERE, LAB, p
from phase_request_conditioned import begin_options, ServerHistory
from phase_request_prefixes import Prefixes
from phase_request_history import Query, Completion
from prepare135 import read

BASE = 'c0d392bbb7a8f58924089ccd91f7c9299870a1395583388fb47d5e6f97c805b8'


def pins():
    paths = (Path(__file__), HERE/'PLAN153.md', HERE/'capture152b.py',
             LAB/'phase_request_conditioned.py')
    return dict(b.pins(), **{f.name:digest(f) for f in paths})


def conditional(events, hidden, model, flip=0):
    state = Prefixes(*model)
    choices = []
    for tick, (kind, item) in enumerate(events):
        if kind == 'return':
            index, status = item
            check(state.returned(tick, index ^ flip, status))
        else:
            check(kind == 'begin')
            method, obj, svc, status = item
            pair = begin_options(state, tick, method, obj, svc)
            check(pair.left and pair.right)
            choices.append([pair[flip], pair[flip ^ 1]])
            check(state.finish(None if hidden[len(choices)-1] else status))
    check(len(hidden) == len(choices))
    return choices


def server(rows, hidden, model, rename=False):
    """Use service-side before only, even when a group includes multiple rotations."""
    state = ServerHistory(*model)
    output = []
    services, objects, names = {}, {}, {}
    def alias(k):
        return str(names.setdefault(k, len(names)+1)) if rename else k
    for stamp, block in groupby(rows, key=lambda x:x[0]):
        calls, batch = [], list(block)
        for _, (request, before, key, method), _ in batch:
            s = services.setdefault(key[0], len(services))
            o = objects.setdefault(key, len(objects))
            name = alias(request)
            calls.append((Query(name, alias(before), o, method), s))
        offset = len(output)
        answers = state.begin(stamp, tuple(calls))
        check(state.reason is None and len(answers) == len(calls))
        for route in answers:
            check(route.options.left and route.options.right)
            check(route.mask() == (63 if route.index is None else route.options[route.index]))
            output.append([*route.options, route.index])
        completions = []
        for j, ((query, _), (_, _, (after, status))) in enumerate(zip(calls, batch, strict=True)):
            gap = hidden[offset+j]
            completions.append(Completion(query, alias(after), 200 if gap else status, not gap))
        check(state.finish(tuple(completions), complete=True))
    check(len(output) == len(hidden))
    return output


def collect(root, r04):
    before = pins()
    model = p.models()
    check(digest(HERE/'sealed152b.json') == BASE)
    old = read('sealed152b')
    check(old['pins'] == b.pins())
    cases = {}
    p.provenance(root)
    for i, record in enumerate(p.m.source(root)):
        inputs = p.m.incoming(record)
        for mode in a.MODES:
            missing = a.gaps(len(inputs), mode, i)
            rows = server(inputs, missing, model)
            check(rows == server(inputs, missing, model, True))
            cases[f'r08b/{mode}/{i}'] = a.sealed(rows)
    check(i == 11)
    for i, record in enumerate(a.archive(r04)):
        inputs = b.events(record)
        n = len(a.direct(record))
        for mode in a.MODES:
            missing = a.gaps(n, mode, i)
            rows = conditional(inputs, missing, model)
            check(rows == conditional(inputs, missing, model, 1))
            previous = p.unpack(old['cases'][f'{mode}/{i}'][0]['masks'])
            for (x, y), (mask, owners, _) in zip(rows, previous, strict=True):
                check(x | y == mask and owners == 3)
            cases[f'r04/{mode}/{i}'] = a.sealed(rows)
    check(i == 71 and len(cases) == 336 and pins() == before)
    return dict(cases=cases, pins=before, prior=BASE)


if __name__ == '__main__':
    save('sealed153', collect(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
