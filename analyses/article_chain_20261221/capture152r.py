"""Passive replay of 143C on pinned r04 telemetry, without phase labels.

The mixed observer sees every direct HTTP registration as one history.
Only the counterfactual oracle selects histories with the full return log.
It is a ceiling on available binding information, not a deployable input.
An oracle gap is recorded as 0 outside the estimator's mask alphabet.
"""
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys
from time import perf_counter_ns

import ownership108 as ref
import prepare135 as prep
import request139 as p
from request139 import HERE, LAB, Query, Completion, pack, check, digest, save, coded, unpack
from phase_request_checked import receive
from phase_request_history import ALL, LIMIT, query_ok
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


VARIANTS = ('mixed', 'oracle')
MODES = (*p.m.MODES, 'empty')
STEM = 'sealed152r'


def archive(root):
    """Verify source hashes and independent seeds without opening the phase side."""
    records = prep.partition(Path(root), 'r04')
    check(len(records) == 72 and len({r['seed'] for r in records}) == 36)
    check(all(r['code_revision'] == 'r04' and r['observation_end_s'] == 18 for r in records))
    seeds = {r['seed'] for r in records}
    fingerprints = {sha256(pack(r['events'])).digest() for r in records}
    for name in ('r05', 'r06'):
        # ref.runs verifies the entire archive against its published SHA-256.
        for r in ref.runs(root, name):
            check(r['seed'] not in seeds and sha256(pack(r['events'])).digest() not in fingerprints)
    return records


def direct(record):
    return [(at, i, e) for at, i, e in prep.events(record) if e['target'] != 'peer']


def oracle_links(record):
    """No phase information. The link can depend on events after registration."""
    links = ref.compatibility(ref.direct(record), record['clients'])
    return {i: str(ref.ACTORS.index(role)) if role in ref.ACTORS else None
            for i, (role, _) in links.items()}


def gaps(n, mode, i):
    check(mode in MODES)
    return (True,) * n if mode == 'empty' else tuple(p.m.losses(n, mode, i))


def selected(rows, missing, links):
    """Select a lineage after assigning loss by original direct position."""
    check(len(rows) == len(missing))
    services, objects = {}, {}
    for pos, (at, idx, e) in enumerate(rows):
        lineage = 'shared' if links is None else links[idx]
        if lineage is None:
            continue
        svc = services.setdefault(e['target'], len(services))
        obj = objects.setdefault((svc, e['path']), len(objects))
        q = Query(str(pos), lineage, obj, e['method'])
        check(query_ok(q))
        yield round(at * 1e9), pos, q, svc


def replay(rows, missing, model, links=None, *, shortcut=True):
    """No current status or witness enters a read. Return all original positions."""
    out = [0] * len(rows)
    calls = selected(rows, missing, links)
    if shortcut and all(missing):
        # phase_request_partial.resolve returns guarded=ALL with no observed
        # status in the last four. Without witnesses no transition can narrow it.
        # This identity concerns masks only and does not measure processing time.
        for _, pos, _, _ in calls:
            out[pos] = ALL
        return out
    state = Switches(PreparedObserver(*model))
    for tick, items in groupby(calls, key=lambda x: x[0]):
        pending = []
        for _, pos, q, svc in items:
            start = perf_counter_ns()
            mask = receive(state, state.version, tick, q, q, start, True,
                           state.owner, q, start, True, svc, svc)
            check(perf_counter_ns() < start + LIMIT and state.valid and 1 <= mask <= ALL)
            out[pos] = mask
            pending.append((pos, q))
        # A missing status uses the contract's inert placeholder with
        # observed=False. Its true value is neither read nor imputed.
        group = tuple((Completion(q, q.before, 200 if missing[pos] else rows[pos][2]['status'],
                                  not missing[pos]), None) for pos, q in pending)
        check(state.finish(tick, group, complete=True))
    return out


def key(variant, mode, i):
    check(variant in VARIANTS and mode in MODES and type(i) is int and 0 <= i < 72)
    return f'{variant}/{mode}/{i}'


def sealed(values):
    return dict(sha256=sha256(pack(values)).hexdigest(), masks=coded(values))


def masks(seal, variant, mode, i):
    row = seal['cases'][key(variant, mode, i)]
    values = unpack(row['masks'])
    check(sha256(pack(values)).hexdigest() == row['sha256'])
    low = 0 if variant == 'oracle' else 1
    check(type(values) is list and all(type(m) is int and low <= m <= ALL for m in values))
    return values


def pins():
    paths = [Path(__file__), *(HERE / name for name in (
        'PLAN152.md', 'phase_archive82.py', 'ownership108.py', 'prepare135.py', 'measure135.py',
        'prepare138.py', 'measure138.py', 'request139.py', 'history138.json', 'table139.json'))]
    paths.extend(LAB / ('phase_request_' + name + '.py') for name in
                 ('context', 'checked', 'ready', 'switch', 'observer', 'history',
                  'partial', 'run', 'receive', 'transition'))
    return {f.name: digest(f) for f in paths}


def collect(root):
    import phase_archive82
    before = pins()
    model = p.models()
    cases = {}
    for i, record in enumerate(archive(root)):
        rows = direct(record)
        # Complete every mixed run before even reading this run's client log.
        for variant in VARIANTS:
            links = None if variant == 'mixed' else oracle_links(record)
            for mode in MODES:
                answers = replay(rows, gaps(len(rows), mode, i), model, links)
                check(all((m == 0) == (links is not None and links[idx] is None)
                          for (_, idx, _), m in zip(rows, answers, strict=True)))
                cases[key(variant, mode, i)] = sealed(answers)
    check(pins() == before and len(cases) == 72 * len(MODES) * len(VARIANTS))
    sources = {k: item[1] for k, item in ref.ARCHIVES.items()}
    return dict(pins=before, archives=dict(sources, r04=phase_archive82.PIN), cases=cases)


if __name__ == '__main__':
    save(STEM, collect(Path(sys.argv[1])), sys.argv[2:])
