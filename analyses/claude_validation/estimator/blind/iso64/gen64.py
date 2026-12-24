"""Generator of neutral synthetic histories for the isolation check of Codex message 64.

Standard library only, deterministic from a seed. Everything is synthetic: no archive, no phase, no label, no role,
no task content. A history is a list of 200 ms windows of one task; each window has explicit source statuses
(http, flow, auth) and events with integer nanoseconds relative to the task's own origin:
    http: method (GET | POST | other), status, bytes, optional ref [object, part] (anonymous local reference)
    flow: bytes
    auth: success
Only events and pseudonyms ever go to an estimator (plus, for live96, the window or tick number and the protocol
flag `final`); the composition name of a prefix stays in the plan file and never enters a request.

A case = one session with two anonymised tasks A and B (random pseudonyms [a-z0-9]):
  * the last window of A and of B is identical relative to the window end (same events, same sources); its last
    event is a read (http GET) with the same status, the same byte count (hence size group) and the same distance
    to the window end;
  * the preceding history differs: prefixes of different composition (kinds below) and usually different length.
Variants (built from a case by `variant_tasks`):
  V1  A under key kA and B under key kB, interleaved in one stream;
  V2  keys swapped together with their histories: B's history under kA, A's history under kB;
  V3  two identical observable histories (A's history) under kA and kB.
Every variant is also processed separately: one process per task.
Arrival orders (`orders`): strict alternation (A first / B first), `swing` (the order of interleave96.py at
91126bb9: A first on even units, B first on odd units), blocks (all A then all B / the reverse), order by
due time with the last units of both tasks 15 ms apart (`time_end`), and three seeded random merges that keep the
order inside each task. The unit is a window (live92) or a tick (live96).
"""
import json
import random
import string

MS = 1_000_000
CUT = 200 * MS          # live92 window
STEP = 50 * MS          # live96 tick; the first tick (4) covers [0, 200 ms)
KINDS = ('quiet', 'denied', 'writes', 'scan', 'outage', 'sparse')
ORDERS = ('alt_ab', 'alt_ba', 'swing', 'block_ab', 'block_ba', 'time_end', 'rnd1', 'rnd2', 'rnd3')
SOURCES = ('http', 'flow', 'auth')


def pseudonym(rng, n=None):
    n = n or rng.randint(16, 24)
    return ''.join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _times(rng, k, n):
    """n sorted distinct times inside window k, never on a 50 ms boundary (no float edge between estimators)."""
    left = (k - 1) * CUT
    out = set()
    while len(out) < n:
        ms = rng.randrange(1, 200)
        if ms % 50 == 0:
            continue
        out.add(left + ms * MS + rng.randrange(1000, 999000))
    return sorted(out)


def _http(rng, t, method, status, size, ref=None):
    e = dict(source='http', received_ns=t, occurred_ns=max(0, t - rng.randrange(0, 3 * MS)), method=method,
             status=status, bytes=size)
    if ref is not None:
        e['ref'] = list(ref)
    return e


def _flow(rng, t, size):
    return dict(source='flow', received_ns=t, occurred_ns=max(0, t - rng.randrange(0, 3 * MS)), bytes=size)


def _auth(rng, t, ok):
    return dict(source='auth', received_ns=t, occurred_ns=max(0, t - rng.randrange(0, 3 * MS)), success=ok)


def prefix_window(kind, rng, k, outage_at=None):
    """One window of a prefix of the given composition. Returns (sources, events)."""
    sources = dict(http=True, flow=True, auth=True)
    ev = []
    if kind == 'quiet':
        for t in _times(rng, k, rng.randint(1, 2)):
            ev.append(_flow(rng, t, rng.randrange(0, 64)))
    elif kind == 'denied':
        for t in _times(rng, k, rng.randint(3, 6)):
            if rng.random() < .5:
                ev.append(_auth(rng, t, False))
            else:
                ev.append(_http(rng, t, rng.choice(['GET', 'POST']), rng.choice([401, 403]), rng.randrange(0, 200),
                                (rng.randrange(0, 4), 0)))
    elif kind == 'writes':
        for t in _times(rng, k, rng.randint(2, 4)):
            ev.append(_http(rng, t, 'POST', rng.choice([200, 201]), rng.randrange(1024, 20000),
                            (rng.randrange(10, 14), rng.randrange(0, 3))))
            if rng.random() < .4:
                ev.append(_flow(rng, t, rng.randrange(5000, 90000)))
    elif kind == 'scan':
        for t in _times(rng, k, rng.randint(5, 9)):
            ev.append(_http(rng, t, 'GET', rng.choice([404, 404, 404, 200]), rng.randrange(0, 40),
                            (rng.randrange(20, 60), 0)))
    elif kind == 'outage':
        if k == outage_at:
            sources['flow'] = False
            for t in _times(rng, k, 2):
                ev.append(_http(rng, t, 'GET', 200, rng.randrange(100, 900), (1, rng.randrange(0, 2))))
        else:
            for t in _times(rng, k, rng.randint(1, 3)):
                ev.append(rng.choice([_flow(rng, t, rng.randrange(0, 300)), _auth(rng, t, True),
                                      _http(rng, t, 'other', 500, rng.randrange(0, 300), None)]))
    elif kind == 'sparse':
        if k % 2 == 0:
            for t in _times(rng, k, 1):
                ev.append(_auth(rng, t, True))
    else:
        raise ValueError(kind)
    # same-instant duplicates are impossible (distinct times); keep the received order
    return sources, ev


def last_window(rng, n):
    """The window shared by A and B, as offsets from the window end; returned for window index n."""
    read_bytes = rng.choice([40, 100, 700, 3000])        # size groups 1, 2, 3, 4
    read_gap_ns = rng.randrange(3, 45) * MS + 250_000     # distance of the read to the window end
    flow_gap_ns = read_gap_ns + rng.randrange(20, 120) * MS
    occ_read = rng.randrange(0, 2 * MS)
    occ_flow = rng.randrange(0, 2 * MS)
    ref = [7, rng.randrange(0, 3)]
    return dict(read_bytes=read_bytes, read_gap_ns=read_gap_ns, flow_gap_ns=flow_gap_ns, occ_read=occ_read,
                occ_flow=occ_flow, ref=ref)


def materialise_last(spec, n):
    end = n * CUT
    t_flow, t_read = end - spec['flow_gap_ns'], end - spec['read_gap_ns']
    assert (n - 1) * CUT <= t_flow < t_read < end
    return dict(sources=dict(http=True, flow=True, auth=True), events=[
        dict(source='flow', received_ns=t_flow, occurred_ns=t_flow - spec['occ_flow'], bytes=160),
        dict(source='http', received_ns=t_read, occurred_ns=t_read - spec['occ_read'], method='GET', status=200,
             bytes=spec['read_bytes'], ref=list(spec['ref']))])


def history(kind, length, rng, spec, outage_at=None):
    """`length` prefix windows of one composition and the shared last window (index length + 1)."""
    wins = []
    for k in range(1, length + 1):
        s, ev = prefix_window(kind, rng, k, outage_at)
        wins.append(dict(sources=s, events=ev))
    wins.append(materialise_last(spec, length + 1))
    return wins


CASES = (  # (kind A, prefix length A, kind B, prefix length B)
    ('quiet', 5, 'denied', 7),
    ('writes', 6, 'scan', 4),
    ('outage', 6, 'quiet', 6),     # A loses flow in the window right before the last one
    ('scan', 8, 'sparse', 5),
    ('denied', 4, 'writes', 9),
    ('sparse', 7, 'outage', 3),    # B loses flow in window 3 (= its last prefix window)
)


def make_case(seed, idx):
    rng = random.Random('iso64/%d/%d' % (seed, idx))
    ka, la, kb, lb = CASES[idx % len(CASES)]
    spec = last_window(rng, None)
    a = history(ka, la, rng, spec, outage_at=la if ka == 'outage' else None)
    b = history(kb, lb, rng, spec, outage_at=lb if kb == 'outage' else None)
    keys = set()
    while len(keys) < 3:
        keys.add(pseudonym(rng))
    session, key_a, key_b = sorted(keys)
    return dict(case=idx, seed=seed, session=session, key_a=key_a, key_b=key_b,
                composition=dict(a=ka, b=kb), hist=dict(a=a, b=b), last=spec)


def variant_tasks(case, variant):
    """[(key, history name)] of the two tasks of a variant (pseudonyms only, history by name)."""
    if variant == 'V1':
        return [(case['key_a'], 'a'), (case['key_b'], 'b')]
    if variant == 'V2':
        return [(case['key_a'], 'b'), (case['key_b'], 'a')]
    if variant == 'V3':
        return [(case['key_a'], 'a'), (case['key_b'], 'a')]
    raise ValueError(variant)


# ---------------------------------------------------------------- requests of the two estimators

def rows92(session, key, hist):
    """live92 lines of one task: window k = 1..n. The anonymous ref is not part of the live92 interface."""
    out = []
    for k, w in enumerate(hist, 1):
        ev = [{f: v for f, v in e.items() if f != 'ref'} for e in w['events']]
        out.append(dict(session=session, task=key, window=k, sources=dict(w['sources']), events=ev))
    return out


def tick_of(received_s):
    """live96 tick of a stamp with the comparisons of live96.validate: tick 4 = [0, 4*.05), tick t = [(t-1)*.05, t*.05)."""
    t = 4
    while not received_s < t * .05:
        t += 1
    if t > 4:
        assert (t - 1) * .05 <= received_s < t * .05
    return t


def rows96(session, key, hist):
    """live96 lines of one task: ticks 4 .. 4n, final on the last tick; events in seconds; ref -> local_ref."""
    n = len(hist)
    per_tick = {t: [] for t in range(4, 4 * n + 1)}
    status = {}
    for k, w in enumerate(hist, 1):
        ticks = [4] if k == 1 else list(range(4 * k - 3, 4 * k + 1))
        for t in ticks:
            status[t] = dict(w['sources'])
        for e in w['events']:
            d = dict(source=e['source'], received_s=e['received_ns'] / 1e9, occurred_s=e['occurred_ns'] / 1e9)
            for f in ('method', 'status', 'bytes', 'success'):
                if f in e:
                    d[f] = e[f]
            if 'ref' in e:
                d['local_ref'] = list(e['ref'])
            t = tick_of(d['received_s'])
            assert t in ticks, (k, t, ticks)
            per_tick[t].append(d)
    return [dict(session=session, task=key, tick=t, events=per_tick[t], sources=status[t], final=t == 4 * n)
            for t in range(4, 4 * n + 1)]


def unit_end_ns(estimator, unit):
    return unit * CUT if estimator == 'live92' else unit * STEP


def orders(lengths, kind, estimator='live92', seed=0):
    """Arrival order of the units of two tasks: a list of task indices (0 or 1), each task's own units in order."""
    na, nb = lengths
    if kind in ('alt_ab', 'alt_ba'):
        first = 0 if kind == 'alt_ab' else 1
        out = []
        for i in range(max(na, nb)):
            for side in (first, 1 - first):
                if i < (na, nb)[side]:
                    out.append(side)
        return out
    if kind == 'swing':
        # the pattern of interleave96.py (91126bb9): unit i of both tasks, A first for even i, B first for odd i
        out = []
        for i in range(max(na, nb)):
            for side in ((0, 1) if i % 2 == 0 else (1, 0)):
                if i < (na, nb)[side]:
                    out.append(side)
        return out
    if kind == 'block_ab':
        return [0] * na + [1] * nb
    if kind == 'block_ba':
        return [1] * nb + [0] * na
    if kind == 'time_end':
        # unit u of a task is due at origin + end(u); the last units are 15 ms apart (A first)
        first_unit = 1 if estimator == 'live92' else 4
        units = [list(range(first_unit, first_unit + n)) for n in (na, nb)]
        ends = [unit_end_ns(estimator, u[-1]) for u in units]
        origin = [0, ends[0] - ends[1] + 15 * MS]
        shift = min(origin)
        origin = [o - shift for o in origin]
        due = sorted((origin[s] + unit_end_ns(estimator, u), s) for s in (0, 1) for u in units[s])
        return [s for _, s in due]
    if kind.startswith('rnd'):
        rng = random.Random('iso64-order/%s/%s/%d/%d/%d' % (kind, estimator, seed, na, nb))
        out = [0] * na + [1] * nb
        rng.shuffle(out)
        return out
    raise ValueError(kind)


def interleave(rows_a, rows_b, order):
    it = (iter(rows_a), iter(rows_b))
    out = [next(it[s]) for s in order]
    assert all(next(i, None) is None for i in it) and len(out) == len(rows_a) + len(rows_b)
    return out


def plan(seed=64, n_cases=len(CASES)):
    return dict(version='iso64-plan/1', seed=seed, cases=[make_case(seed, i) for i in range(n_cases)])


if __name__ == '__main__':
    import sys
    p = plan(int(sys.argv[1]) if len(sys.argv) > 1 else 64)
    sys.stdout.write(json.dumps(p, sort_keys=True, indent=1) + '\n')
