"""Passive two-line differential tests for the 326T and 327 history refinements.

Run python -I -B stress327.py from the analysis directory after building local327.
--self-check exercises the harness with two independent reference instances only.
No service, network, labels, archived incidents or measurement runs are used.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LAB = REPO / 'experiments' / 'article2-attack-state-lab-v02'
BUILD = REPO / '.venv' / 'local327'
sys.path[:0] = [str(BUILD), str(LAB)]
from phase_request_arrival import Call, Result, Seen
from phase_request_continuation import Continuation
from phase_request_ingress import Grant, Ingress
from phase_request_intake_selected import Selected
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP, DEPTH

KINDS = dict(D=1, C=2, O=3, T=3, L=3, H=4, J=4, R=5, X=6)
STEPS = (0, 1, 2, 1_000_000, GAP-1, GAP, GAP+1)
MASKS = (1, 2, 4, 8, 16, 32, 25, 63)
SEED = 327_326


class Step(NamedTuple):
    op: str
    lane: int = 0
    delta: int = 1_000_000
    site: int = 0
    code: int = 200
    unknown: bool = False
    erased: bool = False
    notify: bool = False
    drop: bool = False
    merge: bool = False
    mask: int = 2


class Controlled:
    """Supply only an independently chosen pre-response phase set to Ingress.

    Keep closure and proof traffic observable for a separate state comparison.
    The opaque proof is meaningful only on the newly issued binding.
    """
    broken = False

    def __init__(self):
        self.mask = None
        self.last = None
        self.operations = 0

    def continuation(self, at, q, receipts, **context):
        self.last = ('observe', at, q, receipts, context)
        self.operations += 1
        return Continuation(*(self.mask,)*5)

    def close(self, result, witness=None, **context):
        self.last = ('close', result, witness, context)
        self.operations += 1
        if witness is True:
            return (result.token, result.after)
        return None


def targeted():
    # Closed, repeatable prefixes with known postconditions. A complete
    # initial mask is deliberately included before informative follow-ups.
    for mask in range(1, 64):
        for prefix in ('O', 'OC', 'OCC', 'OHJ', 'OHJC', 'OT', 'TCO', 'DDO', 'OHDJ'):
            yield 'mask', [Step(c, mask=63) for c in prefix] + [
                Step('C', mask=mask), Step('H', mask=mask), Step('J', mask=mask),
                Step('R', mask=mask), Step('C', mask=2)]
    for gap in STEPS:
        for lost in ('none', 'receipt', 'status', 'kind', 'subtype', 'notice'):
            for op in 'DOCHJRX':
                yield 'boundary', [
                    Step('O'), Step('O', 1), Step('H'), Step('J', merge=lost == 'subtype'),
                    Step('C', 1), Step(op, drop=lost == 'receipt', erased=lost == 'status',
                                       unknown=lost == 'kind', notify=lost == 'notice'),
                    Step('C', delta=gap), Step('C', 1, delta=0), Step('C', mask=25),
                    Step('C', 1, mask=8), Step('C', mask=2)]
    for depth in (DEPTH-1, DEPTH, DEPTH+1, 2*DEPTH):
        for site in (0, 1):
            # The first refusal may age out, or occur on a different service.
            yield 'depth', ([Step('X', code=401, site=site)] +
                            [Step('D') for _ in range(depth-2)] +
                            [Step('C', code=401), Step('O'), Step('C', mask=25),
                             Step('C', mask=25), Step('O'), Step('C', mask=4)])
    for lane in (0, 1):
        for hidden in (True, False):
            yield 'fallback', [Step('O'), Step('O', 1), Step('L', lane, unknown=hidden),
                               Step('C', lane), Step('C', 1-lane), Step('O', 1-lane),
                               Step('H', 1-lane, mask=17), Step('C', lane, mask=8)]
    for site in (0, 1):
        for deny in ('C', 'X', 'CX', 'XC', 'TC', 'TX', 'CXT'):
            yield 'refusal', ([Step(c, site=site, code=401) for c in deny] +
                              [Step('O'), Step('C', mask=25), Step('C', mask=25),
                               Step('C', mask=2, site=1), Step('C', mask=2)])
    for site in (0, 1):
        yield 'collision', [Step('O'), Step('C', delta=0), Step('O', 1, delta=0),
                            Step('C', 1, delta=0), Step('C'), Step('C', 1), Step('C'),
                            Step('O', notify=True, site=site), Step('C', site=site),
                            Step('C', 1), Step('C', site=site)]


def randomized():
    rng = Random(SEED)
    for run in range(128):
        jobs = []
        for j in range(128):
            lane = rng.randrange(2)
            op = rng.choice('OOTTDDCCCCHJRX')
            if j == 112 and run % 8 == 0:
                op = 'L'
            gap = rng.choice(STEPS) if rng.random() < .22 else rng.randrange(5, 65_000_000)
            burst = run % 4 == 0 and j % 32 in range(7, 13)
            hidden = burst or rng.random() < .09
            outcome = rng.choice((200, 200, 200, 200, 401, 403, 404, 409))
            jobs.append(Step(op, lane, gap, int(rng.random() < .13), outcome,
                             hidden, burst or rng.random() < .12,
                             gap > 1 and j > 0 and rng.random() < .027,
                             run % 13 == 0 or rng.random() < .1, rng.random() < .15,
                             rng.choice(MASKS) if j%2 else rng.randint(1,63)))
        yield 'random', jobs


def inputs(jobs):
    keys = ['left', 'right']
    queue = []
    at = 0
    change = None
    for pos, job in enumerate(jobs):
        at += job.delta
        notice = None
        # R08B accepts one configuration notice per observation epoch.
        # Propagate the same change on all later rows without a second reset.
        if job.notify and change is None:
            notice = (at-1, at-1)
            change = Change(job.site, *notice)
        token = 'request'+str(pos)
        before = keys[job.lane]
        method = 'POST' if job.op in 'OTLHJ' else 'GET'
        kind = 0 if job.unknown else KINDS[job.op]
        arg = job.op if kind == 4 and not job.merge else None
        request = Call(token, before, method, job.site, kind)
        batch = tuple(msg for msg in queue if msg.received < at)
        queue = [msg for msg in queue if msg.received >= at]
        receipts = tuple(Seen(x.token, x.after, x.received) for x in batch)
        yield (at, request, receipts, notice, change, batch), arg, job.mask
        # Construct this request's completion after yielding its intake.
        after = 'issued'+str(pos) if job.op == 'O' else before
        keys[job.lane] = after
        if job.op in 'OTL':
            grant = Grant(token, before, job.site, after, job.op == 'O')
            closing = dict(authorizations=() if job.op == 'L' else (grant,))
            good = job.op == 'O'
        else:
            good = job.code == 200
            value = Result(token, after, None if job.erased else job.code, job.op in 'JR')
            size = {'J':47, 'H':50, 'R':1212, 'C':73}.get(job.op, 32) if good else 24
            closing = dict(ordinary=(value, None, size))
        if not job.drop:
            queue.append(Note(token, before, after, at, at, good))
        yield closing


def same_ingress(a, b):
    # Compare everything observable from the trusted dispatcher on both sides.
    names = ('live', 'blocked', 'seen', 'tickets', 'broken', 'damaged', 'pending')
    return (a.model.operations == b.model.operations and a.model.last == b.model.last
            and all(getattr(a, k) == getattr(b, k) for k in names))


def replay(impl, table, jobs, number, meters, trace):
    backends = (Ingress(Controlled()), Ingress(Controlled()))
    left = Selected(backends[0], table)
    right = impl(backends[1], table)
    previous = -1
    stream = inputs(jobs)
    for pos, (event, arg, mask) in enumerate(stream):
        at, call, receipts = event[:3]
        if at < previous or (at == previous and (receipts or event[3] is not None)):
            raise ValueError('bad generated timestamp')
        where = f'trace {number} step {pos}'
        for ingress in backends:
            ingress.model.mask = mask
        x = left.issue(event, subtype=arg)
        y = right.issue(event, subtype=arg)
        if x != y or left.disabled != right.disabled or not same_ingress(*backends):
            raise ValueError(f'{where} issue {x} != {y}, disabled {left.disabled}/{right.disabled}')
        if not (1 <= x <= 63):
            raise ValueError('illegal phase mask')
        trace.update(bytes([mask, x, int(left.disabled)]))
        meters.update(requests=1, refined=int(x != mask), narrowed=int(bool(mask & ~x)),
                      widened=int(bool(x & ~mask)), batch=int(len(receipts)>1),
                      tied=int(at == previous), hidden=int(call.kind == 0),
                      changed=int(event[3] is not None), disabled=int(left.disabled))
        previous = at
        closing = next(stream)
        a = left.finish(call.token, **closing)
        b = right.finish(call.token, **closing)
        if a != b or left.disabled != right.disabled or not same_ingress(*backends):
            raise ValueError(f'{where} finish {a} != {b}, disabled {left.disabled}/{right.disabled}')
        if left.disabled != bool(backends[0].damaged):
            raise ValueError(f'{where} unexpected reference disable')
        trace.update(bytes([int(a), int(left.disabled)]))
        meters.update(receipt_drop=int(jobs[pos].drop), refused=int(jobs[pos].op == 'T'),
                      linked=int(jobs[pos].op == 'O'), auth_lost=int(jobs[pos].op == 'L'))


def run(self_check):
    if self_check:
        impl = Selected
    else:
        import phase_request_intake_fused as fused
        if Path(fused.__file__).resolve().parent != BUILD.resolve():
            raise ValueError('unexpected build')
        impl = fused.Fused
    trained = json.loads((HERE/'model299.json').read_bytes())['tables']['kind']
    totals, count = Counter(), Counter()
    trace = sha256()
    for number, (name, jobs) in enumerate((*targeted(), *randomized())):
        count[name] += 1
        replay(impl, trained, jobs, number, totals, trace)
    if not all(totals.values()):
        raise ValueError('a required scenario was not exercised')
    print(json.dumps(dict(self_check=self_check, seed=SEED, streams=count,
                          totals=totals, trace=trace.hexdigest()), sort_keys=True))


if __name__ == '__main__':
    if sys.argv[1:] not in ([], ['--self-check']):
        raise SystemExit('python -I -B stress327.py [--self-check]')
    run(len(sys.argv) > 1)
