"""Passive experiment 345. Save estimates before joining evaluation phases."""
import copy
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import prior344 as p
from prior344 import s, g, r, m, H, check
import phase_request_pregrant as a

ROOT = g.ROOT.parent / 'series345'
OUT = ROOT / 'forecast345.z'
ARMS = ('base', 'point', 'union', 'hybrid', 'site', 'strict', 'prior',
        'two', 'cx', 'cd', 'xd', 'direct', 'lost_bit', 'absent', 'false_start')


def pins():
    seal = json.loads((HERE/'seal344a.json').read_bytes())['sha256']
    check(H(p.OUT.read_bytes()) == seal and ROOT.resolve(strict=True).drive.upper() == 'G:')
    return dict(previous=p.pins(), seal=seal, series={f.name: H(f.read_bytes()) for f in (
        HERE/'PLAN345.md', Path(__file__), HERE/'score345.py', HERE/'score294.py',
        HERE/'seal344a.json', Path(a.__file__), g.LAB/'phase_request_pooled.py',
        HERE/'normal345.py', HERE/'probe345.py')})


def put(ctx, op, status, site=0):
    ctx.finish(op, status, method=g.method(op), site=site)


def repeat(start, table, answer):
    """Clone the first-denial prefix, then supply only identical decisions."""
    trial = copy.copy(start)
    for n in range(1, 21):
        if n > 1:
            put(trial, 'O', 401, trial.first)
        ready = copy.copy(trial)
        put(ready, 'O', 200, trial.first)
        check(ready.snapshot.predict(table) == answer)


class Lane:
    disabled = False

    def __init__(self, model, table, full):
        self.stream = model.stream()
        self.ctx = a.Context(known_start=True)
        self.table = table
        self.full = full
        self.sites = {}
        self.first = self.when = None

    def estimate(self, op, at, site, base):
        self.info = None
        self.answers = (base,) * len(ARMS)
        x = self.ctx.snapshot
        if x is None or op != 'C':
            return
        flags = a.reduce(a.and_, x.states)
        same = x.aligned(x.grant) and self.sites.get(x.grant, 0) == flags
        tie = self.when == at and at is not None
        point = x.predict(self.table, union=False)
        union = x.predict(self.table)
        if self.full:
            check(point == union and len(x.states) == 1)
            if x.denied:
                repeat(self.first, self.table, union)
        ambiguous = frozenset(v ^ b for b in (0, 1, 2, 4) for v in x.states)
        lost = a.Snapshot(ambiguous, x.denied, True, None, None, None, 0)
        truncated = a.Snapshot(a.CLEAR, x.denied, True, None, None, None, 0)
        self.answers = (base, point, union, union if union.bit_count() == 1 else base,
                        union if same else m.ALL, m.ALL if tie else union,
                        x.predict(self.table, 0), 8 if x.consecutive >= 2 else 1,
                        *(x.predict(self.table, b) for b in (3, 5, 6)),
                        8 if x.denied and flags == 7 else 1,
                        lost.predict(self.table), m.ALL, truncated.predict(self.table))
        self.info = (flags, x.denied, x.consecutive, same, tie, self.answers)
        check(len(self.answers) == len(ARMS))

    def observe(self, op, status, method, site, at):
        before = self.ctx.denied
        if not before:
            if op in ('C', 'H', 'J', 'R') and status == 200:
                self.sites.clear()
            if op == 'D' and status == 200:
                self.sites[site] = self.sites.get(site, 0) | 4
            if op in ('C', 'X') and status not in (200, None):
                self.sites[site] = self.sites.get(site, 0) | (1 if op == 'C' else 2)
        self.ctx.finish(op, status, method=method, site=site)
        if not before and self.ctx.denied:
            self.first = copy.copy(self.ctx)
        if self.ctx.snapshot is not None:
            self.when = at

    def issue(self, event, *, subtype):
        self.at, self.q = event[:2]
        self.op = subtype
        base = self.stream.issue(self.q.method, subtype)
        self.estimate(subtype, self.at, self.q.service, base)
        if self.ctx.snapshot is not None:
            self.sites.clear()
        return base

    def finish(self, token, *, authorizations=None, ordinary=None):
        q = self.q
        check(q.token == token and (authorizations is None) != (ordinary is None))
        if ordinary is None:
            proof = r.ingress.reconcile(q, authorizations)
            if proof is None:
                return False
            op, status = 'O', 200 if proof[1] else 401
            self.stream.finish(status, confirmed=m.OPEN)
        else:
            result = ordinary[0]
            check(result.token == token and result.after == q.before)
            op, status = self.op, result.status
            self.stream.finish(status)
        self.observe(op, status, q.method, q.service, self.at)
        return True


def old(row, model, table):
    lane = Lane(model, table, True)
    for j, (op, st) in enumerate(row):
        method = g.method(op)
        base = lane.stream.issue(method, op)
        lane.estimate(op, None, 0, base)
        if lane.info:
            yield (j, *lane.info)
        if lane.ctx.snapshot is not None:
            lane.sites.clear()
        lane.stream.finish(st)
        lane.observe(op, 401 if op == 'O' and st != 200 else st, method, 0, None)


def feed(events, model, table, full):
    reader = r.split.Split(lambda: Lane(model, table, full))
    data = bytearray()
    joined = []
    for j, (event, op) in enumerate(events):
        q = event[1]
        answer = reader.issue(event, subtype=op)
        if reader.pending and reader.pending[0] not in reader.failed:
            lane = reader.pending[0]
            check(lane.answers[0] == answer)
            data.extend(lane.answers[:4])
            if lane.info:
                joined.append((j, *lane.info))
        else:
            check(answer == m.ALL)
            data.extend((m.ALL,)*4)
        grants, rep = next(events)
        done = reader.finish(q.token, authorizations=grants, ordinary=rep)
        check(done or reader.failed or reader.stop_all)
    return bytes(data), joined


def collect():
    pin = pins()
    check(not OUT.exists())
    r.cap.audit.provenance(r.ROOT)
    train = list(g.c.c.training())
    check(len(train) == 672 and sum(map(len, train)) == 167974)
    model = m.Marginal(train[:144], train[144:])
    table, counts = a.fit(train[:144], train[144:])
    normal = []
    for n in range(21):
        c = a.Context(known_start=True)
        for _ in range(n):
            put(c, 'O', 401)
        put(c, 'O', 200)
        normal.append((c.snapshot.predict(table), 8 if c.snapshot.consecutive >= 2 else 1))
    rows = [(name, list(old(((op, st) for op, st, _ in row), model, table)))
            for name, row in s.old()]
    prev = json.loads(zlib.decompress(g.OUT.read_bytes()))
    originals = [bytes.fromhex(t)[1::6] for family, _, pair in prev['older']
                 if family == 'old' for t in pair]
    for (_, selected), col in zip(rows, originals, strict=True):
        check(all(col[j] == answers[0] for j, *_, answers in selected))
    records = []
    for i, rec in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        group = []
        for mi, mode in enumerate(r.cap.MODES):
            raw, selected = feed(g.inputs(rec, i, mode), model, table, mode == 'clean')
            check(raw[::4] == bytes.fromhex(prev['records'][i][mi])[1::4])
            if mode == 'clean':
                rows.append(('r08', selected))
            group.append(raw.hex())
        records.append(group)
    routine = []
    for case, before in zip(g.v.h.b.cases(), prev['routine'], strict=True):
        x, y = [feed(g.routine(*case, flip), model, table, True)[0] for flip in (False, True)]
        check(x == y and x[-20:][::4] == bytes.fromhex(before)[1::4])
        routine.append(x[-20:].hex())
    check(len(records) == 12 and len(rows) == 564 and len(routine) == 450 and pins() == pin)
    doc = dict(records=records, rows=rows, counts=counts, table=table, normal=normal,
               routine=routine, pins=pin)
    with OUT.open('xb') as f:
        f.write(zlib.compress(json.dumps(doc, sort_keys=True, separators=(',', ':')).encode(), 9))
    print(H(OUT.read_bytes()))


if __name__ == '__main__':
    check(sys.argv[1:] == ['--collect-once'])
    collect()
