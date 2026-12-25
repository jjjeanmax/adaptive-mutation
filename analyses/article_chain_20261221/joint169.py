"""Commit first-cut predictions on GUIDE before scoring. Export no per-case data.

Fixed hypothesis: among cases with the same organization, first signature,
148 context, and per-type counts of current and previously seen objects, a
cross-type pair seen together before supports BP more than previously seen
objects that have only occurred separately. No fitting of the new feature.
Primary result: compare all TP x BP in these cells, separate above joint,
stratify by organization. Require higher > lower in both held-out groups and
more organizations improving than worsening. Also count disjoint conflicts.
For exploratory decisions only, resolve an ambiguous 148 answer to BP on
joint, TP on separate. For promotion require both classes to improve with no
increase in exclusions, >=80% correct, <=5% excluded for each, in both sets.
Repeat with history lagged one day and with every tenth history record omitted.
All previous 148 controls, support, ties and reference classes stay frozen.
"""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
from typing import NamedTuple

import context148 as ctx
from context148 import old, base, check, pc, TP, BP, FP, HERE

LOCK = HERE / 'joint169_lock.json'
TYPES = tuple(old.FIELDS)
VIEWS = ('full', 'day', 'tenth')
TOO_FEW, NEW, SEPARATE, JOINT = range(4)


class Link(NamedTuple):
    counts: tuple
    state: int


class Index:
    """One opaque posting per case. Never combine cases with a common clock."""

    def __init__(self, lag=0):
        check(type(lag) is int and lag >= 0, 'bad history lag')
        self.lag = lag
        self.last = None
        self.number = 0
        self.pending = deque()
        self.seen = defaultdict(set)

    def lookup(self, objects):
        present = Counter()
        repeated = Counter()
        postings = defaultdict(list)
        for obj in objects:
            kind, _ = obj
            check(kind in TYPES, 'unexpected entity')
            present[kind] += 1
            if obj in self.seen:
                repeated[kind] += 1
                postings[kind].append(self.seen[obj])
        counts = tuple((present[t], repeated[t]) for t in TYPES)
        if len(present) < 2:
            return Link(counts, TOO_FEW)
        if len(repeated) < 2:
            return Link(counts, NEW)
        visited = set()
        for lists in postings.values():
            if any(not visited.isdisjoint(group) for group in lists):
                return Link(counts, JOINT)
            for group in lists:
                visited.update(group)
        return Link(counts, SEPARATE)

    def observe(self, at, batch, omit=()):
        check(type(at) is int and (self.last is None or self.last < at), 'unordered group')
        check(all(isinstance(x, frozenset) for x in batch), 'deduplicate inputs')
        while self.pending and self.pending[0][0] < at:
            _, objects = self.pending.popleft()
            self.number += 1
            for obj in objects:
                self.seen[obj].add(self.number)
        values = [self.lookup(items) for items in batch]
        for i, items in enumerate(batch):
            if i not in omit and items:
                self.pending.append((at+self.lag, items))
        self.last = at
        return values


def encode(organizations):
    values = {}
    for org, records in organizations.items():
        if base.sample(org) == 'fit':
            continue
        full, day, tenth = Index(), Index(base.DAY), Index()
        seen = 0
        for t, group in groupby(sorted(records), key=lambda r:r[0]):
            rows = list(group)
            objs = [row[2].objects for row in rows]
            omit = {i for i in range(len(rows)) if (seen+i+1) % 10 == 0}
            data = zip(full.observe(t, objs), day.observe(t, objs),
                       tenth.observe(t, objs, omit), strict=True)
            for (_, case, _), links in zip(rows, data, strict=True):
                check(all(s.state <= links[0].state for s in links), 'history cannot grow')
                check((org,case) not in values, 'repeated case')
                values[org,case] = links
            seen += len(rows)
    return values


def select(mask, state):
    check(mask in (1,2,3) and state in range(4), 'bad decision input')
    if mask == pc.BOTH:
        return {SEPARATE:pc.TP_ONLY, JOINT:pc.BP_ONLY}.get(state, mask)
    return mask


def sealed(keys, codes, values, grades):
    check(all(base.sample(k[0]) == 'fit' and label in (TP,BP,FP)
              for k,label in grades.items()), 'held-out grades')
    train = {k:int(label == TP) for k,label in grades.items() if label != FP}
    baseline, models, guards = ctx.forecast(train, keys, codes)
    check(baseline == json.loads(ctx.LOCK.read_bytes()), '148 control drift')
    check(models['base'].keys() == values.keys(), 'incomplete first observations')
    hash_inputs = sha256()
    answers, counts = {}, Counter()
    for k in sorted(values):
        counts[base.sample(k[0])] += 1
        # The base estimate stays fixed across the loss probes. Only the new
        # signal is degraded, to isolate its contribution.
        mask = guards['context'][k]
        pred = tuple(select(mask, v.state) for v in values[k])
        answers[k] = (mask, *pred)
        row = [k, codes[k][0], values[k], answers[k]]
        hash_inputs.update((json.dumps(row, separators=(',',':'))+'\n').encode())
    pin = sha256(Path(__file__).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
    note = dict(control=baseline, method=pin, counts=counts, forecasts=hash_inputs.hexdigest())
    return note, answers, models['context']


def run(path, create=False):
    orgs, labels = ctx.read(path)
    keys, codes = ctx.extract(orgs)
    values = encode(orgs)
    del orgs
    grades = {k:y for k,y in labels.items() if base.sample(k[0]) == 'fit'}
    if create:
        del labels
    note, answers, rates = sealed(keys, codes, values, grades)
    if create:
        with LOCK.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(note, indent=2, sort_keys=True)+'\n')
    check(json.loads(LOCK.read_bytes()) == note, 'forecast mismatch')
    print('Forecasts checked', note['forecasts'], flush=True)
    if not create:
        return keys, codes, values, answers, rates, labels


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'unexpected arguments')
    run(Path(sys.argv[1]), bool(sys.argv[2:]))
