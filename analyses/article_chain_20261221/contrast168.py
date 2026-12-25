"""Offline collisions among complete intake histories. No action or learning.

Only the 'serial' views break ties by archive row number. They are diagnostic
counterexamples for projections, not features of an online receiver.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
from typing import NamedTuple

import capture167 as cap
from score167 import PIN, HERE, check, digest, read, save, chronology, reference
from phase_request_continuity import Recent, Record


class Event(NamedTuple):
    tick: int
    method: str
    service: int
    resource: int
    rotated: bool = False


def extend(names, rows):
    """First occurrence indices capture exact equality under arbitrary renaming."""
    hosts, objects = (dict(m) for m in names)
    code = tuple((e.method, hosts.setdefault(e.service, len(hosts)),
                  objects.setdefault((e.service, e.resource), len(objects)), e.rotated)
                 for e in rows)
    return code, (frozenset(hosts.items()), frozenset(objects.items()))


EMPTY = frozenset(), frozenset()


class History(NamedTuple):
    serial: tuple = ()
    groups: tuple = ()
    maps: frozenset = frozenset([EMPTY])
    stamps: tuple = ()
    recent: frozenset = frozenset([Recent()])

    def append(self, tick, steps):
        """Close a connected component of a timestamp group after all intakes.

        A step is one input key. A rotation must be last on that key.
        Equal-time rows without a rotation admit both permutations.
        """
        check(not self.stamps or self.stamps[-1] < tick)
        orders = [()]
        for step in steps:
            check(1 <= len(step) <= 2 and sum(e.rotated for e in step) <= 1)
            if any(e.rotated for e in step):
                choices = [tuple(sorted(step, key=lambda e:e.rotated))]
            else:
                choices = {step, step[::-1]}
            orders = [p + s for p in orders for s in choices]
        check(orders and orders[0])
        # Drop a larger prefix permanently. For tied minima keep every
        # naming that may still distinguish later repeated objects.
        ways = [extend(m, order) for m in self.maps for order in orders]
        code = min(x for x, _ in ways)
        names = frozenset(m for x,m in ways if x == code)
        ages = set()
        for state in self.recent:
            for order in orders:
                s = state
                for e in order:
                    s = s.append(Record(e, tick, 0, False))
                ages.add(s)
        return History(self.serial + sum(steps, ()), self.groups + (code,), names,
                       self.stamps + (tick,), frozenset(ages))

    def views(self, event):
        check(not self.stamps or self.stamps[-1] < event.tick)
        rows = self.serial + (event,)
        code, _ = extend(EMPTY, rows)
        views = {'serial':code, 'methods':tuple(x[0] for x in code)}
        for depth in (1, 2, 3):
            start, n = len(rows)-1, depth
            while start and (n > 1 or rows[start].method == rows[start-1].method):
                n -= int(rows[start].method != rows[start-1].method)
                start -= 1
            # Keys count method runs, even when fewer are available.
            views[f'last{depth}'] = extend(EMPTY, rows[start:])[0]
        now = min(extend(m, (event,))[0] for m in self.maps)
        grouped = self.groups, now
        age = max(s.age(event.tick, event.method) for s in self.recent)
        views.update(grouped=grouped, age=(grouped,age),
                     offsets=(grouped,tuple(event.tick-t for t in self.stamps)))
        return views


def observe(groups):
    """No other row from this open group is used in the current history."""
    paths, closed, seen = {}, set(), set()
    last = -1
    for t, group in groups:
        check(t > last and group)
        last = t
        for j,c,_ in group:
            q = c.query
            check(q.request not in seen and q.before not in closed)
            seen.add(q.request)
            h = paths.get(q.before, History())
            yield j, h.views(Event(t, q.method, c.service, q.resource))
        by_key, targets = defaultdict(list), set()
        for _,c,l in group:
            q = c.query
            check(q.request == l.request)
            if q.before != l.after:
                check(l.after not in targets and l.after not in closed and l.after not in paths)
                targets.add(l.after)
            by_key[q.before].append((Event(t, q.method, c.service, q.resource,
                                           q.before != l.after), l.after))
        done = set()
        for key in by_key.keys() - targets:
            h, steps = paths.pop(key, History()), []
            while key in by_key:
                check(key not in done)
                done.add(key)
                batch = by_key[key]
                steps.append(tuple(e for e,_ in batch))
                target = next((k for e,k in batch if e.rotated),key)
                if target == key:
                    break
                closed.add(key)
                key = target
            paths[key] = h.append(t, tuple(steps))
        check(done == by_key.keys())


def count(cells):
    """Best possible in-sample hits for a fixed deterministic point mapping."""
    values = list(cells.values())
    counts = Counter(q for cell in values for _,q in cell)
    hits = 0
    mixed = same = across = 0
    for cell in values:
        freq = Counter(q for _,q in cell)
        hits += max(freq.values())
        mixed += len(freq) > 1
        same += len(cell) == 1
        across += len({i for i,_ in cell}) > 1
    return dict(n=counts.total(), counts=[counts[q] for q in range(6)], cells=len(values),
                unique=same, shared_runs=across, mixed=mixed, ceiling=hits)


def collisions(grouped):
    rows = []
    for (prior, _), cell in grouped.items():
        counts = Counter(q for _, q in cell)
        if len(counts) > 1:
            rows.append(dict(length=1+sum(map(len, prior)),
                             counts=[counts[q] for q in range(6)]))
    return sorted(rows, key=lambda x:(x['length'], x['counts']))


def run(root):
    check(digest(HERE/'sealed167.json') == PIN)
    doc = read('sealed167')
    check(doc['pins'] == cap.pins() and tuple(doc['names']) == cap.NAMES)
    chronology.provenance(root)
    classes, witness, outputs = defaultdict(lambda:defaultdict(list)), [], {}
    for i,run in enumerate(cap.model.b.m.source(root)):
        groups = cap.r.batches(cap.model.b.m.incoming(run))
        observations = dict(observe(groups))
        check(observations.keys() == set(range(sum(len(g) for _,g in groups))))
        n,*trace = doc['entries'][f'r08b/{i}'][1]['clean']
        stable = cap.recover(trace,3)[2]
        check(n == 0 and len(observations)==len(stable))
        refs = reference(run)
        order = chronology.ordering(run)
        for j,(row,tag,mask) in enumerate(zip(refs,order,stable,strict=True)):
            views = observations[j]
            check(outputs.setdefault(views['grouped'], mask) == mask)
            labels = {'primary': row[3], 'ordered':row[4] if tag=='before' else row[3]}
            if (i,j) in ((4,259),(5,256)):
                witness.append((views,dict(run=i, index=j, length=len(views['serial']),
                               ties=sum(len(g)-1 for g in views['grouped'][0]),
                               stable=mask, **labels)))
            for name,q in labels.items():
                for kind,key in views.items():
                    classes[f'{name}/all/{kind}'][key].append((i,q))
                    if q in (4,5):
                        classes[f'{name}/q45/{kind}'][key].append((i,q))
    results = {k:count(cells) for k,cells in classes.items()}
    for name in ('primary','ordered'):
        for scope in ('all','q45'):
            r = [results[f'{name}/{scope}/{key}'] for key in ('grouped','age','offsets')]
            check(r[0]['ceiling']<=r[1]['ceiling']<=r[2]['ceiling'])
    check(results['primary/all/grouped']['n']==6088 and i==11)
    (a,x),(b,y) = witness
    same = {key:a[key]==b[key] for key in a}
    check(same['serial'] and not same['grouped'] and x['length']==y['length']==86)
    check(x['primary']==5 and x['ordered']==y['primary']==y['ordered']==4)
    check(x['stable']==y['stable']==16)
    ambiguous = {name:collisions(classes[f'{name}/all/grouped']) for name in ('primary','ordered')}
    return dict(pins={p.name:digest(p) for p in (Path(__file__), HERE/'reference_order146.py',
                HERE/'score138.py', cap.model.LAB/'phase_request_continuity.py')},
                archive=cap.model.b.m.PUBLIC_SHA, seal=PIN, pair=[x,y], equal=same,
                ambiguous=ambiguous, results=results)


if __name__ == '__main__':
    save('contrast168', run(Path(sys.argv[1])), sys.argv[2:])
