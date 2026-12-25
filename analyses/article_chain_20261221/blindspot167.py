"""Bounds on additional singletons for the fixed 161 model and 166 loss schedules."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import sys
from typing import NamedTuple

import recovery166 as r
from phase_request_history import decide
from phase_request_recurrence import Receiver as Complete
from phase_request_recovery import FRESH
from phase_request_series import CAP, advance

PHASES = ('all', *(f'q{i}' for i in range(6)))
STAGES = ('lost', 'intact', 'before', 'after')
MODES = ('single', 'bursts')


def substitutions(groups, lost, method, policy):
    # A separate namespace avoids guessing an actual name of a hidden service.
    fresh = 1 + max((c.service for _, g in groups for j, c, _ in g if j not in lost), default=-1)
    pairs = set()
    for tick, group in groups:
        batch = []
        for j, c, link in group:
            if j in lost:
                if policy == 'unique':
                    host, obj = fresh + j + 1, 0
                elif policy == 'common' or not pairs:
                    host, obj = fresh, 0
                else:
                    host, obj = (min if policy == 'minimum' else max)(pairs)
                c = c._replace(query=c.query._replace(method=method, resource=obj), service=host)
            batch.append((j, c, link))
        yield tick, tuple(batch)
        pairs.update((c.service, c.query.resource) for j, c, _ in batch if j not in lost)


def witnesses(fitted, groups, lost, n):
    # A multi-bit union refutes a guaranteed singleton. A single bit in
    # these eight examples alone cannot establish one.
    masks = [0] * n
    for method, policy in product(('GET', 'POST'), ('unique', 'common', 'minimum', 'maximum')):
        obs = Complete(*fitted)
        for t, g in substitutions(groups, lost, method, policy):
            for (j, _, _), answer in zip(g, r.feed(obs, t, g, set()), strict=True):
                masks[j] |= answer
    r.check(all(masks))
    return masks


class Bound(NamedTuple):
    """Upper bound on distinct services in current and previous GET run."""
    hosts: frozenset = frozenset()
    holes: int = 0
    previous: int | None = None

    def maximum(self):
        return min(CAP, len(self.hosts) + self.holes)

    def append(self, item):
        if item.service is None:
            return Bound(self.hosts, min(CAP, self.holes + 1))
        if item.query.method == 'POST':
            return Bound(previous=self.maximum() if self.previous is None else self.previous)
        hosts = self.hosts | {item.service} if len(self.hosts) < CAP else self.hosts
        return Bound(hosts, self.holes)


EMPTY = frozenset((Bound(),))


def close(paths, group, lost):
    links, targets = defaultdict(list), set()
    for j, c, link in group:
        name = c.query.before
        if j in lost:
            c = c._replace(service=None)
        links[name].append((c, link))
        if name != link.after:
            targets.add(link.after)
    for name in links.keys() - targets:
        prior = paths.pop(name, EMPTY)
        while name in links:
            after, prior = advance(prior, tuple(links[name]))
            if after == name:
                break
            name = after
        paths[name] = prior


def verify_suffixes(model):
    # Check every supported longer-history override in the actual table.
    # A fallback must be supported for every suffix as well.
    r.check(CAP == 4)
    seen = Counter()
    for hosts in (2, 3):
        get = (0, 4, 4, hosts)
        endings = [(((get,), ()), 2)]
        for size in range(1, CAP + 1):
            endings.append((((get, (1, size, 1, 1)), (1,)), 4))
        for (runs, edges), required in endings:
            r.check((runs, edges) in model.base)
            for key, counts in model.base.items():
                rr, ee = key
                if rr[-len(runs):] != runs or (edges and ee[-1:] != edges):
                    continue
                for flag in (True, False):
                    cell = model.detail.get((key, flag), counts)
                    r.check(decide(cell, model.cutoff).phases == required)
                seen[f'q{required.bit_length()-1}'] += 1
    return seen


def certificate(tails, bounds):
    # The uninterrupted suffix proves the lower bound. The upper bound
    # counts all hidden calls as potentially different services since the
    # last intact POST. Both bounds must hold in every admissible order.
    changes = {tail.changes for tail in tails}
    if changes not in ({0}, {1}):
        return 0
    first = changes == {0}
    for path in tails:
        runs = path.history.state.tail
        get = runs[0]
        if get.method != 0 or get.resources != () or len(get.hosts) < 2:
            return 0
        if not first:
            post = runs[1]
            if post.method != 1 or len(post.resources) != 1 or path.history.changes != (1,):
                return 0
    for bound in bounds:
        ceiling = bound.maximum() if first else bound.previous
        if ceiling is None or ceiling > 3:
            return 0
    return 2 if first else 4


def diagnose(fitted, groups, lost):
    paths = {}
    receiver = r.Receiver(*fitted)
    for t, g in groups:
        tags = []
        for j, c, _ in g:
            if j in lost:
                tags.append(('lost', 0))
                continue
            name = c.query.before
            tails = [p.append(c) for p in receiver.paths.get(name, FRESH)]
            changes = min(p.changes for p in tails)
            stage = 'intact' if changes < 0 else 'before' if changes == 0 else 'after'
            tags.append((stage, certificate(tails, (b.append(c) for b in paths.get(name, EMPTY)))))
        masks = r.feed(receiver, t, g, lost)
        for (j, _, _), (stage, cert), mask in zip(g, tags, masks, strict=True):
            yield j, stage, mask, cert
        close(paths, g, lost)


def analyze(fitted, groups, base, mode, i):
    lost = {j for j, b in enumerate(r.losses(len(base), mode, i)) if b}
    witness = witnesses(fitted, groups, lost, len(base))
    result = []
    for j, stage, mask, cert in diagnose(fitted, groups, lost):
        w = witness[j]
        r.check(mask & w == w and mask & base[j] == base[j])
        if cert:
            r.check(w == base[j] == cert)
        if stage in ('before', 'lost'):
            r.check(mask == r.ALL)
        r.check(j == len(result))
        result.append((stage, mask, w, cert))
    r.check(len(result) == len(base))
    return result


def add(c, mask, original, w, cert, q):
    truth = 1 << q
    r.tally(c, mask, q)
    c['intact_right'] += int(original == truth)
    c['intact_excluded'] += int(not original & truth)
    c['intact_match'] += int(original == mask)
    c['witness_multiple'] += int(w.bit_count() > 1)
    c['singleton_upper_right'] += int(w == truth)
    extra = bool(cert) and mask.bit_count() > 1
    c['extra_certified'] += int(extra)
    c['extra_right'] += int(extra and cert == truth)
    c['extra_excluded'] += int(extra and cert != truth)
    c['unresolved'] += int(w.bit_count() == 1 and mask.bit_count() > 1 and not cert)


def run(root):
    count = defaultdict(Counter)
    old = r.read('recovery166')
    for name, value in old['pins'].items():
        folder = r.model.LAB if name.startswith('phase_') else r.HERE
        r.check(r.digest(folder / name) == value)
    supported = None
    for i, record, fitted, groups, base in r.archives(root):
        supported = verify_suffixes(fitted[1])
        rows = {m: analyze(fitted, groups, base, m, i) for m in MODES}
        ref = r.reference(record)
        for mode, answers in rows.items():
            for (stage, mask, w, cert), original, row in zip(answers, base, ref, strict=True):
                q = row[3]
                for label in ('all', f'q{q}'):
                    add(count[f'{mode}/{label}/{stage}'], mask, original, w, cert, q)
    totals = {}
    for mode, phase in product(MODES, PHASES):
        group = f'{mode}/{phase}'
        total = Counter()
        for stage in STAGES:
            total.update(count[group + '/' + stage])
        for k, v in old['totals'][f'{mode}/union/{phase}'].items():
            r.check((count[group + '/lost']['n'] if k == 'missing' else total[k]) == v)
        r.check(total['right'] + total['extra_right'] == total['singleton_upper_right'])
        totals[group] = total
    r.check(supported is not None)
    return dict(by_stage=count, totals=totals, supported_keys=supported,
                pins={p.name: r.digest(p) for p in (Path(__file__), r.HERE / 'recovery166.json')})


if __name__ == '__main__':
    r.save('blindspot167', run(Path(sys.argv[1])), sys.argv[2:])
