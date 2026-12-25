"""Paired replay of field loss. Request IDs, server links and group boundaries survive."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import capture161 as model
from capture161t import SEAL
from measure138 import losses, MODES
from prepare135 import HERE, check, digest, read, save
from score138 import matching, reference
from phase_request_history import ALL
from phase_request_recovery import Missing, Receiver


def batches(raw):
    return [(t, tuple((i, c, link) for i, (_, c, link) in g))
            for t, g in groupby(enumerate(model.encoded(raw)), lambda pair: pair[1][0])]


def feed(obs, t, group, lost, reverse=False):
    if reverse:
        group = group[::-1]
    calls = tuple(Missing(c.query.request, c.query.before) if i in lost else c
                  for i, c, _ in group)
    masks = obs.begin(t, calls, complete=True)
    check(obs.finish(tuple(link for _, _, link in group)))
    return masks[::-1] if reverse else masks


def stream(fitted, groups, lost, early=True, reverse=False):
    observer = Receiver(*fitted, early=early)
    return tuple(m for t, g in groups for m in feed(observer, t, g, lost, reverse))


def tally(c, mask, q):
    c['n'] += 1
    c['right'] += int(mask == 1 << q)
    c['excluded'] += int(not mask & (1 << q))
    c['uncertain_with_truth'] += int(mask != 1 << q and bool(mask & (1 << q)))
    c['all'] += int(mask == ALL)


def confirm(fitted, groups, base, lost):
    strict = stream(fitted, groups, lost, False)
    early = stream(fitted, groups, lost)
    check(early == stream(fitted, groups, lost, reverse=True))
    for j, (a, b, c) in enumerate(zip(base, early, strict, strict=True)):
        check(a & b == a and b & c == b)
        if j in lost:
            check(b == ALL)
    if not lost:
        check(early == strict == base)
    return strict, early


def archives(root):
    check(digest(HERE / 'sealed161.json') == SEAL)
    seal = read('sealed161')
    fitted = model.fitted()
    for i, record in enumerate(model.b.m.source(root)):
        raw = model.b.m.incoming(record)
        base = tuple(model.replay(fitted, raw))
        check(base == model.prior.first.recover(seal['entries'][f'r08b/{i}'][1:], 2)[0])
        yield i, record, fitted, batches(raw), base


def run(root):
    totals = defaultdict(Counter)
    for i, record, fitted, groups, base in archives(root):
        results = []
        for mode in MODES:
            lost = {j for j, b in enumerate(losses(len(base), mode, i)) if b}
            strict, early = confirm(fitted, groups, base, lost)
            results.extend([(mode + '/strict', lost, strict), (mode + '/union', lost, early)])
        ref = reference(record)
        check(len(base) == len(ref))
        pairs = tuple(matching(ref, False))
        for mode, lost, masks in results:
            for j, mask in enumerate(masks):
                q = ref[j][3]
                for label in ('all', f'q{q}'):
                    c = totals[mode + '/' + label]
                    tally(c, mask, q)
                    c['missing'] += int(j in lost)
                    c['intact_match'] += int(mask == base[j])
            for q, left, right in pairs:
                check(ref[left][3] == 0 and ref[right][3] == q)
                c = totals[mode + '/pairs']
                c['n'] += 1
                c['right'] += int(masks[left] == 1 and masks[right] == 1 << q)
    check(totals['clean/union/all']['n'] == 6088 and totals['clean/union/pairs']['n'] == 328)
    return dict(seal=SEAL, totals=totals, pins={p.name: digest(p) for p in (
        Path(__file__), HERE / 'measure138.py', model.LAB / 'phase_request_recovery.py')})


if __name__ == '__main__':
    save('recovery166', run(Path(sys.argv[1])), sys.argv[2:])
