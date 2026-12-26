"""Evaluate the exploratory gap policy on the same traces with shifted masks."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import offset178 as offset
from offset178 import HERE, NAMES, c, check, digest, save, fill
from score178 import forecasts, chronology, reference, matching, paired, account, assess

PIN = 'c03132a1d87fd64887f0dbc19aa959384ab0cd0112eb71187283c0c2b6cb620c'


def positions():
    check(digest(HERE/'offset178.json') == PIN)
    doc = c.read('offset178')
    check(doc['source'] == offset.SHIFT and doc['pins'] == offset.pins()
          and tuple(doc['names']) == NAMES and len(doc['entries']) == 720)
    return doc['entries']


def fixed(folder, root):
    doc = forecasts()
    totals, pairs = (defaultdict(lambda: defaultdict(Counter)) for _ in range(2))
    changes = defaultdict(Counter)
    for part in ('r08b', 'test', 'r06'):
        data = c.model.b.m.source(root) if part == 'r08b' else c.model.partition(folder, part)
        for i, rec in enumerate(data):
            no, entries = doc['entries'].pop(f'{part}/{i}')
            if part == 'r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs, False))
            else:
                _, labels, unknown = c.model.b.conditional(rec)
                check(no == unknown)
            for mode in c.MODES:
                key = f'{part}/{mode}'
                _, _, old, _, active, _ = c.recover(entries[mode][1:], 6)
                seq = tuple(map(fill, old, active))
                if part == 'r08b':
                    paired(pairs[key], matched, labels, seq)
                tally(totals[key], changes[key], labels, old, seq)
    check(not doc['entries'])
    for tasks in doc['external'].values():
        for task in tasks:
            for n, *trace in task.values():
                _, _, old, _, active, _ = c.recover(trace, 6)
                check(tuple(map(fill, old, active)) == old)
    return dict(scores=totals, pairs=pairs, changes=changes, controls_unchanged=True)


def tally(cells, runs, labels, old, values):
    gains = errors = 0
    for q, before, predicted in zip(labels, old, values, strict=True):
        account(cells, predicted, q, before)
        gains += predicted == (1 << q) and predicted != before
        errors += bool(before & (1 << q)) and not predicted & (1 << q)
    runs.update(n=1, improved=int(gains > 0), harmed=int(errors > 0),
                both=int(gains > 0 and errors == 0))


def score(folder, root):
    chronology.provenance(root)
    entries = positions()
    scores, pairs = (defaultdict(lambda: defaultdict(Counter)) for _ in range(2))
    changes = defaultdict(Counter)
    for i, rec in enumerate(c.model.b.m.source(root)):
        refs = reference(rec)
        labels = [r[3] for r in refs]
        matches = list(matching(refs, False))
        for width in offset.prior.WIDTHS:
            counts = Counter()
            for j in range(10*width):
                tag = f'{width}/{j}'
                counts.update(offset.prior.hidden(len(labels), width, j))
                cols = dict(zip(NAMES, c.recover(entries.pop(f'{i}/{tag}'), len(NAMES)), strict=True))
                check(tuple(map(fill, cols['repeat'], cols['active'])) == cols['fill'])
                for variant in ('repeat', 'active', 'fill'):
                    key = f'{tag}/{variant}'
                    tally(scores[key], changes[key], labels, cols['repeat'], cols[variant])
                    paired(pairs[key], matches, labels, cols[variant])
            check(len(counts) == len(labels) and set(counts.values()) == {width})
    check(not entries)
    criteria = {key: assess(cells) for key, cells in scores.items()}
    return dict(seal=PIN, fixed=fixed(folder, root), scores=scores, pairs=pairs, changes=changes,
                checks=criteria, receipt_times=None, corporate_validation=None)


if __name__ == '__main__':
    save('offsetscore178', score(*map(Path, sys.argv[1:3])), sys.argv[3:])
