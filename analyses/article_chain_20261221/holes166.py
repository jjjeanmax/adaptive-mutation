"""Repeat the 1,885 separate single omissions of gap165 with the streaming observer."""
from collections import Counter, defaultdict
from copy import copy
from pathlib import Path
import sys

from recovery166 import Receiver, ALL, archives, check, digest, feed, read, reference, save, tally, HERE


def fork(observer):
    """Branch at a closed group. The fitted tables and histories are immutable."""
    check(observer.valid and observer.pending is None)
    other = copy(observer)
    for field in ('seen', 'closed', 'histories', 'paths', 'missing'):
        setattr(other, field, getattr(observer, field).copy())
    for field in ('objects', 'hosts'):
        setattr(other, field, {k: v.copy() for k, v in getattr(observer, field).items()})
    return other


def replay(fitted, groups, base):
    intact = Receiver(*fitted)
    for i, (t, g) in enumerate(groups):
        if len(g) > 1:
            for index, lost, _ in g:
                observer = fork(intact)
                name = lost.query.before
                for tick, group in groups[i:]:
                    answers = feed(observer, tick, group, {index})
                    for mask, (j, c, _) in zip(answers, group, strict=True):
                        check(mask & base[j] == base[j])
                        if j == index:
                            check(mask == ALL)
                            yield 'missing', j, mask
                        elif tick == t:
                            check(mask == base[j])
                            yield 'peer', j, mask
                        elif c.query.before == name:
                            yield 'after', j, mask
                    rotations = {c.query.before: link.after for _, c, link in group
                                 if c.query.before != link.after}
                    while name in rotations:
                        name = rotations.pop(name)
        check(feed(intact, t, g, set()) == tuple(base[j] for j, _, _ in g))


def run(root):
    totals = defaultdict(Counter)
    old = read('gap165')['totals']
    for _, record, fitted, groups, base in archives(root):
        results = list(replay(fitted, groups, base))
        ref = reference(record)
        for tag, j, mask in results:
            q = ref[j][3]
            for label in ('all', f'q{q}'):
                c = totals[tag + '/' + label]
                tally(c, mask, q)
                c['intact_right'] += int(base[j] == 1 << q)
                c['intact_excluded'] += int(not base[j] & (1 << q))
                c['intact_match'] += int(base[j] == mask)
    check(old.keys() == totals.keys())
    for name, c in totals.items():
        check(all(old[name][k] == c[k] for k in ('n', 'intact_right', 'intact_excluded')))
    return dict(totals=totals, pins={p.name: digest(p) for p in (
        Path(__file__), HERE / 'gap165.json', HERE / 'recovery166.json')})


if __name__ == '__main__':
    save('holes166', run(Path(sys.argv[1])), sys.argv[2:])
