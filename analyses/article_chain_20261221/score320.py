"""Join reference phases after freezing all branch outputs. Count answers, not events as trials."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score317b as prev
import capture320 as c
from capture320 import ARMS, check, digest, cap

SEAL = '626365d5dcf0e1c4096f705a36e44697e709a33011b6767bf325a725dbf67139'
DEST = HERE/'scores320.json'


def compare(new, before):
    forecast = c.unpack(new)
    for row, prior in zip(forecast, c.prev.unpack(before), strict=True):
        base, once, wide, forced, opened, restricted, combined = row
        check((base, once) == prior[:2])
        check((wide, forced) == (base, base) or (base, wide, forced) == (2, 11, 1))
        check(opened in (base, once) and restricted in (base, opened))
        check(combined == (wide if wide != base else restricted))
    return forecast


def trials(rows, q=0, baseline=None):
    counts = defaultdict(Counter)
    if baseline is None:
        baseline = rows
    for row, initial in zip(rows, baseline, strict=True):
        for name, mask, old in zip(ARMS, row, initial, strict=True):
            t = counts[name]
            prev.tally(t, mask, q, row[0])
            t['different_from_full'] += mask != old
            t['lost_full'] += old == 1<<q and mask != old
            t['new_full'] += old != 1<<q and mask == 1<<q
            t['false_extra'] += bool(old & (1<<q)) and not mask & (1<<q)
            t['false_recovered'] += not old & (1<<q) and bool(mask & (1<<q))
    return counts


def controls(new, old):
    table = {}
    for key, entry in new['controls'].items():
        table[key] = trials(compare(entry, old['controls'][key]))
    check(sum(v['base']['n'] for v in table.values()) == 20270)
    challenge = []
    for (p, d, obs), (p0, d0, prior) in zip(new['challenge'], old['challenge'], strict=True):
        check((p, d) == (p0, d0))
        challenge.extend(compare(obs, prior))
    check(len(challenge) == 800)
    for phase in (0, 3):
        table['challenge_' + str(phase)] = trials(challenge, phase)
    full = c.unpack(new['controls']['opened'])
    check(new['omitted']['0'] == new['controls']['opened'] and len(full) == 2250)
    missing = {loss: trials(c.unpack(entry), baseline=full) for loss, entry in new['omitted'].items()}
    return table, missing


def evaluate(new, old, refs):
    scores = defaultdict(lambda: defaultdict(Counter))
    changes = defaultdict(set)
    passed = defaultdict(lambda: defaultdict(Counter))
    pairs = defaultdict(lambda: defaultdict(Counter))
    failed = []
    for i, (windows, edges, first, views) in enumerate(refs):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            obs = compare(new['archive'].pop(key), old['archive'].pop(key))
            for q, x, y, _ in edges:
                for a, name in enumerate(ARMS):
                    good = obs[x][a] == 1 and obs[y][a] == 1 << q
                    for part in (('all', 'clean') if mode == 'clean' else ('all',)):
                        pairs[part][name].update(n=1, both=int(good), q3=int(q==3),
                            both3=int(good and q==3), positive3=int(good and q==3 and
                            all(windows[j][0]<windows[j][1] for j in (x,y))))
            for view, truth in views.items():
                group = {name: [Counter() for _ in range(6)] for name in ARMS}
                for j, (row, label, win) in enumerate(zip(obs, truth, windows, strict=True)):
                    for name, answer in zip(ARMS, row, strict=True):
                        prev.tally(group[name][label], answer, label, row[0], win[0] < win[1])
                        if answer != row[0]:
                            changes[f'{view}/{name}/{label}'].add((i,j))
                        if i in prev.FULL and j in first:
                            prev.tally(scores[view+'/first_full'][name], answer, label,
                                       row[0], win[0] < win[1])
                for name, six in group.items():
                    for label, t in enumerate(six):
                        scores[view][name].update(t)
                        scores[f'{view}/{label}'][name].update(t)
                        if mode == 'clean':
                            scores[view+'/clean'][name].update(t)
                        if i in prev.FULL:
                            scores[view+'/full'][name].update(t)
                            if not cap.prior.passes([t]):
                                failed.append([view,i,mode,name,label,t['correct'],t['excluded'],t['n']])
                    if i in prev.FULL:
                        passed[view][name][mode] += cap.prior.passes(six)
    check(not new['archive'] and not old['archive'])
    for view in ('primary','ordered'):
        check(scores[view]['base']['n'] == 298312 and scores[view+'/first_full']['base']['n'] == 2352)
    totals = {v: {name:[sum(z==4 for z in counters.values()), sum(counters.values())]
                  for name,counters in arms.items()} for v,arms in passed.items()}
    tab, extra = controls(new, old)
    return dict(archive=scores, passed=totals, pairs=pairs, controls=tab, omitted=extra,
                distinct={k:len(v) for k,v in changes.items()}, failures=failed)


def run(root):
    check(digest(c.DEST) == SEAL and digest(c.prev.DEST) == c.BASE)
    new = json.loads(c.DEST.read_bytes())
    check(new['pins'] == c.pins() and tuple(new['arms']) == ARMS)
    old = json.loads(c.prev.DEST.read_bytes())
    refs = list(prev.old.old.metadata(root))
    outputs = {}
    for start in c.b.START:
        r = evaluate(new['results'][start], old['results'][start], refs)
        outputs[start] = r
        print(start, r['passed'])
    return dict(predictions=SEAL, code=digest(Path(__file__)), scoring=digest(Path(prev.__file__)),
                reference=digest(Path(prev.old.old.__file__)), results=outputs)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
