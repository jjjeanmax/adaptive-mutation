"""Passive paired replay. A separately attested object is assumed only at closure."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys

import score181 as s
from score181 import c, check, HERE, digest
from paceoffset173 import hidden
from phase_request_frontier import Observer, decide
from phase_request_resilient import recent

SCORE = '3b7d87ab216f344c659ca26638d963eaa30199349341d8fdc16c0289517fb320'


def prepare(groups, clean):
    """Two possible outputs per position. No branch reads a current completion."""
    obs = Observer(*c.setup())
    hints = []
    for t, batch in groups:
        for p, item, _ in batch:
            q = item.query
            bit = q.resource in recent(obs.model.windows.get(q.before, ()), item.service)
            partial = decide(obs.tables.get(q.before), t, q.method, item.service, repeated=bit)
            check(p == len(hints) and partial in (63, clean[p]))
            hints.append(partial)
        # Reconstruct the full state only AFTER partial answers have been fixed.
        full = obs.begin(t, tuple(item for _, item, _ in batch), complete=True)
        check(obs.model.valid and all(v[4] == clean[p] for v, (p, _, _) in zip(full, batch, strict=True)))
        check(obs.finish(tuple(link for _, _, link in batch)))
    check(len(hints) == len(clean))
    return hints


def measure(cells, matches, refs, masks, old, lost):
    for p, (r, v, u) in enumerate(zip(refs, masks, old, strict=True)):
        q, prior, edge = r[3:6]
        bit = 1 << q
        fail = not (v & bit)
        cells[f'q{q}'].update(n=1, correct=int(v == bit), excluded=int(fail),
            hidden=int(p in lost), wrong_at_change=int(fail and edge and q != prior),
            previous=int(fail and edge and q != prior and v == 1 << prior),
            new=int(fail and bool(u & bit)), rescued=int(not fail and not (u & bit)),
            false_quiet=int(q != 0 and v == 1), gain=int(v == bit and u != bit),
            loss=int(v != bit and u == bit))
    for q, x, y in matches:
        check(refs[x][3] == 0 and refs[y][3] == q)
        cells['pairs'].update(n=1, correct=int(masks[x] == 1 and masks[y] == 1 << q))


def passed(cell):
    return 5*cell['correct'] >= 4*cell['n'] and 20*cell['excluded'] <= cell['n']


def audit(root):
    check(digest(HERE/'score181.json') == SCORE)
    s.chronology.provenance(root)
    doc, prev = s.forecasts(), c.read('score181')
    check(prev['seal'] == s.PIN)
    profiles = defaultdict(lambda: defaultdict(Counter))
    issued = {}
    changed = defaultdict(set)
    for i, rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        no, entries = doc['entries'][f'r08b/{i}']
        check(no == 0)
        clean = c.recover(entries['clean'][1:], len(s.NAMES))[4]
        hints = prepare(groups, clean)
        cases = {}
        for case in c.MODES:
            lost = {p for p, b in enumerate(c.r.losses(len(clean), case, i)) if b}
            check(len(lost) == entries[case][0])
            cases['r08b/'+case] = entries[case][1:], lost
        for w in (1, 5):
            seen = Counter()
            for j in range(10*w):
                lost = hidden(len(clean), w, j)
                cases[f'{w}/{j}'] = doc['offsets'].pop(f'{i}/{w}/{j}'), lost
                seen.update(lost)
            check(len(seen) == len(clean) and set(seen.values()) == {w})
        refs = s.reference(rec)
        matches = list(s.matching(refs, False))
        for tag, (trace, lost) in cases.items():
            baseline = c.recover(trace, len(s.NAMES))[4]
            restored = bytes(hints[p] if p in lost else v for p, v in enumerate(clean))
            issued[f'{tag}/{i}'] = sha256(restored).hexdigest()
            for method, masks in [('current', baseline), ('restored', restored)]:
                measure(profiles[tag+'/'+method], matches, refs, masks, baseline, lost)
            for p, (r, u, v) in enumerate(zip(refs, baseline, restored, strict=True)):
                q = r[3]
                if not v & (1 << q) and u & (1 << q):
                    changed[tag.split('/')[0]+f'/q{q}'].add((i, p))
    check(not doc['offsets'] and len(issued) == 12*63 and len(profiles) == 126)
    for key, cells in profiles.items():
        check(sum(cells[f'q{q}']['n'] for q in range(6)) == 6088 and cells['pairs']['n'] == 328)
        if key.endswith('/current'):
            name = key.rsplit('/', 1)[0]+'/projected'
            for q in range(6):
                a, b = cells[f'q{q}'], prev['scores'][name][f'q{q}']
                check((a['correct'], a['excluded'], a['n']) == (b['right'], b['excluded'], b['total']))
            check(cells['pairs']['correct'] == prev['pairs'][name]['all']['right'])
        cells['passes'] = [passed(cells[f'q{q}']) for q in range(6)]
    return dict(pins=dict(score=SCORE, seal=s.PIN, audit=digest(Path(__file__))),
                by_case=profiles, restored_hashes=issued,
                positions_new_exclusion={k:len(v) for k,v in changed.items()},
                delivery=None, corporate_validation=None)


if __name__ == '__main__':
    s.save('shift182', audit(Path(sys.argv[1])), sys.argv[2:])
