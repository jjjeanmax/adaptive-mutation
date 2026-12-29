"""Audit only. Would free transmission suffice? Keep the full set of frozen cutoffs."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score325t as s
from order325t import PIN, BOOK, SCORES


def audit(root):
    s.check(s.digest(SCORES) == BOOK)
    reference = json.loads(SCORES.read_bytes())['arms']
    pair = s.sealed(PIN)
    _, old = s.base.sealed()
    truth, cuts = s.controls(root)
    previous = s.previous()
    out = {}
    for i, record in enumerate(s.cap.a.ARCH.m.source(root)):
        if i not in s.FULL:
            continue
        direct = [e for e in record['events'] if s.cap.p.direct(e)]
        visible = [j for j, e in enumerate(direct)
                   if (e['method'],e['path'],e['status']) != ('POST','/session',200)]
        common = [s.MAXIMUM] * len(direct)
        for mode in s.MODES:
            key = i, mode
            for j, (r, _, _) in zip(visible, previous.pop(key), strict=True):
                common[j] = min(common[j], *r[:4])
            material = zip(cuts.pop(key), old.pop(key), pair['local'][key], strict=True)
            for j, (limit, r, t) in enumerate(material):
                common[j] = min(common[j], limit, *r[:4], *t[:4])
        for mode in s.MODES:
            for arm in s.ARMS:
                rows = pair[arm].pop((i, mode))
                for j, (r, cap, (q, _, _)) in enumerate(zip(rows, common, truth[i], strict=True)):
                    position = (j+1+i+s.MODES.index(mode)) % 2
                    rank = 'first' if arm == s.ARMS[position] else 'second'
                    eligible = r[11] == r[12] == 1 << q and r[5] < r[6]
                    bound = min(cap, r[9])
                    values = eligible and r[8] < bound, eligible and r[5] < bound
                    for step, ok in zip(('actual','instant'), values, strict=True):
                        group = out.setdefault((arm, step), defaultdict(Counter))
                        group[i, mode, q].update(n=1, correct=ok, first=ok and rank=='first',
                                                 second=ok and rank=='second')
    s.check(not previous and not cuts and not old and not any(pair.values()))
    for (arm, step), cells in out.items():
        gaps = {key: max(0,(4*c['n']+4)//5-c['correct']) for key,c in cells.items()}
        bad = {m for (i,m,q),gap in gaps.items() if gap}
        count = sum(c['correct'] for c in cells.values())
        if step == 'actual':
            s.check(count == reference[arm]['totals']['primary']['common'])
            s.check(49-len(bad) == reference[arm]['passes']['primary/common']['modes'])
        print(arm,step,'correct',count,'enough',49-len(bad),'short',sum(gaps.values()),
              'cells',sum(g>0 for g in gaps.values()),'first',sum(c['first'] for c in cells.values()),
              'second',sum(c['second'] for c in cells.values()))


if __name__ == '__main__':
    audit(Path(sys.argv[1]))
