"""Additional control from PLAN351C. No retiming. Keep bounds separate from observations."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score351c as sc
from score351c import verify


def audit():
    tx, rx = sc.load()
    jobs = list(zip(sc.h.cases(), tx, rx, strict=True))
    ref = {}
    counts = defaultdict(Counter)
    pairs = defaultdict(Counter)
    for (i, arm, mode, _), (ii, a, b, lines), (iii, c, d, obs) in jobs:
        verify((i, arm, mode) == (ii, a, b) == (iii, c, d))
        if arm != 'copy':
            continue
        for lane, (rows, events) in enumerate(zip(lines, obs, strict=True)):
            for j, (x, y) in enumerate(zip(rows, events, strict=True)):
                key = i, lane, j
                verify(x[0] == y[0] == j and key not in ref)
                verify((y[6] == 4095 and x[1] <= y[9] <= y[3]) or y[6] == y[9] == 0)
                ref[key] = (y[4]-x[1], y[9]-x[1] if y[9] else None)
    verify(len(ref) == 9034)
    for (i, arm, mode, group), (_, _, _, lines), (_, _, _, obs) in jobs:
        if arm != 'before':
            continue
        local = defaultdict(Counter)
        for lane, (plan, rows, events) in enumerate(zip(group, lines, obs, strict=True)):
            prev = None
            for j, ((_, _, q), x, y) in enumerate(zip(plan, rows, events, strict=True)):
                verify(j == x[0] == y[0])
                start, checked = ref[i, lane, j]
                got = (y[6] >> 6) if y[6] else 63
                verify(not y[6] or (y[6] == x[5] | (x[6] << 6) and x[3] <= y[9] <= y[3]))
                early = got == 1 << q and y[9] < y[4] and y[9]-x[1] <= 250_000_000
                final = got == 1 << q and y[3] < y[4] and y[3]-x[1] <= 250_000_000
                # A start cannot follow completion. Missing comparison times count
                # towards the upper bound only, never towards a verified lead.
                possible = early and (checked is None or y[9]-x[1] < checked)
                row = dict(n=1, eligible=early, missed=not got & (1 << q),
                           copy_missing=checked is None, upper=possible,
                           before_copy_tick=possible and checked is not None,
                           before_copy_start=early and y[9]-x[1] < start,
                           matched_before_copy_start=final and y[3]-x[1] < start)
                for part in ('all', 'initial') if prev != q else ('all',):
                    for tag in ('any', 'q'+str(q)):
                        counts[mode+'/'+part+'/'+tag].update(row)
                    local[part, q].update(row)
                prev = q
        for part in ('all', 'initial'):
            cells = [local[part, q] for q in range(6)]
            verify(all(cell['n'] for cell in cells))
            for key in ('before_copy_start', 'matched_before_copy_start', 'upper'):
                pairs[mode+'/'+part][key] += int(all(
                    cell[key]*5 >= 4*cell['n'] and cell['missed']*20 <= cell['n'] for cell in cells))
    base = json.loads(sc.OUT.read_bytes())
    for k, count in counts.items():
        cell = base['counts'][k.replace('/', '/before/', 1)]
        verify((count['eligible'], count['n'], count['missed']) ==
               (cell['by_start'], cell['n'], cell['missed']))
        verify(count['before_copy_tick'] <= count['upper'] <= count['eligible'])
        verify(count['matched_before_copy_start'] <= count['before_copy_start'])
    verify(len(pairs) == 10 and len(counts) == 70)
    return dict(counts=counts, pairs=pairs)


if __name__ == '__main__':
    verify(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(audit(), sort_keys=True, indent=2)+'\n').encode()
    out = Path(__file__).with_suffix('.json')
    if sys.argv[1:]:
        with out.open('xb') as f:
            f.write(raw)
    verify(out.read_bytes() == raw)
    print(sha256(raw).hexdigest())
