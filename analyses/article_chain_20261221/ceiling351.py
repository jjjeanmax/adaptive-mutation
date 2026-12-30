"""Post-hoc timing feasibility at fixed 351C timestamps, without refitting any estimates."""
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
        if arm == 'control':
            for k, (rows, events) in enumerate(zip(lines, obs, strict=True)):
                for j, (x, y) in enumerate(zip(rows, events, strict=True)):
                    verify(x[0] == y[0] == j and (i,k,j) not in ref)
                    ref[i,k,j] = y[4] - x[1]
    verify(len(ref) == 9034)
    for (i, arm, mode, group), (_, _, _, lines), (_, _, _, obs) in jobs:
        if arm != 'before':
            continue
        local = defaultdict(Counter)
        for k, (plan, rows, events) in enumerate(zip(group, lines, obs, strict=True)):
            prev = None
            for j, ((_, _, q), x, y) in enumerate(zip(plan, rows, events, strict=True)):
                verify(j == x[0] == y[0])
                begin = x[1]
                end = begin + ref[i,k,j]
                _, arrival, checked, reg, start, _, word, _, _, tick = y
                verify(begin <= arrival <= checked <= reg <= start)
                verify(begin <= tick <= reg if word else not tick)
                clock = lambda t: t < min(start, end) and t - begin <= 250_000_000
                ok = word >> 6 == 1 << q
                row = dict(n=1, early_limit=bool(word) and clock(tick),
                           arrival_limit=clock(arrival), checked_limit=clock(checked),
                           final_limit=clock(reg), final_with_delivery=bool(word) and clock(reg),
                           tied=reg == start and reg < end and reg - begin <= 250_000_000,
                           paired=ok and clock(tick), bound_paired=ok and clock(reg))
                for part in ('all','initial') if prev != q else ('all',):
                    for tag in ('any', 'q'+str(q)):
                        counts[mode+'/'+part+'/'+tag].update(row)
                    local[part,q].update(row)
                prev = q
        for part in ('all','initial'):
            cells = [local[part,q] for q in range(6)]
            verify(all(cell['n'] for cell in cells))
            for col in ('early_limit','arrival_limit','checked_limit','final_limit','final_with_delivery'):
                pairs[mode+'/'+part][col] += int(all(cell[col]*5 >= 4*cell['n'] for cell in cells))
    base = json.loads(sc.OUT.read_bytes())
    for k, v in counts.items():
        cell = base['counts'][k.replace('/', '/before/', 1)]
        verify(all(v[x] == cell[x] for x in ('n','paired','bound_paired')))
        verify(v['bound_paired'] <= v['final_with_delivery'] <= v['final_limit']
               <= v['checked_limit'] <= v['arrival_limit'] <= v['n'])
        verify(v['paired'] <= v['early_limit'] <= v['n'])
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
