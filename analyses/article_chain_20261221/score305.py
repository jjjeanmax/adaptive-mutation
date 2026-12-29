"""Reference-only evaluation after saved predictions. One ordered worker per stream."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture305 as c
from phase_snapshot_refresh import STEP, DUE, RULES, UNKNOWN, Snapshot, require
from audit91 import HORIZON, runs, PROFILES


def add(cells, group, phase, calls):
    for name, a in zip(RULES, calls, strict=True):
        row = cells[group, phase, name]
        row['n'] += 1
        row['hit' if a == phase else 'unknown' if a == UNKNOWN else 'wrong'] += 1
        row['gained'] += int(a == phase != calls[0])
        row['lost'] += int(a != phase == calls[0])
        row['fixed'] += int(a in (phase, UNKNOWN) and calls[0] not in (phase, UNKNOWN))
        row['new_error'] += int(a not in (phase, UNKNOWN) and calls[0] in (phase, UNKNOWN))


def score(records, mode, seal):
    path = c.HERE / ('trace305_' + mode + '.z')
    require(c.digest(path) == seal['traces'][path.name])
    it = c.PACK.iter_unpack(zlib.decompress(path.read_bytes()))
    cells = defaultdict(Counter)
    info = Counter()
    for key in sorted(records):
        profile, ts, qs = records[key]
        require(profile in PROFILES)
        end = 0
        for tick in range(4,481):
            lag, *codes = next(it)
            require(lag > 0 and all(0 <= v <= UNKNOWN for v in codes))
            cut = tick*STEP
            request = cut - (tick % 4)*STEP
            end = max(cut, end) + lag
            info['observations'] += 1
            info['expired'] += int(end >= request + DUE)
            info['max_lag_ns'] = max(info['max_lag_ns'], lag)
            calls = Snapshot(request, cut, tuple(codes)).use(end)
            k = bisect_left(ts, request) - 1
            require(k >= 0)
            stop = min(HORIZON, ts[k+1]) if k+1 < len(ts) else HORIZON
            timely = calls if end < stop else (UNKNOWN,)*len(calls)
            add(cells, 'request', qs[k], timely)
            if end >= HORIZON:
                info['after_end'] += 1
                continue
            j = bisect_right(ts, end) - 1
            for group in ('use', profile, 'offset%d' % ((tick%4)*50),
                          'changed' if j != k else 'stable'):
                add(cells, group, qs[j], calls)
    require(next(it, None) is None and info['observations'] == 216*477)
    rows = []
    for (group, phase, name), row in sorted(cells.items()):
        base = cells[group,phase,'issued']
        require(row['hit']+row['unknown']+row['wrong'] == row['n'] == base['n']
                and row['hit']-base['hit'] == row['gained']-row['lost']
                and row['wrong']-base['wrong'] == row['new_error']-row['fixed'])
        rows.append(dict(group=group, phase=phase, rule=name,
                         **{x:row[x] for x in ('n','hit','wrong','unknown','gained','lost','new_error','fixed')}))
    return dict(info=info, rows=rows)


if __name__ == '__main__':
    seal = json.loads((c.HERE/'forecasts305.json').read_bytes())
    require(seal['inputs'] == c.pins() and seal['rules'] == list(RULES))
    records = runs(Path(sys.argv[1]))
    report = {mode:score(records, mode, seal) for mode in c.MODES}
    text = json.dumps(report, sort_keys=True, indent=1) + '\n'
    path = c.HERE/'scores305.json'
    if path.exists():
        require(path.read_text() == text)
    else:
        with path.open('x', newline='\n') as f:
            f.write(text)
    print(c.digest(path))
