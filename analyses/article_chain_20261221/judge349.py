"""Only after both output files are pinned. Counterfactual pure-stream replay."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import live349 as t
from live349 import verify

OUT = HERE/'results349.json'
LIMIT = 250_000_000


def load():
    seal = json.loads((HERE/'seal349.json').read_bytes())
    pins = t.pins()
    for path in (t.PRED, t.USED):
        raw = path.read_bytes()
        verify(sha256(raw).hexdigest() == seal['files'][path.name])
        obj = json.loads(zlib.decompress(raw))
        verify(obj['pins'] == pins and obj['setup'] == seal['setup'])
        yield obj['rows']


def dist(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return dict(n=n, median=ordered[n//2], p95=ordered[(95*n-1)//100],
                maximum=ordered[-1], negative=sum(v < 0 for v in ordered),
                zero=ordered.count(0))


def score():
    predicted, computed = load()
    base = t.engine.m.Marginal(*t.inputs())
    compare = {}
    seen = defaultdict(Counter)
    gates = defaultdict(Counter)
    clocks = defaultdict(list)
    cases = defaultdict(Counter)
    equivalence = Counter()
    plans = list(t.cases())
    for (i, mode, group), (ci, ca, client), (wi, wa, worker) in zip(
            plans, predicted, computed, strict=True):
        verify((i,mode) == (ci,ca) == (wi,wa))
        if mode == 'control':
            for k, line in enumerate(client):
                for j, row in enumerate(line):
                    compare[i,k,j] = worker[k][j][3] - row[1]
    matches = {}
    for (i, mode, group), (_, _, client), (_, _, worker) in zip(
            plans, predicted, computed, strict=True):
        for k, (plan, sent, got) in enumerate(zip(group, client, worker, strict=True)):
            last = prev = None
            stream = base.stream()
            expected = sum((h+1) * ((193*(i+1) + 7*h + k*11) % 1021) for h in range(128))
            for j, ((op, status, q), a, b) in enumerate(zip(plan, sent, got, strict=True)):
                n, start, put, ready, mask, reg, received, code, total, end = a
                pos, arrival, checked, first, done, result, server = b
                verify(j == n == pos and expected == total == result and status == server == code)
                verify(start <= put <= received <= end and (prev is None or prev <= start))
                verify(start <= arrival <= checked <= first <= done <= received)
                prev = end
                ctrl = compare[i,k,j]
                tick = {'first': first-start, 'work': done-start, 'arrival':arrival-start,
                        'checked':checked-start, 'end':end-start, 'received':received-start,
                        'update':end-received, 'delta_first':first-start-ctrl}
                for key, value in tick.items():
                    clocks[mode+'/'+key].append(value)
                if mode == 'control':
                    verify(mask == reg == ready == 0)
                    continue
                verify(put <= ready <= reg <= received)
                missing = mode in ('partial','missing') and j%16 < 4
                method = 'POST' if op in 'OHJ' else 'GET'
                visible = None if mode == 'partial' and missing else op
                baseline = stream.issue(method,visible)
                stream.finish(None if missing else status)
                verify(baseline == mask)
                equivalence[mode] += 1
                if mode in ('base', 'compiled'):
                    match = matches.setdefault((i,k,j), mask)
                    verify(match == mask)
                ok = mask == 1<<q
                in_time = reg-start <= LIMIT and reg < first
                paired = in_time and reg-start < ctrl
                clocks[mode+'/local'].append(reg-start)
                clocks[mode+'/infer'].append(ready-put)
                clocks[mode+'/lead'].append(first-reg)
                for tag in ('all','initial' if q != last else 'later'):
                    row = dict(n=1, correct=ok, excluded=not mask&(1<<q),
                               multi=mask.bit_count()>1, before_worker=reg<arrival,
                               before_check=reg<checked, tied=reg==first,
                               early=in_time, early_control=paired, timely=ok and in_time,
                               ahead=ok and paired, ready_250=reg-start<=LIMIT)
                    for key in ('all','q'+str(q)):
                        seen[f'{mode}/{tag}/{key}'].update(row)
                    cases[mode,tag,i,q].update(row)
                last = q
    for mode in t.MODES[1:]:
        for tag in ('all','initial'):
            for i in range(16):
                rows = [cases[mode,tag,i,q] for q in range(6)]
                verify(all(r['n'] for r in rows))
                for metric in ('correct','timely','ahead'):
                    gates[f'{mode}/{tag}'][metric] += int(all(
                        5*r[metric] >= 4*r['n'] and 20*r['excluded'] <= r['n'] for r in rows))
    return dict(summary=seen, gates=gates, reference=equivalence,
                clocks={key:dist(v) for key,v in clocks.items()})


if __name__ == '__main__':
    verify(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(score(), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    verify(raw == OUT.read_bytes())
    print(sha256(raw).hexdigest())
