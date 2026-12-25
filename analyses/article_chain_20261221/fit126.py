"""Training only from r05. No role, scenario, label time or absolute clock in x."""
from bisect import bisect_left, bisect_right
from math import isfinite
from pathlib import Path
import random
import sys
import fit121 as f
from phase_tempo import Tempo, BASE, WIDTH, STEP

FILES = ('PLAN126.md', 'fit126.py', *f.FILES,
         '../../experiments/article2-attack-state-lab-v02/phase_tempo.py')
DEST = f.HERE / 'tempo126_weights.json'


def pins():
    return {path: f.sha(f.HERE / path) for path in FILES}


def sources(clients, factor=1.):
    lanes = {}
    widths = {}
    for c in sorted(clients, key=lambda x: x['time_s']):
        key = c['actor']
        at = round(c['time_s'] * factor * 1e9)
        delay = c['latency_ms']
        f.require(isfinite(delay) and delay >= 0, 'duration')
        lanes.setdefault(key, []).append([at, c['status']])
        widths.setdefault(key, []).append(min(20, int(delay // 2)))
    f.require(len(lanes) in (1, 2), 'sources')
    return (list(lanes.values()) + [[]]*(2-len(lanes)),
            list(widths.values()) + [[]]*(2-len(lanes)))


def delivered(slots, widths, packet):
    out = []
    for line, times, part in zip(slots, widths, packet['parts'], strict=True):
        if part is None:
            out.append(None)
            continue
        n = part['count']
        a = max(0, n-4)
        f.require(line[a:n] == part['tail'] and (not n or line[n-1][0] < packet['until']),
                  'duration alignment')
        out.append(times[a:n])
    return out


def collect(folder, split):
    seed = 1260000 + 100 * ('train', 'validation').index(split)
    records = f.partition(folder, split)
    inputs, outcomes, counts = [], [], {}
    for i, mode in enumerate(f.MODES):
        for j, scale in enumerate((1., 1.5)):
            drop, delay, aux = (random.Random(seed+10*(2*i+j)+k) for k in range(3))
            start = len(inputs)
            for row in records:
                events = [dict(e, occurred_s=e['occurred_s']*scale, received_s=e['received_s']*scale)
                          for e in row['events']]
                batches, _ = f.server(events, mode, drop, delay)
                slots, widths = sources(row['clients'], scale)
                model = Tempo()
                times = [r['time_s'] * scale for r in row['truth']]
                phases = [r['state'] for r in row['truth']]
                for tick, batch in enumerate(batches, 4):
                    packet = f.snapshot(slots, tick*STEP, [aux.random() < .1 for _ in range(2)])
                    x = model.cut(tick, batch, packet, delivered(slots, widths, packet), True)
                    f.require(model.valid, 'damaged client stream')
                    if x is None or tick == 480:
                        continue
                    a = bisect_left(times, tick/20)-1
                    b = bisect_right(times, (2*tick+1)/40)-1
                    f.require(0 <= a <= b and len(x) == WIDTH, 'label or columns')
                    inputs.append(x)
                    outcomes.append((phases[a], phases[b]))
            counts[mode + str(j)] = len(inputs)-start
    return f.np.asarray(inputs, dtype=f.np.float64), f.np.asarray(outcomes), counts


def fit(root, flags):
    f.require(flags in ([], ['--write']) and not (flags and DEST.exists()), 'destination')
    x, y, a = collect(root, 'train')
    v, w, b = collect(root, 'validation')
    print(a, b, flush=True)
    data = dict(files=pins(), source=f.ARCHIVES['r05'][1], sklearn=f.sklearn_version,
                numpy=f.np.__version__, train=a, validation=b, models={}, scores={})
    for key, cols in (('full', WIDTH), ('clock', BASE)):
        data['models'][key], data['scores'][key] = f.learn(x, y, v, w, cols)
        print(key, data['scores'][key], flush=True)
    if flags:
        with DEST.open('xb') as file:
            file.write(f.pack(data))
    else:
        f.require(f.json.loads(DEST.read_bytes()) == data, 'fit drift')
    print(f.sha(DEST))


if __name__ == '__main__':
    with f.threadpool_limits(limits=1):
        fit(Path(sys.argv[1]), sys.argv[2:])
