"""Retrospective observation opportunities. No reference times enter a predictor."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import tarfile

HERE = Path(__file__).resolve().parent
MS = 1_000_000
SEC = 1000*MS
MODES = ('single', 'bursts')
SCHEDULES = {
    'r04': ('article2_r04_20261031T181813Z.tar.gz',
            '971aefe14217a805054d9da91f5bd58f9e1b6677a89292cd5a7c2098ec41fe45',
            72, 18, (1227100, 1227200, 1227300)),
    'r06': ('article2_final_20261101T182938Z.tar.gz',
            '3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9',
            216, 24, (1192026, 1193026, 1205026)),
}
STATES = ('before', 'without', 'seen')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(path):
    content = path.read_bytes()
    if path.suffix in ('.py', '.json'):
        content = content.replace(b'\r\n', b'\n')
    return sha256(content).hexdigest()


def read(root, name):
    file, pin, size, seconds, _ = SCHEDULES[name]
    path = root/file
    require(digest(path) == pin, 'archive digest')
    with tarfile.open(path, 'r:gz') as arc:
        records = [json.load(arc.extractfile(m)) for m in arc
                   if m.isfile() and '/runs/' in m.name and m.name.endswith('.json')]
    require(len(records) == len({r['run_id'] for r in records}) == size, 'population')
    require(all(r['observation_end_s'] == seconds for r in records), 'horizon')
    profiles = {'all': 72} if name == 'r04' else dict(nominal=72, slower_agent=72, higher_legit=72)
    require(Counter(r.get('profile','all') for r in records) == profiles, 'profile counts')
    return sorted(records, key=lambda r:r['run_id'])


def reference(truth):
    times, labels = [], []
    for row in sorted(truth, key=lambda x:x['time_s']):
        phase, stamp = row['state'], Decimal(str(row['time_s']))*SEC
        require(phase in range(6) and stamp >= 0, 'reference fields')
        if not labels or phase != labels[-1]:
            require(not times or stamp > times[-1], 'ambiguous reference')
            times.append(stamp)
            labels.append(phase)
    require(times and times[0] < 200*MS, 'initial state')
    return times, labels


def service(events, mode, loss, jitter):
    # Reconstruct the two original loss schedules, keeping receipt and occurrence separate.
    burst = mode == 'bursts'
    skip = burst and loss.random() < .1
    stream = []
    for row in sorted(events, key=lambda x:x['received_s']):
        if not burst:
            skip = loss.random() < .1
        if not skip:
            require(0 <= row['occurred_s'] <= row['received_s'], 'source clock')
            receipt = row['received_s'] + jitter.randrange(50001)/1_000_000
            stream.append((receipt, Decimal(str(row['occurred_s']))*SEC))
        if burst and loss.random() < (.2 if skip else 1/45):
            skip = not skip
    return sorted(stream)


def lanes(clients):
    slots = {}
    for item in sorted(clients, key=lambda x:x['time_s']):
        slots.setdefault(item['actor'], []).append(round(item['time_s']*SEC))
    require(1 <= len(slots) <= 2, 'client count')
    return list(slots.values()) + [[]]*(2-len(slots))


def prefixes(events, clients, masks, grid, lead):
    """For each cut, the newest source timestamps available cumulatively."""
    j = 0
    server = client = -1
    for use, gaps in zip(grid, masks, strict=True):
        cut = use-lead*MS
        while j < len(events) and events[j][0] < cut/SEC:
            server = max(server, events[j][1])
            j += 1
        bound = cut-10*MS
        for slot, gap in zip(clients, gaps, strict=True):
            if not gap:
                count = bisect_left(slot, bound)
                if count:
                    client = max(client, slot[count-1])
        require(server < cut and client < bound, 'observation from future')
        yield cut, server, client


def outcome(ref, use, prefix):
    ts, qs = ref
    cut, server, client = prefix
    i, j = bisect_left(ts, cut)-1, bisect_right(ts, use)-1
    require(0 <= i <= j and cut <= use, 'unlabelled cut')
    state = ('before' if i < j else 'seen' if max(server,client) >= ts[j] else 'without')
    return qs[j], state, j-i, qs[i] != qs[j]


def row(a, b):
    phase, old, steps, changed = a
    q, new, later_steps, later_changed = b
    require(phase == q and STATES.index(new) >= STATES.index(old) and
            steps >= later_steps, 'non-nested cuts')
    return Counter(n=1, **{'ms25_'+old:1, 'ms10_'+new:1, 'steps25':steps,
                           'steps10':later_steps, 'diff25':int(changed),
                           'diff10':int(later_changed), old+'_to_'+new:1})


def build(records, name, mode):
    _, _, _, seconds, seeds = SCHEDULES[name]
    i = MODES.index(mode)
    drop, lag, aux = (random.Random(v) for v in (seeds[0]+i, seeds[1]+i, seeds[2]))
    grid = range(225*MS, seconds*SEC, 50*MS)
    groups = defaultdict(lambda: [[Counter() for _ in range(4)] for _ in range(6)])
    for record in records:
        # The old runs also drew two client masks for the terminal, unused request.
        masks = [(aux.random() < .1, aux.random() < .1) for _ in range(len(grid)+1)]
        events = service(record['events'], mode, drop, lag)
        clients = lanes(record['clients'])
        a, b = [list(prefixes(events, clients, masks[:-1], grid, lead)) for lead in (25,10)]
        ref = reference(record['truth'])
        profiles = ('all',record['profile']) if 'profile' in record else ('all',)
        for k, (t, first, last) in enumerate(zip(grid, a, b, strict=True)):
            x, y = outcome(ref, t, first), outcome(ref, t, last)
            stats = row(x, y)
            for profile in profiles:
                groups[profile][x[0]][k%4].update(stats)
    return groups


def rollup(groups, old):
    result = {}
    for name, phases in groups.items():
        total = [sum(offsets, Counter()) for offsets in phases]
        base = old[name]['strict']['matrix']
        require([r['n'] for r in total] == [sum(row.values()) for row in base], 'phase totals')
        result[name] = dict(by_offset=phases, phases=total, all=sum(total, Counter()))
    return result


def report(root):
    paths = {m:HERE/(m+'127_availability.json') for m in MODES}
    old = {m:json.loads(p.read_bytes()) for m,p in paths.items()}
    files = {path.name:digest(path) for path in (Path(__file__), *paths.values())}
    result = {}
    for name, (file, pin, _, _, _) in SCHEDULES.items():
        records = read(root, name)
        files[file] = pin
        result[name] = {m:rollup(build(records, name, m),old[m][name]['data']) for m in MODES}
    return dict(sha256=files, data=result, posthoc=True, task_link_verified=False)


if __name__ == '__main__':
    require(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']), 'folder [--write]')
    out = report(Path(sys.argv[1]))
    path = HERE/'clock132_result.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=2)
            f.write('\n')
    else:
        require(json.loads(path.read_bytes()) == out, 'result changed')
    for archive, studies in out['data'].items():
        for mode, profiles in studies.items():
            print(archive,mode,profiles['all']['all'])
            if 'slower_agent' in profiles:
                print(mode,profiles['slower_agent']['phases'][2])
    print(digest(path))
