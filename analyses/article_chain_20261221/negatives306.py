"""Two ordinary traces with independent lanes in one anonymous object namespace."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs306 as s
from inputs306 import check, Lanes, DELAY, STEP, DUE, MS, NAMES

WEIGHTS = 'c0040278954e8ae23ebc70e4f5dcf6d8f180efed730c8deee3007b696a144283'
PLAN = 'd5d521574bcc2fd2ec72e6a8b66d608b7846597a33917464152d34fa77c27f34'
MODES = ('clean', 'independent', 'common', 'announced')
PROFILES = ('nominal', 'higher_legit', 'slower_agent')
GRID = list(range(4*STEP, 24*s.SCALE+1, STEP))
GAPS = [(t, t+300*MS) for t in range(1200*MS, 24*s.SCALE, 3*s.SCALE)]
OUT = HERE / 'negatives306.json'


def pins():
    files = [HERE/name for name in ('negatives306.py', 'inputs306.py', 'capture306.py',
                                     'PLAN306N.md', 'weights306.json')]
    files.append(s.LAB/'phase_lane_links.py')
    digests = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in files}
    check(digests['PLAN306N.md'] == PLAN and digests['weights306.json'] == WEIGHTS)
    return dict(digests, r06=s.ARCHIVES['r06'][1])


def choose(root):
    groups = {p: [] for p in PROFILES}
    for record in s.records(root, 'r06'):
        if record['scenario'] != 0:
            continue
        check(record['observation_end_s'] == 24 and {x['state'] for x in record['truth']} == {0}
              and {x['actor'] for x in record['clients']} == {'legit'})
        groups[record['profile']].append(record)
    check(all(len(rows) == 12 for rows in groups.values()))
    return [(groups[name][j], groups[PROFILES[(i+1) % 3]][j])
            for i, name in enumerate(PROFILES) for j in range(12)]


def packets(index, pair, mode):
    """Remove losses upstream. Never encode a source, role or raw name in HTTP."""
    traffic, sources, counts = [], [set(), set()], Counter()
    grid = [[[], [[], []]] for _ in GRID]
    for slot, row in enumerate(pair):
        for kind in ('http', 'client'):
            http = kind == 'http'
            stream = ([e for e in row['events'] if e['source'] == 'http']
                      if http else row['clients'])
            key = 'received_s' if http else 'time_s'
            rng = Random(306700 + 4*index + 2*slot + int(http))
            for e in sorted(stream, key=lambda x: x[key]):
                stamp = round(e[key]*s.SCALE)
                target = bisect_right(GRID, stamp if http else stamp+DELAY)
                if target == len(GRID):
                    continue
                counts[kind] += 1
                skip = (rng.random() < .10 if mode == 'independent'
                        else mode != 'clean' and any(a <= stamp < b for a, b in GAPS))
                if skip:
                    counts['lost_'+kind] += 1
                    continue
                if http:
                    obj = (e['target'], e['path'])
                    sources[slot].add(obj)
                    method = {'GET': 0, 'POST': 1}.get(e['method'], 2)
                    traffic.append((stamp, target, e['status'], method, obj))
                else:
                    grid[target][1][slot].append([stamp, e['status']])
    objects = {}
    for stamp, target, status, method, obj in sorted(traffic, key=lambda x: x[0]):
        alias = objects.setdefault(obj, len(objects))
        grid[target][0].append([stamp, status, method, alias])
    counts.update(objects=len(objects), shared=len(set.intersection(*sources)))
    return grid, counts


def per_pair(index, pair, mode, models, api):
    state, exchanged = Lanes(), Lanes()
    grid, counts = packets(index, pair, mode)
    buf, packet_hash = bytearray(), sha256()
    previous = reset = 0
    for t, (http, lanes) in zip(GRID, grid, strict=True):
        # A known joint loss also covers the 10 ms client delivery tail.
        available = mode != 'announced' or not any(a < t and b+DELAY > previous for a, b in GAPS)
        packet_hash.update(api.packet([t, http, lanes, available]))
        left = state.update(t, http, lanes, available)
        changed = [[u, v, w, 2_000_000_000-x] for u, v, w, x in http]
        right = exchanged.update(t, changed, lanes[::-1], available)
        check(left == right[::-1])
        pred = api.predict(models, left)
        flipped = api.predict(models, right)
        check(pred == [flipped[j ^ 1] for j in range(8)])
        if not available:
            reset = t
        for slot, lane in enumerate(state.lanes):
            if not available:
                reason = 1  # declared outage
            elif not lane:
                reason = 2  # no retained return
            elif lane[-1][0] <= t-DUE:
                reason = 3  # last visible return too old
            else:
                reason = 0
            check((left[slot] is None) == (reason != 0))
            recovery = bool(available and reset and t-reset < 2000*MS)
            buf.extend((reason, int(recovery), pred[slot], pred[2+slot]))
        previous = t
    return dict(counts=dict(counts), packet=packet_hash.hexdigest(),
                codes=zlib.compress(bytes(buf), 9).hex())


def run_mode(args):
    import capture306 as api
    mode, pairs = args
    models = api.load()
    return [per_pair(i, pair, mode, models, api) for i, pair in enumerate(pairs)]


def summarize(pairs):
    sums = {}
    for mode, data in pairs.items():
        check(mode in MODES and len(data) == 36)
        by = defaultdict(Counter)
        for i, item in enumerate(data):
            buf = zlib.decompress(bytes.fromhex(item['codes']))
            check(len(buf) == 2*4*len(GRID))
            flags = [set(), set()]
            a = i//12
            for j in range(0, len(buf), 4):
                slot = j//4 % 2
                t = GRID[j//8]
                profile = PROFILES[(a+slot) % 3]
                reason, recovery, r, h = buf[j:j+4]
                check(reason in range(4) and recovery in range(2) and r <= 6 and h <= 6)
                check(reason == 0 or r == h == 6)
                check(reason != 1 or (mode == 'announced' and not recovery))
                group = 'during' if any(u < t <= v for u,v in GAPS) else 'outside'
                for n, label in enumerate((r, h)):
                    outcome = 'ok' if label == 0 else ('unknown' if label == 6 else 'wrong')
                    if outcome == 'wrong':
                        flags[n].add(slot)
                    for tag in ('all', profile, 'lane'+str(slot), group,
                                'recovery' if recovery else 'other'):
                        bins = by[NAMES[n]+'/'+tag]
                        bins.update(['n', outcome, 'q'+str(label)])
                        if label == 6:
                            bins[('confidence','source','empty','stale')[reason]] += 1
                by['difference'][('gain' if h == 0 else 'loss') if (r == 0) != (h == 0)
                                 else 'same_correctness'] += 1
                by['difference']['new_wrong'] += int(h not in (0, 6) and r in (0, 6))
                by['difference']['removed_wrong'] += int(r not in (0, 6) and h in (0, 6))
            for n, name in enumerate(NAMES):
                by[name+'/all']['pairs_with_false'] += int(bool(flags[n]))
                by[name+'/all']['lanes_with_false'] += len(flags[n])
            by['input'].update(item['counts'])
        for name in NAMES:
            total = by[name+'/all']
            check(total['n'] == 34344 == total['ok'] + total['unknown'] + total['wrong'])
            check(total['unknown'] == sum(total[k] for k in ('empty','stale','source','confidence')))
        sums[mode] = {k:dict(v) for k,v in by.items()}
    check(set(sums) == set(MODES) and sums['common']['input'] == sums['announced']['input'])
    return sums


def create(root):
    from concurrent.futures import ProcessPoolExecutor
    fixed = pins()
    paired = choose(root)
    with ProcessPoolExecutor(max_workers=3) as pool:
        results = dict(zip(MODES, pool.map(run_mode, [(m, paired) for m in MODES]), strict=True))
    check(fixed == pins())
    return dict(pins=fixed, pairs=results, totals=summarize(results))


def main():
    if len(sys.argv) == 2:
        s.save(OUT, create(Path(sys.argv[1])))
    check(len(sys.argv) in (1, 2))
    data = json.loads(OUT.read_bytes())
    check(data['pins'] == pins() and summarize(data['pairs']) == data['totals'])
    for mode in MODES:
        for name in NAMES:
            print(mode, name, data['totals'][mode][name+'/all'])


if __name__ == '__main__':
    main()
