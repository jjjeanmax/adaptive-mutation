"""Replay 306N on identical declared gaps. Binding continuity is a condition."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import negatives306 as n
from negatives306 import check, s, GRID, STEP, GAPS, DELAY

OLD = '89607f1cfb30991324dd81acd11303ddb856ddbb2fa5343ea256a38523cc0afb'
OUT = HERE / 'resume306n.json'


def pins():
    check(sha256(n.OUT.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == OLD)
    paths = (s.LAB/'phase_lane_resume.py', HERE/'resume306n.py')
    return dict(n.pins(), negatives=OLD,
                **{f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in paths})


def reference():
    doc = json.loads(n.OUT.read_bytes())
    check(doc['pins'] == n.pins() and n.summarize(doc['pairs']) == doc['totals'])
    return doc['pairs']['announced']


def inputs(pair_id, pair, old, models, api, klass, continuous):
    grid, counts = n.packets(pair_id, pair, 'announced')
    check(counts == Counter(old['counts']))
    state, swapped = klass(), klass()
    stream = sha256()
    buf = bytearray()
    last, barrier, previous = 0, 0, [None, None]
    for cut, (http, clients) in zip(GRID, grid, strict=True):
        ok = not any(a < cut and b+DELAY > last for a, b in GAPS)
        stream.update(api.packet([cut, http, clients, ok]))
        opts = dict(available=ok, continuous=continuous and not ok)
        left = state.update(cut, http, clients, **opts)
        renamed = [[u, v, w, 2_000_000_000-x] for u, v, w, x in http]
        right = swapped.update(cut, renamed, clients[::-1], **opts)
        check(left == right[::-1])
        pred = api.predict(models, left)
        flipped = api.predict(models, right)
        check(pred == [flipped[j ^ 1] for j in range(8)])
        if not ok:
            barrier = cut
        for k, lane in enumerate(clients):
            lane = [r for r in lane if r[0] >= barrier]
            if not ok:
                previous[k] = None
            elif lane:
                previous[k] = lane[-1][0]
            seen = previous[k]
            if seen is None or seen <= cut-s.DUE:
                check(left[k] is None and pred[k] == pred[k+2] == 6)
            buf.extend((int(bool(lane) and ok), pred[k], pred[2+k]))
        last = cut
    check(stream.hexdigest() == old['packet'])
    return zlib.compress(bytes(buf), 9).hex()


def collect(root):
    import capture306 as api
    from phase_lane_resume import ResumeLanes
    models, original, fixed = api.load(), reference(), pins()
    results = []
    for i, (pair, old) in enumerate(zip(n.choose(root), original, strict=True)):
        results.append([inputs(i, pair, old, models, api, ResumeLanes, b) for b in (False, True)])
    check(fixed == pins())
    return dict(pins=fixed, rows=results, totals=summarize(results, original))


def summarize(rows, original):
    check(len(rows) == 36)
    totals = defaultdict(Counter)
    for i, (row, old) in enumerate(zip(rows, original, strict=True)):
        source = zlib.decompress(bytes.fromhex(old['codes']))
        reset, resume = [zlib.decompress(bytes.fromhex(s)) for s in row]
        check(len(reset) == len(resume) == 6*len(GRID))
        flags = defaultdict(set)
        waiting = [False, False]
        since = 0
        for tick, t in enumerate(GRID):
            gap = any(a < t and b+DELAY > t-STEP for a, b in GAPS)
            if gap:
                waiting[:] = [True, True]
                since = t
            for lane in (0, 1):
                j = tick*2+lane
                check(reset[3*j] == resume[3*j] in (0, 1))
                totals['compare']['old_changed'] += int(source[4*j+2:4*j+4] != reset[3*j+1:3*j+3])
                check(gap == (source[4*j] == 1))
                if reset[3*j]:
                    check(not gap)
                    waiting[lane] = False
                tag = ('down' if gap else 'await' if waiting[lane] else
                       'first4' if since and t-since <= 4*STEP else 'other')
                profile = n.PROFILES[(i//12 + lane) % 3]
                for head, name in enumerate(n.NAMES):
                    k = 3*j+head+1
                    before, after = reset[k], resume[k]
                    old = source[4*j+2+head]
                    if waiting[lane]:
                        check(before == after == 6)
                    wrong = lambda q: 0 < q < 6
                    for branch, q in [('old', old), ('reset', before), ('resume', after)]:
                        check(q <= 6)
                        key = branch+'/'+name
                        if wrong(q):
                            flags[key].add(lane)
                        for section in ('all', profile, tag, 'lane'+str(lane)):
                            totals[key+'/'+section].update(['n', 'q'+str(q),
                                'wrong' if wrong(q) else 'ok' if q == 0 else 'unknown'])
                    delta = totals['difference/'+name]
                    delta['new_wrong'] += int(wrong(after) and not wrong(before))
                    delta['removed_wrong'] += int(wrong(before) and not wrong(after))
                    delta['lost'] += int(before == 0 and after != 0)
                    delta['gained'] += int(before != 0 and after == 0)
        for key in ('old/returns', 'old/links', 'reset/returns', 'resume/returns', 'reset/links', 'resume/links'):
            totals[key+'/all']['false_pairs'] += int(bool(flags[key]))
            totals[key+'/all']['false_lanes'] += len(flags[key])
    return {k:dict(v) for k,v in totals.items()}


if __name__ == '__main__':
    check(len(sys.argv) in (1, 2))
    if len(sys.argv) == 2:
        s.save(OUT, collect(Path(sys.argv[1])))
    result = json.loads(OUT.read_bytes())
    check(result['pins'] == pins() and summarize(result['rows'], reference()) == result['totals'])
    for k, v in result['totals'].items():
        if k.endswith(('/all', '/await', '/down', '/first4')) or k.startswith('difference/'):
            print(k, v)
