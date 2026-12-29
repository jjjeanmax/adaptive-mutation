"""Compute forecasts without using GUIDE_Train grades. Export only a commitment."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture217b as ref
from phase_case_continuation import continuation, change, ContinuationRisk

LIMITS = (250000, 60000000, 3600000000, ref.DAY)
NREF = 210755
NPAIR = 122078
SEAL = HERE/'sealed319.json'


def code():
    files = [HERE/name for name in ('PLAN319.md', 'stage319.py', 'capture319.py',
                                     'capture217b.py', 'sealed217b.json', 'sealed208.json')]
    files += [ref.LAB/'phase_case_continuation.py', HERE/'outside_outcomes'/'soc65'/'guide.py']
    return {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in files}


def load(folder):
    signals, entities, by_org = {}, {}, {}
    points = []
    digest = sha256()
    with gzip.open(folder/'anchors.gz', 'rt', encoding='utf8') as f:
        for i, line in enumerate(f):
            digest.update(line.encode())
            key, label, start, end, sig, obs = json.loads(line)
            ref.check((i < NREF) == (label is not None) == (end is not None), 'split')
            sig = tuple(map(tuple, sig))
            objs = []
            for item in obs:
                obj = tuple(item)
                obj = entities.setdefault(obj, obj)
                by_org.setdefault((key[0], obj), [])
                objs.append(obj)
            points.append((tuple(key), label, start, end, signals.setdefault(sig, sig), tuple(objs)))
    ref.check(len(points) == NREF + NPAIR*2, 'count')
    print('Anchors, streams', len(points), len(by_org), flush=True)
    return points, by_org, digest.hexdigest()


def index(paths, streams):
    fields = {}
    for reference, path in zip((True, False), paths, strict=True):
        # No final assignment, verdict, action or intervention in the stream index.
        for (org, _), at, signal, _, indexes, row in ref.rows(path, reference=reference):
            kind = signal[4]
            if kind not in indexes:
                continue
            events = streams.get((org, (kind, row[indexes[kind]])))
            if events is not None:
                events.append((ref.stamp_of(at), fields.setdefault(signal, signal)))
        print('Indexed observations', sum(map(len, streams.values())), flush=True)
    for events in streams.values():
        events.sort()


def observe(points, streams, drop):
    intern = {(): 0}
    out = []
    for (org, _), _, start, _, sig, objects in points:
        tick, batch = continuation(streams, org, objects, start, start + ref.DAY, drop)
        out.append((tick - start if tick is not None else ref.DAY,
                    intern.setdefault(batch, len(intern)), change(sig, batch)))
    return out


def evaluate(points, obs, days, limit):
    prior = sorted(range(NREF), key=lambda i: points[i][3])
    order = sorted(range(NREF, len(points)), key=lambda i: points[i][2])
    model = ContinuationRisk()
    offset = 0
    forecasts = [None] * len(order)
    for i in order:
        _, _, start, _, sig, _ = points[i]
        while offset < len(prior):
            j = prior[offset]
            _, y, init, end, s, _ = points[j]
            ready = end + days * ref.DAY
            if ready >= start:
                break
            ref.check(init + limit <= ready, 'incomplete reference')
            elapsed, _, profile = obs[j]
            model.add(s, profile if elapsed < limit else None, y, ready, start)
            offset += 1
        elapsed, _, profile = obs[i]
        forecasts[i-NREF] = model.forecast(sig, profile if elapsed < limit else None)
    return forecasts


def freeze(paths, folder):
    fingerprints = code()
    points, streams, anchors = load(folder)
    index(paths, streams)
    totals = sum(map(len, streams.values()))
    has = len(streams)
    cases = points[NREF:]
    digest = sha256()
    for i in range(0, len(cases), 2):
        a, b = cases[i:i+2]
        ref.check(a[0][0] == b[0][0] and a[4:] == b[4:] and a[2] < b[2], 'pair')
        ref.update(digest, (a[0], b[0]))
    ref.check(digest.hexdigest() == json.loads(ref.LOCK.read_bytes())['matching'], 'order')
    forecasts = [[] for _ in cases]
    for drop in (False, True):
        obs = observe(points, streams, drop)
        for limit in ((0,) if not drop else ()) + LIMITS:
            for days in (1, 7):
                answers = evaluate(points, obs, days, limit)
                for i, (h, n) in enumerate(answers):
                    elapsed, token, arg = obs[i+NREF]
                    forecasts[i].append([token if elapsed < limit else 0,
                                         arg if elapsed < limit else None, h, n])
                print('Forecast', drop, limit, days, flush=True)
    commitment = sha256()
    with gzip.open(folder/'predictions.gz', 'xt', encoding='utf8', compresslevel=1) as out:
        for i in range(0, len(cases), 2):
            row = [[cases[j][0], forecasts[j]] for j in (i, i+1)]
            ref.update(commitment, row)
            print(json.dumps(row, separators=(',', ':')), file=out)
    ref.check(code() == fingerprints, 'changed implementation')
    seal = dict(code=fingerprints, pairs=NPAIR, matching=digest.hexdigest(), reference=NREF,
                predictions=commitment.hexdigest(), anchors=anchors, streams=has, observations=totals)
    if SEAL.exists():
        ref.check(json.loads(SEAL.read_bytes()) == seal, 'replay mismatch')
    else:
        with SEAL.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(seal, indent=2, sort_keys=True), file=f)


if __name__ == '__main__':
    freeze(list(map(Path, sys.argv[1:3])), Path(sys.argv[3]))
