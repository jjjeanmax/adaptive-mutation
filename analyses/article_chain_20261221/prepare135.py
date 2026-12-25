"""Fit and choose two separate frequency rules on r05 development only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import ownership108 as ref

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_request_context import Reading, Prefix, EventEstimator, HEADS, CONTROLS, check

MODEL = 'context135'
N = (2, 6)*len(CONTROLS)


def pack(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode('ascii')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def read(stem):
    return json.loads((HERE/(stem+'.json')).read_bytes())


def save(stem, data, flags):
    path = HERE/(stem+'.json')
    check(flags in ([], ['--write']))
    if flags:
        with path.open('xb') as f:
            f.write(pack(data)+b'\n')
    check(pack(read(stem)) == pack(data))
    print(stem, digest(path), flush=True)


def partition(root, name):
    if name == 'r04':
        import phase_archive82 as earlier
        return earlier.read(root)
    if name == 'r06':
        return ref.runs(root, name)
    rows = ref.runs(root, 'r05')
    groups = {part: {r['family'] for r in rows if r['split']==part}
              for part in ('train','validation','test')}
    check(len(set.union(*groups.values())) == 54 and all(len(g)==18 for g in groups.values()))
    result = [r for r in rows if r['split']==name]
    check(len(result)==36)
    return result


def events(row):
    # The identifier is kept outside the observation and is used only by the verifier.
    stop = row['observation_end_s']
    seq = [(e['received_s'], i, e) for i, e in enumerate(row['events'])
           if e['source']=='http' and e['received_s']<stop]
    return sorted(seq)


def encode(e, service, obj):
    t = e['target']
    k = (t,e['path'])
    return Reading(round(e['received_s']*1e9), service.setdefault(t,len(service)),
                   obj.setdefault(k,len(obj)),e['method'],e['status'])


def targets(record):
    direct = ref.direct(record)
    links = ref.compatibility(direct,record['clients'])
    stamps = [r['time_s'] for r in record['truth']]
    check(stamps==sorted(set(stamps)))
    results = {}
    for i, e in direct.items():
        if e['received_s'] >= record['observation_end_s']:
            continue
        actor = links[i][0]
        j = bisect_right(stamps,e['received_s'])-1
        check(j>=0)
        q = record['truth'][j]['state']
        check(q in range(6))
        results[i] = (ref.ACTORS.index(actor) if actor in ref.ACTORS else None, q)
    return results


def train(rows):
    table = {name:[defaultdict(Counter) for _ in range(9)] for name in HEADS}
    sizes = Counter()
    for r in rows:
        gold = targets(r)
        p, s, o = Prefix(), {}, {}
        for _, i, e in events(r):
            vector = p.update(encode(e,s,o),complete=True)
            check(vector is not None)
            if i not in gold:
                continue
            for name, y in zip(HEADS,gold[i],strict=True):
                if y is None:
                    continue
                sizes[name] += 1
                for level, key in enumerate(vector):
                    table[name][level][key][y] += 1
    weights = {}
    for name, n in zip(HEADS,N[:2]):
        weights[name] = [[(k,tuple(c[i] for i in range(n))) for k,c in sorted(t.items())
                          if c.total()>=10] for t in table[name]]
    return weights, sizes


def freeze(v):
    return tuple(map(freeze,v)) if isinstance(v,list) else v


def load(model):
    return EventEstimator({k:freeze(v) for k,v in model['weights'].items()})


def calibrate(rows, weights):
    model = EventEstimator(weights)
    cases = [Counter() for n in N]
    for r in rows:
        model.reset()
        gold = targets(r)
        s, o = {}, {}
        for _,i,e in events(r):
            pred = model.update(encode(e,s,o), complete=True, cutoffs=(0,)*len(N))
            check(model.prefix.valid)
            if i in gold:
                for h,(guess,conf) in enumerate(pred):
                    y = gold[i][h%2]
                    if y is not None:
                        cases[h][y,guess,conf] += 1
    answers = []
    for n, rows in zip(N, cases):
        for cutoff in list(range(500000,1000001,10000))+[1000001]:
            counts = [[0,0,0] for _ in range(n)]
            for (y,guess,conf),freq in rows.items():
                counts[y][0] += freq
                if conf >= cutoff and guess != n:
                    counts[y][1 if y==guess else 2] += freq
            if all(total and 20*wrong<=total for total,_,wrong in counts):
                answers.append(dict(cutoff=cutoff, counts=counts))
                break
    check(len(answers)==len(N))
    return answers


def pins():
    paths = [HERE/name for name in ('prepare135.py','PLAN135.md','ownership108.py')]
    return {p.name:digest(p) for p in paths+[LAB/'phase_request_context.py']}


def prepare(root):
    weights,sizes = train(partition(root,'train'))
    vals = calibrate(partition(root,'validation'),weights)
    return dict(archive=ref.ARCHIVES['r05'][1],files=pins(),weights=weights,
                train=sizes, validation=vals,columns=[m+'_'+h for m in CONTROLS for h in HEADS])


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    result = prepare(Path(root))
    print(result['train'], [v['cutoff'] for v in result['validation']])
    save(MODEL,result,flags)
