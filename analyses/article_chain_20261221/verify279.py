"""Recount raw masks without importing the predictor or either scorer."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError("evidence mismatch")


def read(name, digest):
    data = (HERE / (name+'.json')).read_bytes().replace(b'\r\n', b'\n')
    check(sha256(data).hexdigest() == digest)
    return json.loads(data)


def decode(item, size):
    raw = zlib.decompress(b64decode(item[0], validate=True))
    check(len(raw) == item[1]*size and sha256(raw).hexdigest() == item[2])
    return [raw[i:i+size] for i in range(0, len(raw), size)]


def compare(rows):
    controls = read('forecasts247e','3a17f02038e15d61d574aae18841dea13e2fd994646a923be492a14dea13faa4')
    check(controls['arms'][1] == 'domain')
    cases = read('ordinary247b','38eb9261b2355fc1308324cdf7a02bf52f41d0397379683062ada9e808e4a620')
    groups = defaultdict(Counter)
    changes = Counter()
    measurements = []
    for i, job in enumerate(cases['runs']):
        width, n, digest, text = controls['records'][f'ordinary247b/{i}/clean']
        history = decode((text,n,digest),width)
        for step, older in zip(job['events'],history,strict=True):
            if step[0] == 'GET':
                measurements.append((job['family'],older[0],older[1]))
    for (family, base, old), v in zip(measurements, rows, strict=True):
        new = v[5]
        for tag in ('all', family):
            groups[tag].update(n=1, equal=int(old == new), both=int(old == new == 1),
                 both_exclude=int(not (old | new) & 1), only_old=int(old == 1 != new),
                 only_new=int(old != 1 == new), same_base=int(base == v[0]),
                 shared_fixes=int(base != 1 and v[0] != 1 and old == new == 1))
        if old != new:
            changes[f'{old}/{new}'] += 1
    return dict(groups=groups,disagreements=changes)


def count(masks, expected):
    y = Counter(n=len(masks), correct=masks.count(1),
                excluded=sum(v % 2 == 0 for v in masks))
    check(all(expected[k] == v for k,v in y.items()))


def verify():
    first = read('forecasts279','d6185f20259c01d52157953f1d239a043582af7b05cbcac15ad0bae822d82a10')
    checked = read('forecasts279_checked','09118c18b7b26ad046943a78ef3d394e2a9bfe7c638c9545e1f83814b1625fd4')
    check(checked['changes'] == {'normal':{}, 'records':{}})
    second = read('forecasts279b','7a976a40bf7605d9133eeb50c47419c1d7af8f356b10d49b9718a1dfda30c1dc')
    score = read('score279b','fa4e3b9787058bfd847822f408d89426e452e603259b1f0e6945015f410f5dc9')
    src = read('ordinary247c','c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db')
    meta = []
    for idx, job in enumerate(src['runs']):
        for c in range(job['cycles']):
            for j in range(sum(e[0] == 'GET' for e in job['events']) // job['cycles']):
                meta.append((idx, c, j))
    check(len(meta) == 675)
    cases = Counter()
    improved = set()
    changed = set()
    for k,item in second['normal'].items():
        raw = decode(item,7)
        prev = decode(first['normal'][k],5)
        for j, arm in [(0,'baseline'),(2,'single'),(4,'support'),(5,'repeated')]:
            count([v[j] for v in raw],score['normal']['cases'][k]['all/'+arm])
        for pos, x, y in zip(meta, raw, prev, strict=True):
            if pos[1] == 0:
                check(x[0] == y[0] and x[5] == y[3])
            if x[0] != 1 and x[5] == 1:
                improved.add(pos)
            if x[5] != y[3]:
                changed.add(pos)
            cases.update(n=1, hits=int(x[5] == 1), prior_hits=int(x[0] == 1),
                         exclusions=int(not x[5] & 1), active=int(x[6]>=2))
    check(cases['n'] == 13500 and len(first['records']) == len(second['records']) == 588)
    positions = 0
    for k, item in second['records'].items():
        for x,y in zip(decode(item,4),decode(first['records'][k],5),strict=True):
            check(x[3] == y[4] == 0 and x[0] == x[1] == x[2] == y[0] == y[3])
            positions += 1
    check(positions == 298312)
    current = decode(second['sensors'],7)
    count([x[5] for x in current],score['sensors']['counts']['all/repeated'])
    return dict(continuous=cases, distinct_improved=len(improved),
                jobs_improved=len({i for i,_,_ in improved}), affected_by_reset=len(changed),
                unchanged_archive=positions, comparison=compare(current))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = json.dumps(verify(), sort_keys=True, indent=2)+'\n'
    path = HERE/'verify279.json'
    if sys.argv[1:]:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    check(path.read_text('utf8') == raw)
    print(raw)
