"""Verify aggregate arithmetic for both replays without reading source traces."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE / (key + '.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def total(rows):
    return [sum(col) for col in zip(*rows, strict=True)]


def verify(a, b):
    for group, prefix, count in (('all', 'q', 2141), ('first', 'first', 143)):
        for t in (a, b):
            check(t[group][0] == count)
            check(t[group] == total([t[prefix + str(q)] for q in range(6)]))
    for label, row in b.items():
        prev = a[label]
        n, full, simple, exact, short, long, se, ee, de, ue = row
        check(prev[:2] == [n, full] and n >= full >= exact >= simple >= prev[3])
        check(se == ee == prev[5] == prev[10] == 0)
        check(short + de <= n and long + ue <= n)
        check(prev[2] == full + prev[6] - prev[7] == prev[3] + prev[9])
        check(full == prev[3] + prev[8])
    for key, sub in (('all', 'truncated'), ('first', 'truncated_first'),
                     ('extra', 'extra_shortened')):
        if key not in b:
            continue
        v, w = b[key], b.get(sub, [0] * len(b[key]))
        check(w[0] <= v[0] and w[3] - w[2] == v[3] - v[2])
        check(w[2] == a.get(sub, [0] * len(a[key]))[3])
        check(v[1] - w[1] == v[2] - w[2])


def main():
    a, b = read('results387'), read('results387b')
    for s, suffix in ((a, ''), (b, 'b')):
        seal = read('seal387' + suffix)
        payload = json.dumps(seal, sort_keys=True, separators=(',', ':')).encode()
        check(hashlib.sha256(payload).hexdigest() == s['seal'])
        check(len(seal['records']) == 24)
        check(set(s['clean']) == set('0 1 2 4 8 16 32'.split()))
        check(set(s['bursts']) == {'2', '8'})
    check(a['control'] == dict(n=48, reset=3, resume=63))
    for d, t in b['clean'].items():
        verify(a['clean'][d], t)
        check(t['extra'][:2] == [632, 205])
        check(t['all'][1] == 2045 and t['first'][1] == 25)
        print(d, 'extra singles over flag', t['all'][3] - t['all'][2])
    for d, rows in b['bursts'].items():
        check(len(rows) == 32)
        for t, u in zip(a['bursts'][d], rows, strict=True):
            verify(t, u)
        check(all(t['first'][2] == t['first'][3] for t in rows))
        print(d, 'all shifts', total([t['all'] for t in rows]))
        print('first min/max', min(t['first'][3] for t in rows),
              max(t['first'][3] for t in rows))
    print('OK')


if __name__ == '__main__':
    main()
