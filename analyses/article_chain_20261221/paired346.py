"""Paired audit on sealed outcomes. Selective ownership queries have ideal replies."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score346 as s
from score346 import c, H, check
OUT = HERE/'paired346.json'


def sealed(file, number):
    data = file.read_bytes()
    check(H(data) == json.loads((HERE/f'seal{number}.json').read_bytes())['sha256'])
    return json.loads(zlib.decompress(data))


def probe(row):
    """Choose whether to ask before seeing the owner or label."""
    left, right, both = row[3], row[8], row[13]
    one = sum(x != both and x.bit_count() == 1 for x in (left, right))
    return one, both


def choices(row, line):
    one, both = probe(row)
    given = row[line*5+3]
    return (both, given if one == 2 else both,
            given if one and given.bit_count() == 1 else both, given)


def main():
    old, new = sealed(c.g.OUT, 344), sealed(c.DEST, 346)
    check(new['pins'] == c.pins())
    prior = iter(old['older'])
    totals = defaultdict(Counter)
    gates = defaultdict(Counter)
    queries = Counter()
    for name in ('r04', 'r05', 'r06'):
        for rec, store in zip(c.runs(name), new['records'][name], strict=True):
            family, archive, pair = next(prior)
            check(family == 'old' and archive == name)
            masks = [iter(bytes.fromhex(t)[1::6]) for t in pair]
            known, coupled, direct, order = s.reference(rec)
            last, stop, data = store[0]
            check(last == len(order) and not stop)
            buf = bytes.fromhex(data)
            rows = [buf[j:j+25] for j in range(0, len(buf), 25)]
            six = defaultdict(lambda: [Counter() for q in range(6)])
            for j, row in enumerate(rows):
                n, both = probe(row)
                queries['all'] += 1
                queries['two'] += n == 2
                queries['any'] += n > 0
                if j not in known:
                    continue
                lane, q = known[j]
                base = next(masks[lane])
                active = row[lane*5+3]
                check((both | active) == both)
                queries['known'] += 1
                queries['known_two'] += n == 2
                queries['known_any'] += n > 0
                queries['extra_exacts'] += (active == 1 << q and active != both)
                queries['extra_exclusions'] += bool(both & 1 << q) and not active & 1 << q
                vals = (base, row[lane*5], *choices(row, lane))
                for label, x in zip(('old', 'D', 'none', 'two', 'any', 'given'), vals, strict=True):
                    s.add(six[label][q], x, q, base)
            check(all(next(it, None) is None for it in masks))
            for label, table in six.items():
                for q, counter in enumerate(table):
                    totals[label].update(counter)
                    totals[label+'/q'+str(q)].update(counter)
                    totals[name+'/'+label].update(counter)
                if all(t['n'] for t in table):
                    gates[label].update(n=1, passed=all(min(s.gaps(t)) >= 0 for t in table))
    check(next(prior)[0] == 'pair')
    check((totals['old']['exact'], totals['old']['excluded']) == (198396, 641))
    check(totals['given']['exact'] == totals['any']['exact'])
    check(queries['extra_exacts'] == totals['given']['exact'] - totals['none']['exact'])
    check(queries['extra_exclusions'] == totals['given']['excluded'] - totals['none']['excluded'])
    return dict(queries=queries, totals=totals, gates=gates)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = main()
    if sys.argv[1:]:
        with OUT.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(result, indent=2, sort_keys=True)+'\n')
    check(result == json.loads(OUT.read_bytes()))
    print(result['queries'], result['gates'])
    for k in ('old', 'D', 'none', 'two', 'any', 'given'):
        print(k, result['totals'][k])
