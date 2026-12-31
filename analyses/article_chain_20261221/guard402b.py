"""Post hoc safeguard using only already sealed projections, not a new experiment."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from score402 import score
from phase_request_graph402 import refine


def protect(base, graph):
    """Preserve any routine possibility admitted by the original observer."""
    answer = refine(base, graph)
    return base if base & 1 and not answer & 1 else answer


def check_rule():
    for x in range(1, 64):
        for y in range(1, 64):
            z = protect(x, y)
            c.require(z in (x, y) and z & x == z)
            c.require(z == x or x.bit_count() > 1)
            c.require(not x & 1 or z & 1)


def paired(row):
    # Score the old control and the new safeguard side by side.
    old, repeat, prev, _, graph = row[:5]
    c.require(all(bool(x) == bool(y) for x, y in zip(prev, graph, strict=True)))
    safe = tuple(protect(x, y) if x else 0 for x, y in zip(prev, graph, strict=True))
    return old, repeat, prev, safe


def examples():
    # Synthetic client changes, all replies 200. No truth or owner used to issue.
    t, _ = c.training()
    params = c.fit()
    g = t.freeze()
    examples = {}
    for ops in ('GGC', 'GC', 'GDDDGGC'):
        s = c.Parallel(g)
        control = c.Observer(*params)
        seq = []
        for j, op in enumerate(ops):
            prev = control.issue_at(2*j+1, 'GET', op)[-1].masks[0]
            current = s.issue(op)[0]
            seq.append([prev, current, protect(prev, current)])
            s.observe(200)
            control.observe(200)
            control.return_at(2*j+2, 0, 200)
            s.returned(0, 200)
        examples[ops] = seq
    return examples


if __name__ == '__main__':
    check_rule()
    checks = examples()
    print(checks, flush=True)
    if sys.argv[1:] == ['--examples']:
        sys.exit()
    c.require(not sys.argv[1:])
    rows = list(c.records())
    seal = rows.pop()
    c.require(seal == json.loads((HERE/'seal402.json').read_bytes())['summary'])
    transformed = ((name, sub, row, rec, {i: paired(v) for i, v in out.items()})
                   for name, sub, row, rec, out in rows)
    r = score(transformed, seal, ('plain', 'repeat', 'prev', 'protect'))
    original = json.loads((HERE/'results402.json').read_bytes())
    c.require(r['counts'] == original['counts'])
    for name, archive in r['archives'].items():
        for key, items in archive.items():
            c.require(items['prev'] == original['archives'][name][key]['prev'])
            if key.startswith('actual'):
                continue
            c.require(items['protect']['loss'] == 0)
            if key in ('routine', 'q0', 'prep'):
                c.require(items['protect']['added'] == 0)
    result = dict(examples=checks, source=seal['forecasts'], archives={
        name: {key: items['protect'] for key, items in archive.items()}
        for name, archive in r['archives'].items()
    }, passed={name: r['transition_records'][name+'/protect'] for name in r['archives']})
    c.verify_or_write('results402b.json', result)
    print(result['archives']['r06']['transition'])
