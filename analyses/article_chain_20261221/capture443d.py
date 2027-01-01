"""443D. Explicit hypothetical ledger, no assumption of observed delivery."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture442c import c, commit, load, seal_digest, require, setup, notice, sequence
from capture442c import Archive, Prepared, bounds, render, LEN
from capture442d import reference
from phase_ledger443d import LedgerPrefix

MODES = ('complete', 'alternate', 'lost')


def trace(row, model):
    end = row['observation_end_s']
    observers = [LedgerPrefix(model) for _ in MODES]
    out = []
    counts = Counter()
    peak = 0
    retired = set()
    updates = iter(sorted(row['mutations'], key=lambda e:e['received_s']))
    m = next(updates, None)
    order = 0
    for t, i, e in sequence(row):
        if i is None:
            for x in observers:
                x.returned(c.ref.ACTORS.index(e['actor']))
            out.append(None)
        else:
            proposals = [x.issue(c.operation(e)) for x in observers]
            out.append(proposals)
            for a,b,d in zip(*proposals, strict=True):
                require(a | b == b and b | d == d)
            # Hypothetical complete ledger, distinct from the retirement
            # consistency condition. No future transition is applied.
            while m is not None and m['received_s'] <= t:
                retired.add(m['from'])
                m = next(updates, None)
            old = notice(row, e)
            live = e['target'] not in retired if c.operation(e) == 'C' else None
            if t < end:
                counts['all'] += 1
                counts['catalog'] += int(live is not None)
                counts['catalog_retired'] += int(live is False)
                counts['catalog_confirmed_alternate'] += int(live is True and order%2 == 0)
                counts['distinct_proposals'] += int(proposals[0] != proposals[-1])
            for x,flag in zip(observers, (live, live if order%2 == 0 else None, None), strict=True):
                x.registered(old, flag)
            order += 1
        peak = max(peak, *(len(x.stream.states) for x in observers))
    for x in observers:
        x.check_end()
    return out, counts, peak


def run():
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    smoke = sys.argv[1] == '--smoke'
    model = setup()[0]
    pins, blocks = [], []
    counter = Counter()
    maximum = 0
    for name, _, row, rec in c.inputs(False):
        out, counts, peak = trace(row, model)
        maximum = max(maximum, peak)
        counter.update(counts)
        pins.append(seal_digest((name, rec['id'], out)))
        blocks.append(zlib.compress(json.dumps(out, separators=(',', ':')).encode(), 1))
        if smoke and len(pins) == 5:
            break
    require(smoke or (len(pins) == 276 and counter['all'] == 204786))
    info = dict(counts=dict(counter), peak=maximum)
    if smoke:
        seal = None
    elif sys.argv[1] == '--collect':
        seal = commit(pins, info, 'seal443d.json')
    else:
        seal = load('seal443d.json')
        require(seal['observations'] == seal_digest(pins) and seal['blocks'] == len(pins))
        require(all(seal[k] == v for k, v in info.items()))

    prepared = Prepared(model, True)
    source = c.inputs(False)
    totals = {}
    for pin, block in zip(pins, blocks, strict=True):
        name, _, row, rec = next(source)
        out = json.loads(zlib.decompress(block))
        require(pin == seal_digest((name, rec['id'], out)))
        for index, mode in enumerate(MODES):
            pair = reference(row, prepared, [p[index] if p else None for p in out])
            for key in ('total', name):
                group = totals.setdefault(key, {})
                total = group.setdefault(mode, [[0]*LEN, [0]*LEN])
                for i in (0, 1):
                    total[i] = list(map(int.__add__, total[i], pair[i]))
    if smoke:
        print(info)
        return
    require(next(source, None) is None)
    data = {k: {m:render(b) for m,b in v.items()} for k,v in totals.items()}
    old = load('results442d.json')
    lost = load('results443c.json')
    for src, groups in data.items():
        require(groups['lost'] == lost[src])
        for key, base in old[src].items():
            for mode in MODES:
                row = groups[mode][key]
                for metric in ('available', 'n'):
                    require(row[metric] == base[metric])
                for metric in ('bound', 'union', 'miss_bound', 'miss_union'):
                    require(all(row[metric][j] <= base[metric][j] for j in (0, 1)))
                base = row
    data['seal'] = seal
    if sys.argv[1] == '--collect':
        with (HERE/'results443d.json').open('x', encoding='utf8', newline='\n') as f:
            json.dump(data, f, sort_keys=True, indent=1)
            f.write('\n')
    require(load('results443d.json') == data)
    print(info, data['total']['complete']['q1'])


if __name__ == '__main__':
    run()
