"""Join the sealed support estimates to labels and compare changes against both controls."""
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
import measure134b as m
from measure134b import HERE, SIZES, a, z, require, sha
from score134 import evaluate


def join(folder, archive, mode):
    stem = archive + '_' + mode + '134b_trace'
    pin = z.read('pins134b')[stem + '.json']
    require(sha(HERE / (stem + '.json')) == pin, 'archive seal')
    raw = z.read(stem)
    meta = m.pins(archive, mode)
    require(raw['meta'] == meta, 'broken link')
    rules = tuple(meta['inputs'] + meta['outputs'])
    n, last = SIZES[archive]
    series = []
    for (args, expected), entry in zip(m.inputs(folder, archive, mode, meta), raw['runs'], strict=True):
        series.append(m.restore(entry, args, expected))
    require(len(series) == n, 'population')
    if archive == 'r05':
        labels = m.base.val.fit.f.partition(folder, 'test')
    else:
        labels = a.o.earlier.read(folder) if archive == 'r04' else a.runs(folder, 'r06')
    return list(zip(labels, series, strict=True)), last, pin, rules


def score(folder, archive, mode, flags):
    data, last, pin, rules = join(folder, archive, mode)
    doc = dict(archive=archive, mode=mode, sha256=pin, columns=list(rules))
    for key, pad in [('measured', 0), ('delay5', 5000000)]:
        compare = defaultdict(Counter)
        row = evaluate(data, last, archive, pad, rules=rules, compare=compare)
        row['changes_vs_prior'] = compare
        counter = Counter()
        for cell in compare.values():
            for pair, n in cell.items():
                source, target = pair.split('/')
                require('uncertain' in (source, target), 'unplanned replacement')
                counter[source] -= n
                counter[target] += n
        for field in ('correct', 'wrong', 'uncertain', 'absent'):
            observed = sum(sign*row['results'][name]['totals']['application'].get(field, 0)
                           for sign, name in [(1, 'combined'), (-1, 'prior')])
            require(counter[field] == observed, 'pair counts')
        doc[key] = row
        print(archive, mode, key, row['passed'], row['results']['combined']['all_passed'],
              dict(counter), flush=True)
    z.stats.write(archive + '_' + mode + '134b_result', doc, flags)


if __name__ == '__main__':
    folder, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']) and mode in a.m.MODES, 'arguments')
    with localcontext() as ctx:
        ctx.prec = 60
        for archive in SIZES:
            score(Path(folder), archive, mode, flags)
