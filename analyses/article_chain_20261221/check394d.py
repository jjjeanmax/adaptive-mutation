"""Recheck aggregate balances and both unknown codes without a class partition."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from calibration369 import fit, digest, require, a, Stream, verify_or_write
from phase_response_branches import ResponseBranches


def balances():
    doc = json.loads((HERE/'results394d.json').read_bytes())
    seal = json.loads((HERE/'seal394d.json').read_bytes())
    require(seal['summary'] == doc['seal'])
    require(seal['blocks'] == 1 and doc['seal']['blocks'] == 60)
    old_doc = json.loads((HERE/'results369.json').read_bytes())
    require(doc['archives'] == old_doc['archives'])
    arms = ('old', 'union', 'wide')
    metrics = ('correct', 'excluded', 'lost', 'rescued')
    checks = Counter()
    for part in ('primary', 'pooled'):
        for name, sheet in doc[part].items():
            for key, row in sheet.items():
                tag, arm = key.split('/')
                n, old = row['n'], sheet[tag+'/old']
                require(0 <= row['correct'] + row['excluded'] <= n == old['n'])
                require(row['correct'] + row['lost'] == old['correct'] + row['gained'])
                require(row['excluded'] + row['rescued'] == old['excluded'] + row['new_exclusions'])
                if arm in ('union', 'wide'):
                    require(row['excluded'] <= sheet[tag+'/full']['excluded'])
                    require(row['correct'] <= sheet[tag+'/full']['correct'])
                if arm == 'wide':
                    require(not (row['gained'] or row['new_exclusions']))
                if name == 'both':
                    for k, count in row.items():
                        require(count == sum(doc[part][arc].get(key, Counter())[k]
                                             for arc in ('r04', 'r05')))
                elif part == 'primary' and arm in ('old', 'full'):
                    plan = 'full' if arm == 'full' else 'no_status'
                    original = old_doc['totals'][name+'/'+plan+'/replicated/'+tag]
                    require(all(row[k] == original[k] for k in ('n', 'correct', 'excluded')))
                if tag == 'all':
                    for k, count in row.items():
                        require(count == sum(sheet['q'+str(q)+'/'+arm][k] for q in range(6)))
                checks['cells'] += 1
    for name, tags in doc['offsets'].items():
        for tag, offsets in tags.items():
            require(len(offsets) == 32)
            for i, series in enumerate(zip(*offsets, strict=True)):
                key, metric = tag+'/'+arms[i//4], metrics[i%4]
                require(series[0] == doc['primary'][name][key][metric])
                require(sum(series) == doc['pooled'][name][key][metric])
                checks['columns'] += 1
    return checks


def direct_pair():
    source, table = fit()
    seal = json.loads((HERE/'seal394d.json').read_bytes())['summary']
    require(seal['tables'] == digest([sorted((repr(k), v) for k, v in t.items()) for t in table]))
    seq = [a.request(op) for op in 'OXGG']
    union = [0] * len(seq)
    combinations = set()
    for first in range(100, 600):
        for second in range(100, 600):
            ref = Stream(source, table)
            out = []
            for i, args in enumerate(seq):
                value = ref.issue(i, *args)
                out.append(value)
                union[i] |= value
                ref.finish((first, second, 200, 200)[i])
            combinations.add(tuple(out))
    stream = ResponseBranches(source, table).stream()
    for i, args in enumerate(seq):
        require(stream.issue(i, *args) == union[i])
        stream.finish(None if i < 2 else 200)
    return dict(pairs=500*500, prefixes=len(seq), distinct=len(combinations))


if __name__ == '__main__':
    require(not sys.argv[1:])
    counts = balances()
    result = dict(balances=counts, exhaustive=direct_pair())
    print(result)
    verify_or_write('check394d.json', result)
