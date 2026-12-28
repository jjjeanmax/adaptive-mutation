"""Verify published counts and risk summaries without opening GUIDE.

The bins establish bounds on the Brier score, not its exact value. The
organization mean and ordering of individual cases require raw replay.
"""
from hashlib import sha256
import json
from math import fsum, isclose
from pathlib import Path


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
CLASSES = ('TP', 'BP')
RISKS = ('brier', 'macro_brier', 'ece')
SAMPLES = {'pairs': 1054, 'trim': 767}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def close(x, y):
    return isclose(x, y, rel_tol=1e-12, abs_tol=1e-12)


def table(record, sizes):
    matrix = record['matrix']
    check(set(matrix) == set(sizes), 'class coverage')
    expected = {}
    for truth, size in sizes.items():
        row = matrix[truth]
        check(row.keys() <= {'TP', 'BP', 'uncertain', 'n'} and
              all(type(x) is int and x >= 0 for x in row.values()), 'matrix entries')
        check(sum(row.values()) == 2*size and row['n'] == size, 'row sum')
        if truth in CLASSES:
            opposite = 'BP' if truth == 'TP' else 'TP'
            expected[truth] = (row.get(truth, 0) >= (4*size+4)//5 and
                               row.get(opposite, 0) <= size//20)
    check(expected == record['gates'], '80/5 gates')


def counts(row, keys, n):
    check(set(row) <= set(keys) and sum(row.values()) == n and
          all(type(v) is int and v >= 0 for v in row.values()), 'partition')
    return tuple(row.get(k, 0) for k in keys)


def pair_totals(row, n):
    check(row['n'] == n, 'pair population')
    table(row, dict.fromkeys(CLASSES, n))
    right, wrong, tie = counts(row['order'], ('right','wrong','tie'), n)
    labels = ('correct','reverse','same','uncertain')
    good, bad, same, _ = counts(row['strict'], labels, n)
    fg, fb, fs, fu = counts(row['forced'], labels, n)
    check(good <= fg <= right and bad <= fb <= wrong and
          same <= fs and tie <= fs and fu == 0, 'score order and strict/forced decisions')
    # Feasibility of a 3 x 3 joint table given both marginal tables.
    a,b,c,d = (row['matrix'][y].get(z, 0) for y in CLASSES for z in CLASSES)
    lo = max(0, same-b+bad, same-d+good)
    hi = min(same, a-good, c-bad)
    check(lo <= hi and n-a-b-c-d+good+bad+same >= 0, 'infeasible paired margins')


def subset(smaller, bigger):
    check(all(v <= bigger.get(k, 0) for k,v in smaller.items()), 'invalid subset')


def risk(row, sizes):
    r = row['risk']
    bins = r['bins']
    n = sizes['TP'] + sizes['BP']
    check(len(bins) == 10 and n == r['n'] and 0 < r['orgs'] <= n, 'risk coverage')
    check(all(0 <= r[k] <= 1 for k in RISKS), 'probability metric range')
    lowest, highest, calibration = [], [], []
    forced = tp = bp = 0
    for j, b in enumerate(bins):
        y, m, p = b['actual'], b['n'], b['sum_prob']
        check(type(y) is int and type(m) is int and 0 <= y <= m and
              j*m-1e-8 <= 10*p <= (j+1)*m+1e-8, 'calibration bin')
        tp += y
        bp += m-y
        forced += y if j >= 5 else m-y
        calibration.append(abs(p-y))
        lowest.append((y*(9-j)**2+(m-y)*j**2)/100)
        highest.append((y*(10-j)**2+(m-y)*(j+1)**2)/100)
    check((tp,bp,forced) == (sizes['TP'], sizes['BP'], r['forced_correct']), 'forced accuracy')
    check(close(fsum(calibration)/n, r['ece']), 'ECE')
    check(fsum(lowest)-1e-8 <= n*r['brier'] <= fsum(highest)+1e-8, 'Brier bounds')
    for truth in CLASSES:
        for label, edge in (('BP',bins[0]), ('TP',bins[-1])):
            available = edge['actual'] if truth == 'TP' else edge['n']-edge['actual']
            check(row['matrix'][truth].get(label,0) <= available, 'strict vs outer bin')


def historical(local, old):
    previous = old['methods']['local']
    for k in (*RISKS, 'n', 'orgs', 'forced_correct'):
        check(close(local['risk'][k], previous['risk'][k]), '217B '+k)
    for a,b in zip(local['risk']['bins'], previous['risk']['bins'], strict=True):
        check(all(close(a[k], b[k]) for k in ('n','actual','sum_prob')), '217B bins')
    for key, prev in (('pairs','pairs'), ('trim','without_leaders')):
        forced = old[prev]['results']['local']['forced']
        check(all(v == forced.get(k,0) for k,v in local[key]['forced'].items()), '217B pairs')
    # 217B withheld singletons when falling back to other organizations.
    for y, row in previous['tables']['plain'].items():
        subset({k:row.get(k,0) for k in CLASSES}, local['matrix'][y])


def verify(result):
    lock = (HERE/'sealed291.json').read_bytes().replace(b'\r\n', b'\n')
    check(sha256(lock).hexdigest() == result['seal'] ==
          '708c2a4adee0875da98b6230b158433bd3fd493d38306d7cf2a4e2e3cdd97d07', 'seal')
    seal = json.loads(lock)
    previous = json.loads((HERE/'sealed217b.json').read_bytes())
    old = json.loads((HERE/'score217b.json').read_bytes())
    for key in ('matching','pairs','source','target','cases','orgs'):
        check(seal[key] == previous[key], '217B sealed inputs')
    for name, digest in seal['code'].items():
        folder = LAB if name.startswith('phase_') else HERE
        if name == 'guide.py':
            folder = HERE/'outside_outcomes'/'soc65'
        raw = (folder/name).read_bytes().replace(b'\r\n', b'\n')
        check(sha256(raw).hexdigest() == digest, 'code '+name)
    check(result['cases'] == old['cases'] and sum(result['cases'].values()) ==
          seal['cases'] == 723548, 'population')
    comp = result['composition']
    check(comp == old['composition'] and
          sum(comp['ordered'].values()) == seal['pairs'] == 122078 and
          comp['ordered']['TP_BP'] + comp['ordered']['BP_TP'] == comp['mixed'] == 1054 and
          comp['mixed']-comp['peak'] == comp['remaining'] == 767, 'pair composition')
    check(set(result['lag']) == set(seal['answers']) == {'1','7'}, 'delay coverage')
    passed = True
    for lag, report in result['lag'].items():
        methods = report['methods']
        check(set(methods) == set(seal['models']), 'models')
        check({m['risk']['orgs'] for m in methods.values()} == {2705}, 'TP/BP organizations')
        for method in methods.values():
            table(method, result['cases'])
            risk(method, result['cases'])
            for key, n in SAMPLES.items():
                pair_totals(method[key], n)
            for key in ('order','strict','forced'):
                subset(method['trim'][key], method['pairs'][key])
            for y in CLASSES:
                subset(method['trim']['matrix'][y], method['pairs']['matrix'][y])
                subset(method['pairs']['matrix'][y], method['matrix'][y])
        historical(methods['local'], old['lag'][lag])
        a, b = methods['activity'], methods['signal']
        checks = {k:a['risk'][k] < b['risk'][k] for k in RISKS}
        for y, other in (('TP','BP'), ('BP','TP')):
            checks[y] = a['matrix'][y].get(other,0) <= b['matrix'][y].get(other,0)
        for sample in SAMPLES:
            x, z = a[sample]['strict'], b[sample]['strict']
            checks[sample] = x['correct'] > z['correct'] and x['reverse'] <= z['reverse']
        check(checks == report['comparison'], 'comparison '+lag)
        passed &= all(checks.values())
    check(result['useful'] is passed, 'joint result')
    return passed


if __name__ == '__main__':
    result = json.loads((HERE/'score291.json').read_bytes())
    print('Aggregate checks passed. Context meets the plan:', verify(result))
