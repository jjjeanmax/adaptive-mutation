"""Post hoc comparison on the same positions and masks as transfer429.

The previous request type is visible even on a missing response. Ordinary
code cannot detect a hidden conflict. Its forecast is the existing baseline.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import os
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from transfer429 import PIN, SHIFTS, archive, digest, fit, predict, read_set, require, a


def reproduce():
    require(a.BASE.drive.upper() == 'F:')
    source, table = fit()
    raw, _ = archive(False)
    forecasts = []
    for j, lines in raw.items():
        for side, line in enumerate(lines):
            n = max((i+2 for i, (_, code) in enumerate(line) if code == 409), default=0)
            if n:
                for s in SHIFTS:
                    forecasts.extend((j, side, s, *p) for p in predict(source, table, line[:n], s))
    require(digest(forecasts) == PIN)
    return forecasts, raw


def majority(counter):
    maximum = max(counter.values(), default=0)
    # A tie retains all maximizers. No observations means no narrowing.
    return sum(1 << q for q, n in counter.items() if n == maximum) or 63


def train():
    by_type = defaultdict(Counter)
    for *_, lines in read_set('train'):
        for line in lines:
            for (op, code, _), (_, _, q) in zip(line, line[1:]):
                if code == 409:
                    by_type[op][q] += 1
    require(sum(sum(c.values()) for c in by_type.values()) == 31)
    return {op: majority(c) for op,c in by_type.items()}


def score():
    reference = json.loads((HERE/'transfer429.json').read_bytes())
    require(reference['seal']['forecasts'] == PIN)
    direct = train()
    forecasts, raw = reproduce()
    data, _ = archive(True)
    totals = defaultdict(lambda: defaultdict(Counter))
    by_type = defaultdict(Counter)
    offsets = Counter()
    for j, side, s, i, prior, answers in forecasts:
        line = data[j][side]
        old, code, last = line[i-1]
        q = line[i][2]
        require(code == 409 and raw[j][side][i-1] == (old,code))
        tag = 'full' if s is None else str(s)
        hidden = s is not None and (i-1+s) % 32 < 4
        base, _, _, early, perfect, _ = answers
        visible = 2 if not hidden and prior != 1 else base
        require(visible == (base if hidden else perfect))
        bit = 1 << q
        if s is None:
            by_type[old][q] += 1
        if hidden:
            offsets[j,side,i] += 1
        op_class = direct.get(old, 63)
        arms = dict(base=base, code=visible, perfect=perfect, previous=prior,
                    direct=base if hidden else 2, op=base if hidden else op_class,
                    ideal_op=op_class)
        groups = ['all','switch' if last != q else 'same', 'routine' if not side else 'other']
        if hidden:
            groups.append('hidden')
        for group in groups:
            c = totals[tag][group]
            c.update(n=1, hidden=int(hidden), code_signal=int(not hidden and early is not None),
                     recovered_signal=int(hidden and early is not None),
                     extra=int(perfect == bit and visible != bit),
                     lost=int(perfect != bit and visible == bit),
                     removed=int(not (visible & bit) and bool(perfect & bit)),
                     added=int(not (perfect & bit) and bool(visible & bit)))
            for key, mask in arms.items():
                c[key+'_exact'] += int(mask == bit)
                c[key+'_excluded'] += int(not (mask & bit))
    require(len(offsets) == 130 and set(offsets.values()) == {4})
    for tag, groups in totals.items():
        for group, c in groups.items():
            require(c['perfect_exact'] == c['code_exact'] + c['extra'] - c['lost'])
            require(c['perfect_excluded'] == c['code_excluded'] + c['added'] - c['removed'])
            name = tag + '/' + ('transition' if group == 'switch' else group)
            if name in reference['counts']:
                for key, arm in (('base','base'), ('perfect','fallback')):
                    values = reference['counts'][name][arm]
                    require(values[:3] == [c['n'], c[key+'_exact'], c[key+'_excluded']])
        for f in groups['all']:
            require(groups['all'][f] == groups['same'][f] + groups['switch'][f])
            require(groups['all'][f] == groups['routine'][f] + groups['other'][f])
        require(groups['all']['n'] == 130 and groups['routine']['n'] == 13)
    # Independent identity using stored aggregates only on shift 13.
    components = reference['counts']
    for ix, field in ((1,'code_exact'),(2,'code_excluded')):
        require(totals['13']['all'][field] == components['13/visible']['fallback'][ix]
                + components['13/hidden']['base'][ix])
    return dict(seal=PIN, learned=direct, by_type=by_type,
                upper=sum(max(c.values()) for c in by_type.values()), counts=totals)


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--write']))
    if os.name == 'nt':
        import ctypes
        require(ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1), 0x40))
    elif hasattr(os, 'nice'):
        os.nice(10)
    doc = score()
    path = HERE/'loss429.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(digest(json.loads(path.read_bytes())) == digest(doc))
    print('Verified', len(doc['counts']), 'conditions')
