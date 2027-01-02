"""Passive replay. Only a trusted three-pair suffix is shared at each boundary."""
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture469 import (sessions, Machine, build, sources, seal_digest, commit,
                        load, require, CHANNELS)
from phase_suffix474c import Suffix

RULES = ('intact', 'last3', 'lost', 'suffix', 'statebit', 'nextbit',
         'flipped', 'exact', 'next')


def observer(table):
    lost = {op: table.start(None).begin(op) for op in table.rows[0]}

    @lru_cache(maxsize=2048)
    def codebook(history):
        return Suffix(table, history)

    @lru_cache(maxsize=65536)
    def estimate(history, state, op):
        b = codebook(history)
        a, v = b.encode(state), b.encode(state, once=True)
        recovered = b.restore(a)
        require(recovered == state)
        current = table.rows[state][op][0]
        masks = (current, table.rows[b.restart][op][0], lost[op], b.union(op),
                 b.union(op, a % 2), b.union(op, v % 2, once=True),
                 b.union(op, (v % 2) ^ int(b.next_width > 0), once=True),
                 table.rows[recovered][op][0], b.answer(v, op))
        require(all(m & current == current for m in masks[2:6]))
        require(masks[-2:] == (current, current))
        return bytes((b.width, b.next_width, *masks))

    def predict(rows, channel):
        states = [0, 0]
        histories = [[], []]
        out = bytearray()
        for i, op, k in rows:
            h, s = histories[i], states[i]
            out.extend(estimate(tuple(h[-3:]), s, op))
            code = None if channel == 'none' or channel == 'fifth' and len(h) % 5 == 0 else k
            states[i] = table.rows[s][op][1].get(code, 0)
            h.append((op, code))
        return bytes(out)
    return predict


def pin(key, rows, labels, rec):
    return seal_digest((key, rows, labels, [a.hex() for a in rec]))


def capture(smoke):
    table = Machine(build([line for _, line in sources()])[0])
    predict = observer(table)
    meta = dict(states=len(table.all), rules=list(RULES), channels=list(CHANNELS))
    pins, records = [], []
    for key, rows, labels, _ in sessions(smoke):
        result = [predict(rows, channel) for channel in CHANNELS]
        pins.append(pin(key, rows, labels, result))
        records.append(result)
    return records, pins, meta


def score(records, pins, smoke):
    counts, widths = defaultdict(Counter), defaultdict(Counter)
    step = 2 + len(RULES)
    for (key, rows, labels, _), rec, digest in zip(sessions(smoke), records, pins, strict=True):
        require(pin(key, rows, labels, rec) == digest)
        for channel, values in zip(CHANNELS, rec, strict=True):
            require(len(values) == step * len(rows))
            previous = [None, None]
            for j, ((i, op, _), q) in enumerate(zip(rows, labels, strict=True)):
                w, v, *masks = values[step*j:step*(j+1)]
                widths[channel][f'{w}/{v}'] += 1
                change = previous[i] is not None and previous[i] != q
                previous[i] = q
                target = 1 << q
                for rule, m in zip(RULES, masks, strict=True):
                    x = counts[f'{channel}/{rule}/q{q}']
                    h, e = int(m == target), int(not m & target)
                    x['n'] += 1
                    x['h'] += h
                    x['e'] += e
                    x['same'] += int(m == masks[0])
                    if v:
                        x['amb'] += 1
                        x['ah'] += h
                        x['ae'] += e
                    if change:
                        x['transitions'] += 1
                        x['th'] += h
                        x['te'] += e
                    if op == 'R':
                        x['reads'] += 1
                        x['held'] += int(m == 32)
                        if q == 5:
                            x['routine_e'] += int(not m & 1)
                            x['both'] += int(h and m == 1)
    return dict(by=counts, widths=widths)


def audit(d, smoke=False):
    for x in d['by'].values():
        require(0 <= x['h'] + x['e'] <= x['n'] and x.get('both', 0) == 0)
    if smoke:
        return
    base = load('results469.json')['by']
    require(len(d['by']) == len(CHANNELS) * len(RULES) * 6)
    for k, x in d['by'].items():
        channel, rule, phase = k.split('/')
        intact = base[f'{channel}/intact/{phase}']
        if rule in ('intact', 'last3', 'lost', 'next', 'exact'):
            ref = base[k] if k in base else intact
            require(all(x.get(name, 0) == count for name, count in ref.items()))
        if rule in ('suffix', 'statebit', 'nextbit'):
            require(x['e'] <= intact['e'] and x['h'] <= intact['h'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results474c.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal474c.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal474c.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal474c.json') if create else load('seal474c.json')
        require(seal['blocks']==len(pins)==216 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
