"""Independent frequency baseline and post-hoc loss sensitivity, depth three only.

The only labelled learning data are the train partitions of R04 and R05.
A shift is common to both lines. 'relative' offsets the 403 shift per record;
'absolute' applies the same initial offset to every record. These are repeated
projections of the same observations, not extra independent tests.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture403 import records, require, a
from calibrate364 import read_set


def hidden(residue, size):
    # residue refers to the current request. Only the preceding codes are used.
    return tuple((residue-distance) % 32 < 4 for distance in range(size, 0, -1))


PATTERNS = []
for length in range(4):
    masks = defaultdict(list)
    for residue in range(32):
        masks[hidden(residue, length)].append(residue)
    PATTERNS.append(masks)


def views(current, previous):
    for missing, residues in PATTERNS[len(previous)].items():
        prior = tuple((op, None if hide else code)
                      for (op, code), hide in zip(previous, missing, strict=True))
        # Residue zero always observes the full preceding history at depth <= 3.
        yield (current, prior), residues


def train():
    counts = defaultdict(Counter)
    totals = [0]*12
    names = set()
    for source, *_, lines in read_set('train'):
        names.add(source)
        require(source in ('r04', 'r05'))
        for line in lines:
            history = []
            for i, (op, code, q) in enumerate(line):
                for key, residues in views(op, history[-3:]):
                    # One extra full observation in addition to the 32 loss projections.
                    counts[key][q] += len(residues) + (0 in residues)
                history.append((op, code))
                totals[q] += 33
                if i and line[i-1][2] != q:
                    totals[6+q] += 33
    require(names == {'r04', 'r05'} and sum(totals[:6]) == 37936*33)
    require(sum(sum(row.values()) for row in counts.values()) == sum(totals[:6]))
    mode = {k: min(row, key=lambda q: (-row[q], q)) for k, row in counts.items()}
    return mode, dict(n=totals, keys=len(counts), ambiguous=sum(len(r) > 1 for r in counts.values()))


def issue(mode):
    # -1 is the six-phase set on an unseen key (neither a hit nor an exclusion).
    @lru_cache(maxsize=50000)
    def lookup(op, history):
        changed = []
        for key, residues in views(op, history):
            q = mode.get(key, -1)
            if 0 in residues:
                full = q
            elif q != full:
                changed.extend((r, q) for r in residues)
        return full, dict(changed)

    for name, key, lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0] % 32
        predictions = []
        for line in lines:
            history, forecast = [], []
            for _, op, code in line:
                forecast.append(lookup(op, tuple(history[-3:])))
                history.append((op, code))
            predictions.append(forecast)
        yield name, key, shift, predictions


def update(group, tags, q, guess):
    for tag in tags:
        cnt = group[tag]
        cnt[0] += 1
        cnt[1] += int(q == guess)
        cnt[2] += int(guess != -1 and q != guess)


def measure(mode):
    baseline = {k: defaultdict(lambda: [0, 0, 0]) for k in ('full', 'loss')}
    delta = {k: [[[0, 0] for _ in range(12)] for _ in range(32)]
             for k in ('absolute', 'relative')}
    seen = 0
    for (name, key, shift, rows), (source, uid, labels) in zip(issue(mode), records(True), strict=True):
        require((name, key) == (source, uid))
        seen += 1
        for side, (guesses, truth) in enumerate(zip(rows, labels, strict=True)):
            for i, ((full, changes), q) in enumerate(zip(guesses, truth, strict=True)):
                tags = ['all', name, f'q{q}']
                if not side:
                    tags.append('routine')
                switch = i > 0 and truth[i-1] != q
                if switch:
                    tags.extend(('switch', f'to_q{q}', name+'_switch'))
                update(baseline['full'], tags, q, full)
                update(baseline['loss'], tags, q, changes.get((i+shift) % 32, full))
                # Start every shift from the full-code result. Apply changes only
                # for residues giving another response, including unseen histories.
                for residue, guess in changes.items():
                    dh = int(q == guess) - int(q == full)
                    de = int(guess not in (-1, q)) - int(full not in (-1, q))
                    for kind, offset in (('absolute', 0), ('relative', shift)):
                        difference = delta[kind][(residue-i-offset) % 32]
                        for index in ((q, q+6) if switch else (q,)):
                            difference[index][0] += dh
                            difference[index][1] += de
    require(seen == 276)
    counts = {k: {tag: dict(n=n, correct=h, excluded=e) for tag, (n,h,e) in group.items()}
              for k, group in baseline.items()}
    return counts, delta


def summarize(counts, delta):
    order = [prefix + str(q) for prefix in ('q', 'to_q') for q in range(6)]
    n = [counts['full'][tag]['n'] for tag in order]
    require(sum(n[:6]) == 202466 and sum(n[6:]) == 3005)
    result = dict(order=order, n=n)
    for kind, shifts in delta.items():
        rows = []
        for offset, values in enumerate(shifts):
            hit = [counts['full'][k]['correct'] + x[0] for k, x in zip(order, values, strict=True)]
            err = [counts['full'][k]['excluded'] + x[1] for k, x in zip(order, values, strict=True)]
            require(all(0 <= h and 0 <= e and h+e <= m for m,h,e in zip(n,hit,err,strict=True)))
            if kind == 'relative' and offset == 0:
                require(hit == [counts['loss'][tag]['correct'] for tag in order])
                require(err == [counts['loss'][tag]['excluded'] for tag in order])
            fail80 = [k for k,m,h in zip(order,n,hit,strict=True) if 5*h < 4*m]
            fail5 = [k for k,m,e in zip(order,n,err,strict=True) if 20*e > m]
            rows.append(dict(shift=offset, correct=hit, excluded=err, below80=fail80, above5=fail5))
        result[kind] = rows
    return result


def main():
    require(a.BASE.drive.upper() == 'F:')
    model, training = train()
    counts, delta = measure(model)
    source = json.loads((HERE/'results424c.json').read_bytes())
    require(source['seal'] == json.loads((HERE/'seal424c.json').read_bytes()))
    require(all(v == source['training']['3'][k] for k,v in training.items()))
    for arm, groups in counts.items():
        require(groups == source['groups'][arm]['3/mode'])
        print(arm, len(groups), 'verified', groups['all'], groups['switch'])
    result = summarize(counts, delta)
    target = HERE/'shifts424c.json'
    if target.exists():
        require(json.loads(target.read_bytes()) == result)
    else:
        with target.open('x', encoding='utf-8', newline='\n') as out:
            json.dump(result, out, sort_keys=True, indent=1)
            out.write('\n')
    for kind in ('absolute', 'relative'):
        rows = result[kind]
        passed = sum(not r['below80'] and not r['above5'] for r in rows)
        print(kind, passed, 'of 32 pass all thresholds')
        for i, (k, m) in enumerate(zip(result['order'], result['n'], strict=True)):
            print(k, min(r['correct'][i] for r in rows), max(r['excluded'][i] for r in rows), m)


if __name__ == '__main__':
    main()
