"""Independent, read-only 348 check via exhaustive sixth-unit utility weights."""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from random import Random
import json
import zlib

ROOT = Path("G:/dissertation/Lab02/series348")
HERE = Path(__file__).resolve().parent
NAMES = "none last frequency overpay fixed vary one_error half sender prefix3 exact".split()
ROLES = (1, 8, 32)
FULL = sum(ROLES)


def read(name, digest):
    data = (ROOT / name).read_bytes()
    assert sha256(data).hexdigest() == digest
    return json.loads(zlib.decompress(data))["rows"]


@lru_cache(maxsize=16384)
def fits(rows, selected, axis, tolerance):
    # Every boundary lies on this grid: an integer divided by 1, 2 or 3.
    result = set()
    for w in range(6, 49):
        def reward(i):
            return (w * i[axis] if axis else 0) - 6*i[0]
        if max(map(reward, rows)) <= reward(selected) + 6*tolerance:
            result.add(w)
    return result


@lru_cache(maxsize=2048)
def reconstruct(view):
    freq, paid = [0, 0], [0, 0]
    masks = [0]*len(NAMES)
    for offers, accepted, selected in view:
        x = offers[selected]
        minimum = min(offers[i][0] for i in accepted)
        for j in (1, 2):
            freq[j-1] += x[j]
            paid[j-1] += x[0] > minimum+1 and all(
                x[j] > offers[i][j] for i in accepted if offers[i][0] == minimum)
    for axis, bit in enumerate(ROLES):
        strict, relaxed, sender = [], [], []
        for offers, accepted, selected in view:
            x = offers[selected]
            rows = tuple(offers[i] for i in accepted)
            strict.append(fits(rows, x, axis, 0))
            relaxed.append(fits(rows, x, axis, 1))
            sender.append(fits(offers, x, axis, 1))
        ignore_one = any(set.intersection(*(relaxed[:j] + relaxed[j+1:]))
                         for j in range(len(relaxed)))
        for j, choice in enumerate((True, relaxed[-1], False, False,
                                    set.intersection(*relaxed), all(relaxed),
                                    ignore_one, set.intersection(*relaxed[::2]),
                                    set.intersection(*sender), set.intersection(*relaxed[:3]),
                                    set.intersection(*strict))):
            if choice:
                masks[j] |= bit
    for j, counts in enumerate((freq, paid), 2):
        masks[j] = sum(bit for v, bit in zip(counts, ROLES[1:]) if v == max(counts)) if any(counts) else 1
    return tuple(m or FULL for m in masks)


def check():
    pre = read('commands.z', 'ecdb8880729d8f1d7f96240cd8b9b3e7a239b11225d090fe7e5c524d2682058c')
    post = read('delivered.z', '13093971b3788425a9858be1e28a546c585f4408da277730074e6eb51a06410e')
    expected = json.loads((HERE / 'results348.json').read_bytes())
    assert len(pre) == len(post) == expected['observations'] == 1408
    groups, batches, transitions = defaultdict(Counter), defaultdict(dict), defaultdict(Counter)
    extras = Counter()
    clocks = defaultdict(list)
    checkpoints = {}
    alternatives, acceptances = {}, {}
    last = 0
    for (records, original, start, cutoff, at, read_time, done), outcome in zip(pre, post, strict=True):
        assert len(records) == 6 and last <= start <= cutoff <= at <= read_time <= done
        last = done
        arrivals = [x[0] for x in records]
        assert start <= arrivals[0] and arrivals == sorted(arrivals) and arrivals[-1] < cutoff
        clocks['available'].append(len(records))
        clocks['gap'].append(read_time - at)
        clocks['duration'].append(at - start)
        view = tuple((tuple(map(tuple, alternatives_)), tuple(allowed), pick)
                     for _, alternatives_, allowed, pick in records)
        answers = reconstruct(view)
        assert tuple(original) == answers
        c, s, r, mode, axis, action, (doc, sink, used, w) = outcome
        assert w == 2 + c%6 and len(sink) == 7
        assert action == ((axis+1)%3 if mode=='switch' else axis)
        pair = c, s, r, axis, mode
        assert pair not in checkpoints
        checkpoints[pair] = view
        generator = Random(892003 + c)
        for j, (opts, ok, k) in enumerate(view):
            assert k in ok and len(ok) == 4-2*r
            assert alternatives.setdefault((c,s,j),opts) == opts
            assert acceptances.setdefault((c,r,j),ok) == ok
            values = {i: (w*opts[i][axis] if axis else 0)-opts[i][0] for i in ok}
            wrong = mode == 'error' and j == 2
            assert values[k] == (min if wrong else max)(values.values())
            if wrong:
                regret = max(values.values()) - values[k]
                extras['error_regret_zero'] += regret == 0
                extras['error_regret_le_one'] += regret <= 1
            prev = generator.sample(range(100,99999),6)
            _, u, v = opts[k]
            assert sink[j] == [sum(prev),prev[:u],prev[3:3+v]]
        assert sink[-1] == [sum(doc),doc[:3],doc[3:]]
        y = [sum(doc), *(sum(x*v for x,v in zip(part,(2,3,4))) for part in (doc[:3],doc[3:]))]
        assert len(set(y)) == 3 and y.index(used) == action
        truth = 1 if mode == 'audit' else ROLES[action]
        early = at < read_time and at - start <= 250_000_000
        for method, answer in zip(NAMES, answers, strict=True):
            hit = answer == truth
            for key in ('all', f'q{truth.bit_length()-1}', f'sr{s}{r}'):
                groups[f'{mode}/{method}/{key}'].update(
                    n=1, exact=hit, excluded=not answer&truth, uncertain=answer not in ROLES,
                    timely=hit and early)
            if mode != 'audit':
                batches[mode,method,c,s,r][truth] = (hit,hit and early)
            if mode == 'stable':
                ref = answers[3]
                transitions[method].update(n=1,same=answer==ref,gains=hit and ref!=truth,
                                           losses=not hit and ref==truth)
    paired = defaultdict(Counter)
    for (kind,m,c,s,r), scores in batches.items():
        a,b,d = (scores[x][0] for x in ROLES)
        paired[kind+'/'+m].update(n=1,q03=a and b,q05=a and d,all3=a and b and d,
                                  timely3=all(v[1] for v in scores.values()))
    for (c,s,r,axis,mode), obs in checkpoints.items():
        if mode == 'error':
            old = checkpoints[c,s,r,axis,'stable']
            assert old[:2] == obs[:2] and old[3:] == obs[3:]
            extras['error_changed_choice'] += old[2] != obs[2]
        elif mode != 'stable':
            assert checkpoints[c,s,r,axis,'stable'] == obs
            extras[mode+'_identical'] += 1
    for c in range(32):
        for j in range(6):
            assert set(acceptances[c,1,j]) < set(acceptances[c,0,j])
            left, right = alternatives[c,0,j], alternatives[c,1,j]
            extras['source_equal_multiset'] += sorted(left) == sorted(right)
            extras['source_changed_positions'] += sum(x != y for x,y in zip(left,right))
            for r in (0,1):
                ok = acceptances[c,r,j]
                losses = Counter(left[k] for k in ok) - Counter(right[k] for k in ok)
                extras[f'r{r}_no_feasible_changes'] += losses.total() == 0
                extras[f'r{r}_multiple_feasible_changes'] += losses.total() > 1
    for key, series in clocks.items():
        a = sorted(series)
        assert expected['timing'][key] == dict(n=len(a),minimum=min(a),maximum=max(a),
            median=a[len(a)//2],p95=a[(95*len(a)-1)//100],zero=a.count(0))
    assert expected['metrics'] == groups
    assert expected['paired'] == paired
    assert expected['compared_to_overpay'] == transitions
    print(json.dumps(dict(checked_predictions=len(pre)*len(NAMES), metrics=len(groups),
                          paired=len(paired),additional=extras),sort_keys=True))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    check()
