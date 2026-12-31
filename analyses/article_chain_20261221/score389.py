"""Audit against receiver effects after sealing. No model is fitted here."""
from collections import Counter, defaultdict
from statistics import median
from capture389 import METHODS, SHAPES, scenarios, check

DEADLINE = 250_000_000


def oracle(spec):
    key, budget, state, numbers, answer, first, second, _ = spec
    live = {i for i in range(3) if state[i][3]}
    subsets = [{i for i in live if word & (1 << i)} for word in range(8)]
    accepted = [group for group in subsets if sum(state[i][0] for i in group) >= budget]
    def minima(groups):
        return tuple(sorted({sum(1 << i for i in group) for group in groups
                             if not any(t < group for t in groups)}))
    def winners(group, j):
        return {i for i in group if all(state[i][1][j] >= state[k][1][j] for k in group)}
    uses = tuple(tuple(minima([group for group in accepted if i in winners(group, j)])
                       for i in range(3)) for j in (0, 1))
    candidates = winners(live, 0) | winners(live, 1)
    actual, = winners(live, answer)
    if key[3] != "stable":
        actual = {first: second, second: first}[actual]
    known = numbers[answer] in state[actual][2]
    written = (actual, numbers[answer], 1 if known else None, 2 if known else 1)
    return minima(accepted), uses, sum(1 << i for i in candidates), written


def score(raw, n):
    counts, matched, times, pairs = defaultdict(Counter), defaultdict(Counter), defaultdict(list), {}
    observed = set()
    for r, spec in zip(raw, scenarios(n), strict=True):
        key, pred, clock, starts, uses, owners, effect, reply, order = r
        block, family, choice, revision, work, flip = key
        variable = choice in (1, 2)
        check(key == spec[0] and key not in observed and order == spec[-1])
        observed.add(key)
        check((starts, uses, owners, effect) == oracle(spec), key)
        check(effect[1] == reply)
        actual = {(None, 1): 2, (1, 2): 1}[effect[2:]]
        check(pred[3] == pred[4] and pred[-3:] == [3, 3, 3])
        check(pred[0] == 3 and all(i in (1, 2, 3) for i in pred))
        limit, complex_send, simple_send, complex_at, simple_at, refresh_at = clock
        check(0 <= simple_at <= refresh_at <= simple_send and 0 <= complex_at <= complex_send)
        check(limit >= 0)
        base = revision + "/" + str(work) + "/" + ("either" if variable else "fixed")
        groups = [base, "total", "family/" + family, "revision/" + revision,
                  "work/" + str(work), "choice/" + str(choice)]
        if not variable:
            groups.append(revision + "/fixed")
        if not variable and revision == "stable":
            groups.append("stable/shape/" + family)
        if not variable and revision != "late":
            groups.append("before/" + str(work))
        measured = [(None, None)] + [(complex_at, complex_send)] * 3 + [
            (simple_at, simple_send), (refresh_at, simple_send)] + [(None, None)] * 4
        pair = pairs.setdefault(key[:-1], {})
        check(flip not in pair)
        pair[flip] = (actual, reply, starts, uses, owners, {}, groups, tuple(pred))
        for name, mask, (at, sent) in zip(METHODS, pred, measured, strict=True):
            right, wrong = int(mask == actual), int(not mask & actual)
            ok = at is not None and at < min(DEADLINE, sent, limit)
            strict = int(ok and right)
            pair[flip][5][name] = (right, wrong, strict)
            for tag in groups:
                tab = counts[tag, actual, name]
                tab.update(n=1, correct=right, excluded=wrong, unknown=1-right-wrong)
                if at is not None:
                    tab.update(strict=strict, in_time=int(ok),
                               own=int(right and at < min(DEADLINE, sent)))
            if name in ("simple", "subsets", "refresh"):
                times[str(work), name, "decision"].append(at)
                times[str(work), name, "margin"].append(min(DEADLINE, sent, limit)-at)
        times[str(work), "control", "available"].append(limit)
    check(len(raw) == len(observed) == 2*len(pairs) == 240*n)
    for left, right in ((p[0], p[1]) for p in pairs.values()):
        check(left[1:5] == right[1:5] and left[0] != right[0] and left[6] == right[6])
        for method in METHODS:
            c, w, t = left[5][method]
            a, b, d = right[5][method]
            for group in left[6]:
                matched[group, method].update(n=1, both=c*a, reversed=w*b, strict=t*d)
    # Sensitivity to an unobservable change of assignment. Count logical alternatives
    # only, never add them as new observations or as measured attacks.
    statuses = {}
    for method in METHODS:
        v = Counter()
        for pair in pairs.values():
            for effect, _, _, _, _, decisions, _, _ in pair.values():
                if effect != 2:
                    continue
                correct, wrong, strict = decisions[method]
                # Apply the same guess to two interpretations of the same map extension.
                v.update(extensions=1, as_survey_right=correct, as_survey_excluded=wrong,
                         as_authorised_right=wrong, as_authorised_excluded=correct)
        statuses[method] = dict(v)
    return dict(rows={"/".join(map(str,k)):dict(v) for k,v in counts.items()},
                pairs={"/".join(k):dict(v) for k,v in matched.items()},
                sensitivity=statuses,
                time_ns={"/".join(k):dict(n=len(v), median=median(v),
                         p05=sorted(v)[(len(v)-1)//20], p95=sorted(v)[19*(len(v)-1)//20])
                         for k,v in times.items()})
