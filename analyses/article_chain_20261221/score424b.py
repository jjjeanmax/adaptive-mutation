"""Post-seal scoring for PLAN424B. Return counts, never individual observations."""
from collections import Counter, defaultdict
from capture403 import records, require


ARMS = ('early', 'late', 'early_loss', 'late_loss')
COMPARISONS = (('early', 'late'), ('early_loss', 'late_loss'))
LIMIT = 250_000_000
RESERVE = 50_000


def check(arm, row):
    a, b, f, t, r = (row[k] for k in ('accepted', 'begin', 'fetched', 'taken', 'read'))
    require(all(type(x) is int for x in (a, b, f, t, r)) and 0 <= a <= b <= f <= t <= r)
    m, p, model = row['mask'], row['published'], row['model']
    if arm == 'ctrl':
        require(m is p is model is None)
        return
    require(type(model) is int and 1 <= model <= 63)
    require((m is None) == (p is None))
    if p is not None:
        require(type(m) is int and m == model and type(p) is int and a <= p <= t)
        if arm.startswith('late'):
            require(f <= p)


def point(row, ctrl, truth):
    # All origins here are relative to the beginning of the respective job.
    accepted, begin, fetched, taken, read, published = (
        row[k] for k in ('accepted', 'begin', 'fetched', 'taken', 'read', 'published'))
    origin = ctrl['read']
    admission = accepted + origin - ctrl['accepted']
    extraction = begin + origin - ctrl['begin']
    common = min(read, accepted + LIMIT, origin, admission)
    margin = min(common, extraction) - taken
    sent = published is not None
    receiver_margin = common - published if sent else 0
    delivered = sent  # Pickup itself is observed even if the clock cannot order it.
    bit = 1 << truth
    exact = row['model'] == bit
    excluded = not (row['model'] & bit)
    success = delivered and exact and fetched < taken < read
    # Ties are retained in the denominator. The 50 us reserve applies only
    # to the upper bounds of the respective endpoint (publication or pickup).
    return dict(n=1, exact=int(exact), excluded=int(excluded), published=int(sent),
                delivered=int(delivered), received_exact=int(delivered and exact),
                received_excl=int(delivered and excluded),
                receiver=int(success and receiver_margin > 0),
                receiver50=int(success and receiver_margin >= RESERVE),
                strict=int(success and margin > 0),
                strict50=int(success and margin >= RESERVE),
                own=int(success and taken < accepted + LIMIT),
                start=int(success and taken < origin),
                accepted=int(success and taken < admission),
                begin=int(success and taken < extraction),
                possible=int(fetched < min(common, extraction)),
                tied=int(taken == read or taken == fetched),
                over=int(read - accepted >= LIMIT))


def combine(left, right):
    # A joint hit requires both. An exclusion or an adverse event needs only one.
    adverse = {'excluded', 'received_excl', 'tied', 'over'}
    return {k: (max if k in adverse else min)(v, right[k]) for k, v in left.items()}


def accumulate(table, tags, points):
    # Each arm is compared to the late arm under the SAME loss condition.
    # Pair gains/losses are determined after forming the two joint endpoints.
    for arm, p in points.items():
        base = points['late_loss' if arm.endswith('_loss') else 'late']
        counts = p.copy()
        for field in ('strict', 'receiver', 'strict50', 'receiver50', 'delivered'):
            prefix = '' if field == 'strict' else field + '_'
            counts[prefix + 'gained'] = int(p[field] > base[field])
            counts[prefix + 'lost'] = int(p[field] < base[field])
        counts['new_excl'] = int(p['received_excl'] > base['received_excl'])
        counts['saved_excl'] = int(p['received_excl'] < base['received_excl'])
        for tag in tags:
            table[arm][tag].update(counts)


def thresholds(counts):
    if not counts:
        return None
    return dict(strict80=5 * counts['strict'] >= 4 * counts['n'],
                excluded5=20 * counts['excluded'] <= counts['n'],
                received_excl5=20 * counts['received_excl'] <= counts['n'])


def score(pairs, work):
    """Caller checks version identity, cancellation, replay parity and seal first."""
    jobs = [{} for _ in pairs]
    require(pairs and len(work) == 3 * len(pairs))
    for pi, side, changes, arms in work:
        require(type(pi) is int and 0 <= pi < len(jobs))
        require(type(side) is int and side in (-1, 0, 1) and side not in jobs[pi])
        require(type(changes) is int and changes in (0, 1, 2))
        require(set(arms) == {'ctrl', *ARMS})
        if side < 0:
            require(changes == 0 and all(row is None for row in arms.values()))
        else:
            for arm, row in arms.items():
                check(arm, row)
            for early, late in COMPARISONS:
                require(arms[early]['model'] == arms[late]['model'])
        jobs[pi][side] = changes, arms

    labels = [(name, lines) for name, _, lines in records(True)]
    calls = {arm: defaultdict(Counter) for arm in ARMS}
    joint = {arm: defaultdict(Counter) for arm in ARMS}
    seen = (set(), set())
    for (rec, i, j, op, same), job in zip(pairs, jobs, strict=True):
        require(type(rec) is int and 0 <= rec < len(labels))
        name, lines = labels[rec]
        require(name in ('r04', 'r05', 'r06') and set(job) == {-1, 0, 1})
        require(type(op) is str and op in tuple('GDCRXOHJ') and type(same) is bool)
        for side, index in enumerate((i, j)):
            require(type(index) is int and 0 <= index < len(lines[side]))
            require((rec, index) not in seen[side])
            seen[side].add((rec, index))
        truth = lines[0][i], lines[1][j]
        require(truth[0] == 0 and truth[1] in range(6))
        if same:
            require(i == j and all(job[0][1][a]['model'] == job[1][1][a]['model']
                                    for a in ARMS))
        different = truth[0] != truth[1]
        history = 'same_history' if same else 'diff_history'
        tags = ['all', name, history, 'op_' + op]
        if different:
            tags.extend(('diff', 'diff_' + name, 'diff_' + history))
        points = []
        for side, q in enumerate(truth):
            change, arms = job[side]
            row = {arm: point(arms[arm], arms['ctrl'], q) for arm in ARMS}
            groups = tags + [f'q{q}', f'side{side}', f'changes{change}', f'{name}_q{q}']
            if different:
                groups.extend((f'diff_q{q}', f'diff_changes{change}'))
            accumulate(calls, groups, row)
            points.append(row)
        changes = f'changes{job[0][0]}{job[1][0]}'
        groups = tags + [changes, f'q{truth[0]}_q{truth[1]}']
        if different:
            groups.extend((f'diff_q{truth[1]}', 'diff_' + changes))
        accumulate(joint, groups, {a: combine(points[0][a], points[1][a]) for a in ARMS})

    criteria = {}
    for arm in ARMS:
        counts = calls[arm]
        require(counts['all']['n'] == 2 * len(pairs) and joint[arm]['all']['n'] == len(pairs))
        criteria[arm] = {f'q{q}': thresholds(counts.get(f'q{q}')) for q in range(6)}
    for early, late in COMPARISONS:
        a = joint[early].get('diff', {})
        b = joint[late].get('diff', {})
        criteria[early]['more_strict_pairs'] = bool(a and a['strict'] > b['strict'])
        criteria[early]['no_more_received_excl'] = (
            calls[early]['all']['received_excl'] <= calls[late]['all']['received_excl'])
    return dict(calls=calls, pairs=joint, criteria=criteria, cancelled=len(pairs))
