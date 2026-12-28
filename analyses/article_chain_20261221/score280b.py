"""Score the sealed two-page exercise. No new timing or incident labels."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import permutations, product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'forecasts280b.json'
DEST = HERE / 'score280b.json'
LOCK = '7d4e3d56887ddb81d74e7084f63d1c4432bd8196d242949216c79f76312df865'
PHASES = (0, 3, 5)
ORDER = tuple(product((1, 2), (1, 2), (0, 1)))
ARMS = ('forced', 'cautious', 'independent', 'version', 'session', 'no_early', 'alone')
MODES = ('corrected', 'persisted', 'shared')


def check(ok):
    if not ok:
        raise ValueError('inconsistent committed history audit')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def sealed():
    raw = SOURCE.read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest() == LOCK)
    import capture280b as capture
    data = capture.parse(raw)
    check(data['pins'] == capture.pins() and tuple(data['arms']) == capture.ARMS == ARMS
          and capture.ORDER == ORDER and tuple(capture.MODES) == MODES
          and set(data['series']) == set(MODES) and data['delivery'] is data['corporate'] is None)
    return data['series']


def verify(mode, rows, pins):
    """Reconstruct both point inputs and check the earlier published outputs."""
    import verify280b as old
    from verify_usage_outcomes import decode, FORCE
    from phase_request_commit_history import replay
    from workflow_phase_review.task_usage import ROLE

    def load(stem):
        name = stem + '.jsonl'
        return map(old.parse, old.pinned(old.ROOT / mode / name, pins[name]).splitlines())

    def identity(record):
        return tuple(record[k] for k in old.IDENTITY)

    check(len(rows) == 81)
    control = old.archive(mode, pins)
    jobs = old.parse(old.pinned(old.ROOT / mode / 'public.json', pins['public.json']))['jobs']
    grants = {identity(x): x for x in load('grant')}
    events = {(identity(x), x['part']): x for x in load('executor')}
    stored = {(identity(x), x['part']): x for x in load('store')}
    pages = {(identity(x), x['parts']): x for x in load('reader') if x['op'] == 'deliver'}
    times = {c['reply']['nonce']: c['arrived_ns'] for c in load('calls')}
    historical = load('predictions')
    last = -1
    groups = defaultdict(list)
    for j, (job, session) in enumerate(zip(jobs, rows, strict=True)):
        check(len(session) == 8)
        steps = [(d, a) for d, a, _ in session]
        check(old.equal(replay(steps), [masks for _, _, masks in session]))
        prefix = [[], []]
        for (version, part, lane), (draft, applied, masks) in zip(ORDER, session, strict=True):
            decision = next(historical)
            unit = identity(decision)
            check(unit[:3] == (job['session'], job['tasks'][lane], version)
                  and decision['part'] == part and type(draft) is type(applied) is int
                  and draft in (3, 5) and applied in (0, draft)
                  and all(type(m) is int and 0 < m <= 63 for m in masks))
            key = unit, part
            permit, read, executor, store = grants[unit], pages[key], events[key], stored[key]
            ready = [times[x['nonce']] for x in (permit, read, executor, store)]
            tick = decision['tick_ns']
            check(ready == sorted(ready) and max(last, ready[-1]) < tick)
            last = tick
            content = bytes.fromhex(read['data'])
            decoded = decode(content, permit, store['records'])
            past = decision['estimate']['scoped']
            check(past['valid'] and all(past[k] == decoded[k] for k in ('draft', 'applied'))
                  and (draft, applied) == (FORCE[decoded['draft']], FORCE[decoded['applied']]))
            for idx, name in enumerate(('committed', 'cautious')):
                values = past[name]
                check(len(values) == len(set(values)) and set(values) <= set(ROLE.values())
                      and masks[idx] == sum(1 << int(v[1:]) for v in values))
            if version == 1:
                # Preserve observed field ordering on the producer and the receiver.
                prefix[lane].append((content, *(tuple((r['draft'], r['applied'])
                                     for r in x['records']) for x in (executor, store))))
                if part == 2:
                    signature = (lane, tuple(map(tuple, permit['pairs'])),
                                 permit['active'], tuple(prefix[lane]))
                    groups[signature].append((j, lane))
    check(next(historical, None) is None)
    labels = []
    for job, truth in zip(jobs, load('truth'), strict=True):
        labels.append(tuple(truth.pop('bits')))
        check(old.equal(job, truth))
    check(set(labels) == set(product(PHASES, repeat=4)))
    return labels, groups, control['with_position']


def old_session(steps):
    """137B on these same applied columns only, in page-two observation order."""
    from phase_request_scope import Scope
    scope = Scope()
    result = []
    for i, ((version, part, lane), (_, applied)) in enumerate(zip(ORDER, steps, strict=True)):
        if part == 2:
            answer = scope.update(lane, version, applied, i, i+1)
            check(scope.valid and answer.forced == 1 << applied)
            result.append(answer)
    return result


def narrow(mask, previous):
    return int(mask != previous and mask & previous == mask)


def tally(count, mask, truth, source):
    correct = mask == truth
    excluded = not mask & truth
    single = mask.bit_count() == 1
    count.update(n=1, correct=int(correct), excluded=int(excluded),
                 ambiguous=int(not single), wrong_single=int(single and excluded),
                 narrowed=narrow(mask, source), changed=int(mask != source),
                 gained=int(correct and source != truth), lost=int(not correct and source == truth),
                 new_exclusions=int(excluded and bool(source & truth)),
                 recovered=int(not excluded and not source & truth))


def point(cases, part, switched):
    """Counts against the current operation alone. Do not pool artificial switches."""
    counts, shifts, edges = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    for roles, (steps, predictions) in cases.items():
        old = old_session(steps)
        slots = []
        for i, (version, p, lane) in enumerate(ORDER):
            if part != p:
                continue
            q = roles[len(slots)]
            votes = dict(zip(ARMS, predictions[i], strict=True))
            if part == 2:
                old_vote = old[len(slots)]
                check(old_vote[:2] == (votes['forced'], votes['cautious']))
                votes['scope137b'] = old_vote.session
            slots.append(votes)
            if switched and version == 1:
                continue
            for arm, mask in votes.items():
                for tag in ('all', 'q'+str(q)):
                    tally(counts[arm+'/'+tag], mask, 1 << q, votes['independent'])
            for base in ('forced', 'cautious', 'version', 'no_early', 'alone', 'scope137b'):
                if base in votes:
                    tally(shifts['session_vs_'+base], votes['session'], 1 << q, votes[base])
        for lane in (0, 1):
            before, after = roles[lane], roles[lane+2]
            change = 'changed' if before != after else 'unchanged'
            for arm, mask in slots[lane+2].items():
                prev = slots[lane][arm]
                left, right = prev == 1 << before, mask == 1 << after
                label = {(True, True): 'both', (False, True): 'new_only',
                         (True, False): 'old_only', (False, False): 'neither'}[left, right]
                edges[arm+'/'+change].update(['n', label])
    total = 162 if switched else 324
    gates = {}
    for arm in (*ARMS, *(('scope137b',) if part == 2 else ())):
        check(counts[arm+'/all']['n'] == total and edges[arm+'/changed']['n'] == 108
              and edges[arm+'/unchanged']['n'] == 54)
        tests = [counts[arm+'/q'+str(q)] for q in PHASES]
        check(all(z['n'] == total//3 for z in tests))
        gates[arm] = int(all(5*z['correct'] >= 4*z['n'] and 20*z['excluded'] <= z['n']
                             for z in tests))
    return dict(counts_vs_independent=counts, session_contrasts=shifts,
                endpoints=edges, passes_before_timing=gates)


def conflicts(rows, labels, groups, expected):
    """Each mixed key has one ordinary example and one or two of the other role.

    Both matchings count when there are two partners. Report minimum and maximum
    over choices, without counting one ordinary example twice in the denominator.
    """
    counts = defaultdict(Counter)
    totals = Counter(groups=len(groups), mixed_groups=0, mixed_operations=0,
                     pairs_q0_q3=0, pairs_q0_q5=0)
    for group in groups.values():
        roles = [labels[j][lane] for j, lane in group]
        if len(set(roles)) < 2:
            continue
        check(len(set(roles)) == 2 and roles.count(0) == 1 and len(group) in (2, 3))
        target = max(roles)
        totals.update(mixed_groups=1, mixed_operations=len(roles))
        totals['pairs_q0_q'+str(target)] += 1
        ids = [rows[j][2+lane] for j, lane in group]
        check(len({(d, a) for d, a, _ in ids}) == 1)
        left = roles.index(0)
        check(len({j for j, _ in group}) == len(group))
        baseline = [r[2][ARMS.index('independent')] for r in ids]
        check(len(set(baseline)) == 1)
        for i, arm in enumerate(ARMS):
            masks = [r[2][i] for r in ids]
            solved = [masks[left] == 1 and m == 1 << q
                      for m, q in zip(masks, roles, strict=True) if q]
            for tag in ('all', 'q'+str(target)):
                count = counts[arm+'/'+tag]
                count.update(groups=1, differing=int(len(set(masks)) > 1),
                             narrowed=int(any(narrow(m, baseline[0]) for m in masks)),
                             solved_min=int(all(solved)), solved_max=int(any(solved)))
                for m, q in zip(masks, roles, strict=True):
                    count.update(operations=1, correct=int(m == 1 << q),
                                 excluded=int(not m & (1 << q)))
    check(all(expected[k] == v for k, v in totals.items()))
    return dict(totals=totals, arms=counts)


def score():
    frozen = sealed()
    import verify280b as old
    from phase_request_commit_history import replay
    index = old.parse(old.pinned(old.ROOT / 'index.json', old.INDEX))
    cases, real, changes, pairs = {}, {}, {}, {}
    for mode in MODES:
        rows = frozen[mode]
        labels, groups, control = verify(mode, rows, index[mode])
        pairs[mode] = conflicts(rows, labels, groups, control)
        cases[mode] = {roles: ([(d, a) for d, a, _ in record], [m for _, _, m in record])
                       for roles, record in zip(labels, rows, strict=True)}
        real[mode] = {str(part): point(cases[mode], part, False) for part in (1, 2)}
    check(sum(v['totals']['mixed_groups'] for v in pairs.values()) == 13)
    for src, dst in permutations(MODES, 2):
        mixed = {}
        for roles, (first, original) in cases[src].items():
            second, current = cases[dst][roles]
            steps = first[:4] + second[4:]
            switched = replay(steps)
            check(switched[:4] == original[:4])
            check(all(a[:4] == b[:4] for a, b in zip(switched[4:], current[4:], strict=True)))
            mixed[roles] = steps, switched
        changes[src+'_to_'+dst] = {str(p): point(mixed, p, True) for p in (1, 2)}
    return dict(seal=LOCK, scorer=digest(Path(__file__)), verifier=digest(Path(old.__file__)),
                scope=digest(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
                             / 'phase_request_scope.py'), series=real, switches=changes,
                conflicts=pairs, delivery=None, corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = score()
    from ordinary247c import pack
    data = pack(result)
    if sys.argv[1:]:
        with DEST.open('xb') as stream:
            stream.write(data)
    check(DEST.read_bytes().replace(b'\r\n', b'\n') == data)
    print(digest(DEST))
