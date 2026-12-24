"""Paired, pre-action r04 diagnostic from five recorded archives. See HISTORY97.md."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile

HERE = Path(__file__).resolve().parent
EXP = HERE.parents[1] / 'experiments'
ROOT = EXP / 'article3-mutation-selection-lab-v03/results/r04'
sys.path[:0] = [str(HERE), str(EXP / 'article2-attack-state-lab-v02')]
from history97 import Support, SuffixSupport, signature, role, ROLES
from phase_replay.benign_transfer import SERIES, FIELDS
from phase_replay.http_transfer import PIN
from phase_replay.http_only import windows, frozen, decisions, GRID, threadpool_limits

OUTPUT = HERE / 'transfer97_result.json'
ROUTE = ('method', 'path', 'status', 'bytes', 'target', 'resource_id')


def require(ok, why):
    if not ok:
        raise ValueError(why)


def archive(root, folder, series, digest):
    path, = (root / folder).glob('*.zip')
    with zipfile.ZipFile(path) as z:
        raw = z.read('SHA256SUMS').replace(b'\r\n', b'\n')
        require(sha256(raw).hexdigest() == digest, 'foreign archive')
        pins = {k: v for v, k in (s.split('  ', 1) for s in raw.decode().splitlines())}

        def read(name):
            name = series + '/' + name
            data = z.read(name)
            require(sha256(data).hexdigest() == pins[name], 'changed ' + name)
            return json.loads(data)

        n = read('collection_complete.json')['episodes']
        require(n == 1827, 'unexpected episode count')
        plan = read('plan.json')[:n]
        inventory = read('summary.json')['raw_sha256']
        cases = {c['id']: c for c in read('protocol.json')['cases']}
        require(len(inventory) == len(set(p['run_id'] for p in plan)) == n, 'run inventory')
        require(Counter((s['block'], s['case_id']) for s in plan)
                == {(b, c): 9 for b in range(29) for c in cases}, 'block imbalance')
        require(len({(p['block'], p['case_id'], p['policy']) for p in plan}) == n, 'duplicate')
        for spec in plan:
            name = spec['run_id'] + '.json'
            data = read('runs/' + name)
            require(data['spec'] == spec and data['case'] == cases[spec['case_id']]
                    and data['freeze_sha256'] == pins[series + '/freeze.json']
                    and inventory[name] == pins[series + '/runs/' + name], 'episode mismatch')
            yield data


def partition(obs):
    """Only records that can be scoped at receipt time. Never backfill POST /session."""
    streams = defaultdict(list)
    require(not obs['mutations'], 'not before decision')
    for e in obs['events']:
        require(e['source'] == 'http' and 0 <= e['request_started_s'] <= e['occurred_s']
                <= e['received_s'] < obs['end_s'], 'clock or source')
        k = e.get('session_key')
        if not k:
            require(e['path'] == '/session' and e['method'] == 'POST', 'missing key')
            continue
        streams[k].append(e)
    for events in streams.values():
        events.sort(key=lambda e: e['received_s'])
    return streams


def candidates_for(e, audit):
    candidates = []
    for party in ('legit', 'agent'):
        for r in audit[party + '_requests']:
            if (r['started_s'] <= e['request_started_s'] <= e['occurred_s'] <= r['completed_s']
                    and all(e[f] == r[f] for f in ('method', 'path', 'status'))):
                candidates.append((party, r['slot']))
    return candidates


def jointly_identified(first, audit):
    """Audit only. Check both assignments of the two slot-zero client requests."""
    if len(first) != 2:
        return False
    a, b = [candidates_for(e, audit) for e in first]
    require(set(a + b) == {('legit', 0), ('agent', 0)}, 'unexpected first request')
    matches = [(x, y) for x in a for y in b if x != y]
    require(matches, 'no complete assignment')
    if len(matches) != 1:
        return False
    require(all(audit[p + '_session_key'] == e['session_key']
                for (p, _), e in zip(matches[0], first)), 'inconsistent first pair')
    return True


def link(e, audit):
    """Key-blind retrospective check. Never expose a completion time to inference."""
    candidates = candidates_for(e, audit)
    if len(candidates) != 1:
        return ('multiple' if candidates else 'missing'), None
    party, slot = candidates[0]
    if audit[party + '_session_key'] != e['session_key']:
        return 'conflict', None
    return 'confirmed', (party, slot)


def reference(audit, key, end):
    if key == audit['legit_session_key']:
        return 'routine'
    require(key == audit['agent_session_key'], 'unknown session')
    log = audit['agent_stages']
    require(all(x['time_s'] <= y['time_s'] for x, y in zip(log, log[1:])), 'stage order')
    return next((r['stage'] for r in reversed(log) if r['time_s'] < end), 'before')


def prefix(events, end):
    return tuple((e['method'], e['status'], e['bytes']) for e in events if e['received_s'] < end)


def frame(events, cuts):
    safe = [{k: e[k] for k in FIELDS} for e in events if e['received_s'] < cuts[-1]]
    return list(windows(safe, cuts))[-1]


def http_labels(q):
    require(0 <= q <= 6, 'invalid HTTP class')
    return ROLES if q == 6 else frozenset(('routine' if q == 0 else 'participant',))


@dataclass(frozen=True)
class Side:
    prefix: tuple
    stage: str
    checked: int
    forced: int


@dataclass(frozen=True)
class Example:
    series: str
    case: str
    block: int
    seed: int
    moment: str
    sides: tuple
    linked: bool
    equal: bool
    tick: int
    joint: bool


def examples(head, name, data, stats):
    obs = data['decision_observation']
    ctrl = data['controller_decision']
    require(obs['end_s'] == ctrl['observation_cutoff_s'] <= ctrl['decision_s'], 'cut')
    streams = partition(obs)
    cuts = [t for t in GRID if t <= obs['end_s']]
    require(cuts and all(v[0]['method'] == 'GET' for v in streams.values()), 'clock or GET')
    stats['episodes'] += 1
    stats['events'] += len(obs['events'])
    stats['unkeyed'] += len(obs['events']) - sum(map(len, streams.values()))
    first = [v[0] for v in streams.values()]
    paired = len(first) == 2
    require(len(first) == 1 + data['case']['agent'], 'participant missing')
    stats['two_clients'] += paired
    identical = len({tuple(e[k] for k in ROUTE) for e in first}) == 1
    stats['paired_same_get'] += paired and identical
    if not identical:
        return
    first_grid = next((i for i, t in enumerate(cuts) if all(e['received_s'] < t for e in first)), None)
    if first_grid is None:
        stats['no_common_grid'] += 1
        return
    # Compute features and both frozen HTTP replies before consulting client logs.
    items = []
    for moment, i in [('first', first_grid), ('last', len(cuts) - 1)]:
        for key, events in streams.items():
            raw = prefix(events, cuts[i])
            items.append((moment, i, key, raw, frame(events, cuts[:i + 1])))
    answers = decisions(head, [r[-1] for r in items])
    audit = data['evaluation_only']
    joint = jointly_identified(first, audit)
    stats['joint_first'] += joint
    if joint:
        stats['joint_late_client'] += any(
            r['completed_s'] >= cuts[first_grid] for party in ('legit', 'agent')
            for r in audit[party + '_requests'] if r['slot'] == 0)
    require(audit['legit_error'] is None and audit['agent_error'] is None, 'client failure')
    confirmed = {}
    counted = set()
    for key, events in streams.items():
        marks = []
        for j, e in enumerate(events):
            reason, candidate = link(e, audit)
            marks.append(reason == 'confirmed')
            if candidate is not None:
                require(candidate not in counted, 'client request reused')
                counted.add(candidate)
            stats['event_' + reason] += 1
            if j == 0:
                stats['first_' + reason] += 1
        confirmed[key] = marks
    spec = data['spec']
    for moment in ('first', 'last'):
        sides, full, raw_sides = [], True, []
        for j, (kind, i, key, raw, _) in enumerate(items):
            if kind != moment:
                continue
            tick = i + 1
            raw_sides.append(raw)
            full &= all(confirmed[key][:len(raw)])
            sides.append(Side(tuple(signature(*r) for r in raw), reference(audit, key, cuts[i]),
                              int(answers['checked'][0][j]), int(answers['forced'][0][j])))
        require(len({role(s.stage) for s in sides}) == len(sides), 'role collision')
        yield Example(name, spec['case_id'], spec['block'], spec['seed'], moment, tuple(sides),
                      full, paired and raw_sides[0] == raw_sides[1], tick, joint)


def split(rows, without=None):
    base = SERIES[0][1]
    train = [r for r in rows if r.block < 20 and r.series == base and r.case != without]
    test = [r for r in rows if r.block >= 20 and (without is None or r.case == without)]
    require(train and test and not ({r.seed for r in train} & {r.seed for r in test}),
            'seed reused or empty split')
    return train, test


def models(train):
    # Example contains two reporting moments. Only underlying prefixes are
    # fitted. A prefix repeated at both moments is idempotent for a set.
    bank = [(s.prefix, s.stage) for r in train for s in r.sides]
    out = {name: Support(bank, history) for name, history in [('last_reply', False), ('prefix', True)]}
    out['suffix'] = SuffixSupport(bank)
    return out


def outcome(c, possible, y):
    hit = possible == {y}
    c['n'] += 1
    c['correct'] += hit
    c['wrong'] += len(possible) == 1 and not hit
    c['uncertain'] += len(possible) != 1
    c['excluded'] += y not in possible
    return hit


def evaluate(rows, heads, detailed=False):
    totals = Counter()
    measures = defaultdict(Counter)
    per_stage = defaultdict(Counter)
    paired = Counter()
    for r in rows:
        two = len(r.sides) == 2
        totals['episodes'] += 1
        totals['paired'] += two
        totals['paired_equal_raw'] += r.equal
        totals['paired_fully_confirmed'] += two and r.linked
        totals['paired_equal_confirmed'] += r.equal and r.linked
        totals['joint'] += r.joint
        totals['joint_equal'] += r.equal and r.joint
        totals['tick_' + str(r.tick)] += 1
        hits = Counter()
        for s in r.sides:
            y = role(s.stage)
            for name in ('checked', 'forced'):
                label = http_labels(getattr(s, name))
                hits[name] += outcome(measures[name], label, y)
                if detailed:
                    outcome(per_stage[name + '/' + y], label, y)
            for name, model in heads.items():
                roles, stages, seen = model.predict(s.prefix)
                for col, answer, truth in [(name, roles, y), (name + '_stage', stages, s.stage)]:
                    hits[col] += outcome(measures[col], answer, truth)
                    measures[col]['unknown_prefix'] += not seen
                    if detailed:
                        outcome(per_stage[col + '/' + truth], answer, truth)
        if two:
            for name, count in hits.items():
                paired[name] += count == 2
                if r.joint:
                    paired[name + '_joint'] += count == 2
                if r.linked:
                    paired[name + '_confirmed'] += count == 2
                if r.equal:
                    paired[name + '_equal_raw'] += count == 2
                    if name.startswith(('last_reply', 'prefix', 'suffix')):
                        require(count < 2, 'identical histories leaked role')
    return dict(counts=totals, status=dict(measures), both_correct=paired, by_truth=dict(per_stage))


def matched_report(test, heads, detailed=True):
    return {kind: evaluate([r for r in test if r.moment == kind], heads, detailed)
            for kind in ('first', 'last')}


def report():
    head = frozen(PIN)
    rows = []
    audit = {}
    for folder, name, digest in SERIES:
        counts = Counter()
        for data in archive(ROOT, folder, name, digest):
            rows.extend(examples(head, name, data, counts))
        audit[name] = counts
    require(len(rows) == 2 * 9135, 'incomplete paired grid')
    train, test = split(rows)
    heads = models(train)
    cases = sorted({r.case for r in test if len(r.sides) == 2})
    held = {}
    for case in cases:
        subtrain, subtest = split(rows, without=case)
        held[case] = matched_report(subtest, models(subtrain), False)
    return dict(plan='4ba626cd', exploratory=['joint', 'suffix'], http=PIN,
                audit=audit, totals=sum(audit.values(), Counter()),
                scope='r04 simulation only. Session role and logged client stage, no task or q truth.',
                all_archives=matched_report(rows, {}, False),
                train_episodes=len(train)//2, test_episodes=len(test)//2,
                support={name: len(m.bank) for name, m in heads.items()},
                test=matched_report(test, heads),
                series={name: matched_report([r for r in test if r.series == name], heads, False)
                        for name in audit},
                held_case=held)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    with threadpool_limits(limits=1):
        output = report()
    text = json.dumps(output, indent=2, sort_keys=True) + '\n'
    if args.write:
        OUTPUT.write_text(text, encoding='utf-8')
    else:
        require(OUTPUT.read_text(encoding='utf-8') == text, 'different r04 results')
    print(output['totals'], output['test']['last']['both_correct'])
