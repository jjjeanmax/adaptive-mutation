"""Independent, offline audit of paired service observations. Only Python stdlib."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from uuid import UUID


HERE = Path(__file__).resolve().parent
TRIAL = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
         / 'workflow_phase_review/change_trial')
PLAN = 'bb8e8d75078738589667c4a376fbcba384bbabbe'
INDEX = 'c465e28e0fbb7fbf270ba34a591826e23145765b823809cbfb0300ce18126e06'
PEERS = ('origin', 'target', 'zones')
ARMS = ('paired', 'unattributed', 'missing', 'neighbor', 'inverted')
FIELDS = ('items', 'access', 'channel')
PHASES = ('q0', 'q0', 'q0', 'q1', 'q2', 'q4')
ZONES = [dict(endpoint=k, zone=z, external=b) for k, z, b in
         [('rim', 'a', True), ('inside', 'b', False), ('store', 'c', False)]]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def strict(pairs):
    item = dict(pairs)
    require(len(item) == len(pairs), 'duplicate JSON key')
    return item


def same(x, y):
    return json.dumps(x, sort_keys=True, allow_nan=False) == json.dumps(y, sort_keys=True, allow_nan=False)


def ns(value):
    require(type(value) is int and value > 0, 'bad timestamp')
    return value


def load(folder):
    pins = {}
    files = {}

    def read(name):
        data = (folder / name).read_bytes()
        pins[name] = sha256(data).hexdigest()
        return data

    public = json.loads(read('public.json'), object_pairs_hook=strict)
    freeze = json.loads(read('frozen.json'), object_pairs_hook=strict)
    require(public['plan'] == PLAN and len(public['jobs']) == 1296, 'unrecognized plan or roster')
    for name in ('truth', 'close', 'calls', 'predictions', *PEERS):
        data = read(name + '.jsonl')
        require(data.endswith(b'\n'), 'truncated journal')
        files[name] = (json.loads(row, object_pairs_hook=strict) for row in data.splitlines())
    require(freeze['pins'] == {n: pins[n + '.jsonl'] for n in ('close', 'calls', 'predictions')},
            'frozen data changed')
    require(public['truth_sha256'] == pins['truth.jsonl'], 'assignment seal mismatch')
    index = (folder / 'index.json').read_bytes()
    require(sha256(index).hexdigest() == INDEX and json.loads(index, object_pairs_hook=strict) == pins,
            'archive index or a primary file changed')
    return files, pins, public['jobs'], ns(freeze['frozen_ns'])


def primary(origin, target, zones, bit, fresh):
    """Check role against actual target output. Retain equality, never identifier values, as features."""
    request = origin['request']
    fresh(request['id'])
    if request['channel'] is not None:
        fresh(request['channel'])
    field = FIELDS[bit % 3]
    channel = request['channel']
    require((channel is not None) == (field == 'channel'), 'channel presence')
    src = 'rim' if field == 'items' else 'inside'
    expected = dict(id=request['id'], src=src, dst='store', channel=channel)
    require(origin['incident'] is (bit >= 3) and request == dict(expected, fields=[field]),
            'request does not implement sealed assignment')
    require(target['request'] == request and same(zones['entries'], ZONES), 'request or boundaries changed')
    expected.update(items=['entry-a', 'entry-b'] if field == 'items' else None,
                    access=request['id'][-1] in '02468ace' if field == 'access' else None)
    result = target['result']
    require(same(result, expected), 'wrong or unbound target return')
    # Endpoint roles and zone map are constant within each field. All ID matches
    # were checked above. The only other variation is the yes/no access result.
    return (field, src, result['dst'], tuple(result['items'] or ()),
            result['access'], channel is not None)


def ceilings(cells):
    """Post-hoc plurality oracle, also subject to a 1/20 exclusion cap per paired class."""
    sizes = Counter()
    upper = 0
    for counts in cells.values():
        sizes.update(counts)
        upper += max(counts.values())
        # Every mixed cell has more members of each class than the *entire*
        # permitted error budget of that class. No admissible singleton exists.
        require(len(counts) == 2 and min(counts.values()) > 864 // 20, 'revisit cap proof for these cells')
    require(set(sizes.values()) == {864} and len(sizes) == 2, 'missing matched operation')
    return dict(cells_by_access_result={str(k[4]): dict(c) for k, c in sorted(cells.items())},
                operations=sum(sizes.values()), upper_correct=upper,
                upper_correct_with_caps=0, minimum_required=2*((4*864 + 4)//5))


def score(summary, phases, truth, timely):
    require(type(phases) is list and phases and len(set(phases)) == len(phases)
            and set(phases) <= {'q'+str(i) for i in range(6)}, 'invalid phase response')
    status = 'ambiguous' if len(phases) > 1 else 'correct' if phases == [truth] else 'wrong'
    summary['count'] += 1
    for label in ('correct', 'wrong', 'ambiguous'):
        summary[label] += int(label == status)
    summary['excluded'] += int(truth not in phases)
    if timely is not None:
        summary['timely_correct'] += int(status == 'correct' and timely)
        summary['untimely_singleton'] += int(len(phases) == 1 and not timely)
    return status


def report(folder):
    files, pins, jobs, frozen = load(folder)
    seen, designs = set(), set()
    times = Counter()
    cells = {field: defaultdict(Counter) for field in FIELDS}
    neighbor, sequence = Counter(), 0
    previous_close = 0
    op_scores, transitions, by_change = defaultdict(Counter), defaultdict(Counter), Counter()
    incident_changes = defaultdict(Counter)
    all_scores = defaultdict(Counter)
    changes, stable = 0, 0

    def fresh(key):
        require(type(key) is str and UUID(key, version=4).hex == key and key not in seen, 'invalid or repeated ID')
        seen.add(key)

    def call(peer, key, seq, now):
        actual = next(files['calls'])
        entry = next(files[peer])
        require(actual['peer'] == peer and same(actual['reply'], entry), 'unmatched guest record')
        require(entry['seq'] == seq and ns(entry['local_ns']) >= times[peer], 'guest chronology')
        times[peer] = entry['local_ns']
        sent, arrived = ns(actual['sent_ns']), ns(actual['arrived_ns'])
        require(now <= sent <= arrived, 'noncausal guest call')
        q = actual['request']
        fresh(q['nonce'])
        if peer == 'origin':
            fresh(q['operation'])
            key['operation'] = q['operation']
        extra = {'request'} if peer == 'target' else set()
        require(set(q) == set(key) | extra | {'nonce'} and same({k: q[k] for k in key}, key)
                and same(q, {k: entry[k] for k in q}), 'invalid call identity or echo')
        return entry, sent, arrived

    for job in jobs:
        gold = next(files['truth'])
        bits = tuple(gold['bits'])
        require(set(job) == {'session', 'tasks'} and len(job['tasks']) == 2
                and gold == dict(job, bits=list(bits)) and len(bits) == 4
                and all(type(b) is int and 0 <= b < 6 for b in bits), 'wrong sealed task')
        designs.add(bits)
        for key in (job['session'], *job['tasks']):
            fresh(key)
        before = {}
        for version in (1, 2):
            keys = [dict(session=job['session'], task=t, version=version) for t in job['tasks']]
            replies = defaultdict(list)
            now = previous_close
            for peer, lane in product(PEERS, (0, 1)):
                row, sent, now = call(peer, keys[lane], sequence + lane + 1, now)
                replies[lane].append(row)
                if peer == 'origin' and lane == 0:
                    first_sent = sent
            sequence += 2
            close = next(files['close'])
            end = ns(close['closed_ns'])
            require(close['operations'] == [x['operation'] for x in keys], 'unbound close')
            shared, last_rx = None, now
            for lane, key in enumerate(keys):
                bit = bits[2*(version - 1) + lane]
                truth = PHASES[bit]
                features = primary(*replies[lane], bit, fresh)
                field = features[0]
                cells[field][features][truth] += 1
                group = truth + '_' + field
                changed = version == 2 and truth != PHASES[bits[lane]]
                if version == 2:
                    sibling = bits[1-lane]
                    neighbor['tested'] += 1
                    neighbor['same_six_roles'] += int(bit == sibling)
                    neighbor['same_phase'] += int(truth == PHASES[sibling])
                    changes += int(changed)
                    stable += int(not changed)
                    if changed:
                        by_change[PHASES[bits[lane]] + '_to_' + truth] += 1
                direct = PHASES[3 + FIELDS.index(field)]
                outcomes = {'field': ([direct], None),
                            'field_and_flag': ([direct if replies[lane][0]['incident'] else 'q0'], None)}
                for arm in ARMS:
                    p = next(files['predictions'])
                    require(p['arm'] == arm and same(key, {k: p[k] for k in key}), 'mismatched prediction')
                    start, cut, tick, issued, rx = (ns(p[k + '_ns']) for k in
                                                   ('start', 'cut', 'tick', 'issued', 'received'))
                    require(previous_close <= start <= first_sent <= now <= cut <= tick <= issued <= rx <= end
                            and last_rx <= issued and shared in (None, (start, cut, tick)), 'bad decision order')
                    shared, last_rx = (start, cut, tick), rx
                    r = p['prediction']
                    until = r['valid_until_ns']
                    timely = (rx-start <= 250_000_000 and rx < end and until is not None
                              and rx < ns(until) and rx < start+5_000_000_000)
                    outcomes[arm] = (r['phases'], timely)
                    if arm == 'paired':
                        outcomes['flag_alone'] = (r['context_only_phases'], None)
                for arm, (phases, valid) in outcomes.items():
                    status = score(all_scores[arm], phases, truth, valid)
                    score(op_scores[arm, group], phases, truth, valid)
                    if version == 1:
                        before[lane, arm] = (status, valid)
                    elif changed:
                        dest = transitions[arm]
                        score(dest, phases, truth, valid)
                        old, prior_valid = before[lane, arm]
                        pair = ('ambiguous' if 'ambiguous' in (old, status) else
                                'correct' if old == status == 'correct' else 'wrong')
                        rows = [dest]
                        if bit >= 3 and bits[lane] >= 3:
                            rows.append(incident_changes[arm])
                            score(rows[-1], phases, truth, valid)
                        for row in rows:
                            for label in ('correct', 'wrong', 'ambiguous'):
                                row['endpoint_pair_' + label] += int(pair == label)
                            if valid is not None:
                                row['both_timely_correct'] += int(pair == 'correct' and prior_valid and valid)
            previous_close = end
    require(previous_close <= frozen and all(next(f, None) is None for f in files.values()),
            'freeze or record count mismatch')
    require(designs == set(product(range(6), repeat=4)), 'incomplete factorial design')
    require(neighbor == {'tested': 2592, 'same_six_roles': 432, 'same_phase': 864}, 'sibling shortcut')
    bounds = {field:ceilings(data) for field,data in cells.items()}
    return dict(plan=PLAN, index_sha256=INDEX, file_sha256=pins, sessions=len(jobs), operations=sequence,
                neighbor_previous=dict(neighbor), same_phase=stable, changed_phase=changes,
                transitions=dict(by_change), by_arm=dict(all_scores),
                by_role={arm: {k: c for (a,k),c in op_scores.items() if arm==a} for arm in all_scores},
                on_change=dict(transitions), within_incident_changes=dict(incident_changes),
                no_flag_ceilings=bounds,
                full_no_flag_ceiling={k: sum(b[k] for b in bounds.values()) for k in
                                      ('operations','upper_correct','upper_correct_with_caps','minimum_required')},
                scope='One sealed synthetic trial. Changes are pairs of versions in the same task. '
                      'Endpoint scores use the recorded phase sets. Only the five logged arms have timing. '
                      'The request-field and flag comparators are retrospective. Ceilings use the current '
                      'matched request, return and zone map, without attribution, identifiers, times or history. '
                      'Caps are 1/20 per role, including each routine analogue. On a change, correct/wrong/'
                      'ambiguous score the new phase. Pair counters require both endpoints to be singletons '
                      'for a determinate comparison. A wrong pair has at least one error.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=TRIAL / 'eve_service_measured')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report(args.folder)
    if args.verify:
        require(json.loads((HERE / 'service_phases.json').read_bytes()) == result, 'service audit differs')
        print('OK: 1,296 sessions, 5,184 service operations, commitments and endpoint counts checked')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
