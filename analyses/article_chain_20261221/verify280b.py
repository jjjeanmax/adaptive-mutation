"""Exact prefix collisions before read three. No forecast or private choice files."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'experiments/article2-attack-state-lab-v02'))
from workflow_phase_review.change_trial.eve_usage_score import INDEX, ROOT, equal, trial
from workflow_phase_review.evaluate import natural, parse, pinned, require


PHASES = (0, 3, 5)
PEERS = ('reader', 'grant', 'executor', 'store')
IDENTITY = ('session', 'task', 'version', 'operation')


def archive(mode, pins):
    def load(name):
        return pinned(ROOT / mode / name, pins[name])

    def rows(name):
        return map(parse, load(name + '.jsonl').splitlines())

    public = parse(load('public.json'))
    seal = parse(load('frozen.json'))
    require(public['mode'] == mode and public['plan'] == trial.PLAN
            and public['truth_sha256'] == pins['truth.jsonl']
            and seal['pins']['calls'] == pins['calls.jsonl'], 'archive seal')
    roster = public['jobs']
    require(len(roster) == len({j['session'] for j in roster}) == 81
            and all(len(set(j['tasks'])) == len(j['tasks']) == 2
                    and j['resource'] == 'file' for j in roster), 'roster')
    streams = {peer: rows(peer) for peer in PEERS}
    calls = rows('calls')
    taken = set()
    sequence, clocks = Counter(), Counter()
    last = 0

    def consume(peer, expected):
        nonlocal last
        call, local = next(calls), next(streams[peer])
        token = local['nonce']
        sequence[peer] += 1
        require(token not in taken and call['peer'] == peer
                and equal(dict(expected, nonce=token), call['request'])
                and equal(local, call['reply'])
                and local['seq'] == sequence[peer]
                and natural(local['local_ns']) and clocks[peer] <= local['local_ns'],
                'service record')
        require(all(local[k] == v for k, v in expected.items() if k in local),
                'service binding')
        start, end = call['sent_ns'], call['arrived_ns']
        require(natural(start) and natural(end) and last <= start <= end <= seal['frozen_ns'],
                'coordinator order')
        taken.add(token)
        clocks[peer], last = local['local_ns'], end
        return local, start, end

    observations, stored = {}, {}
    gaps = []
    for job in roster:
        lanes = [dict(session=job['session'], task=t) for t in job['tasks']]
        for version in (1, 2):
            ids, permits, prefixes, completed = [], [], [[], []], [[], []]
            for lane in lanes:
                body, _, _ = consume('reader', dict(lane, op='begin', resource='file'))
                require(body['parts'] == 0 and body['version'] == version, 'start')
                ids.append({k: body[k] for k in IDENTITY})
            for key in ids:
                permit, _, _ = consume('grant', key)
                pairs = tuple(map(tuple, permit['pairs']))
                require(permit['active'] in (0, 1) and len(pairs) == 2
                        and all(len(pair) == 2 for pair in pairs)
                        and sorted(pairs[0] + pairs[1]) == list(range(4)), 'grant')
                permits.append((pairs, permit['active']))
            for part in (1, 2, 3):
                for rank, (lane, key) in enumerate(zip(lanes, ids, strict=True)):
                    read, sent, _ = consume('reader', dict(lane, op='deliver'))
                    require(read['parts'] == part and read['resource'] == 'file'
                            and all(read[k] == v for k, v in key.items()), 'read binding')
                    if part == 3:
                        # The coordinator clock is common. Guest clocks are local only.
                        (r1, w1), (r2, w2) = completed[rank]
                        require(r1 <= w1 < r2 <= w2 < sent, 'incomplete visible prefix')
                        gaps.append(sent - w2)
                        if version == 1:
                            observations[job['session'], rank] = (
                                permits[rank], tuple(prefixes[rank]))
                    raw = bytes.fromhex(read['data'])
                    require(raw == bytes(range(64 * (part-1), 64 * part))
                            and read['sha256'] == sha256(raw).hexdigest(), 'payload')
                    identity = dict(key, part=part)
                    pairs, active = permits[rank]
                    request = dict(identity, pairs=pairs, active=active, mode=mode,
                                   data=read['data'])
                    prepared, _, _ = consume('executor', request)
                    receipt, _, arrived = consume('store', dict(identity, records=prepared['records']))
                    require(len(prepared['records']) == 2
                            and equal(receipt['records'], prepared['records']), 'commit')
                    unit = key['operation'], part
                    require(unit not in stored, 'duplicate part')
                    stored[unit] = dict(identity, records=receipt['records'])
                    if part < 3:
                        # Drop opaque identifiers, retain both ordered columns on each side.
                        field_pairs = tuple(tuple((r['draft'], r['applied'])
                                                  for r in message['records'])
                                            for message in (prepared, receipt))
                        prefixes[rank].append((read['data'], *field_pairs))
                        completed[rank].append((sent, arrived))
        for lane in lanes:
            consume('reader', dict(lane, op='close'))
    require(next(calls, None) is None and all(next(it, None) is None for it in streams.values())
            and len(taken) == 3726 and len(gaps) == 324 and len(observations) == 162
            and len(stored) == 972, 'incomplete archive')

    # Post-run control only. Neither the final database nor roles enter the keys.
    for cell in rows('store_final'):
        require(equal(stored.pop((cell['operation'], cell['part'])), cell), 'final store')
    require(not stored, 'missing final rows')
    labels, designs = {}, set()
    for job, truth in zip(roster, rows('truth'), strict=True):
        roles = tuple(truth.pop('bits'))
        require(equal(truth, job), 'truth binding')
        designs.add(roles)
        for rank in (0, 1):
            labels[job['session'], rank] = roles[rank]
    require(designs == set(product(PHASES, repeat=4)) and labels.keys() == observations.keys()
            and Counter(labels.values()) == dict.fromkeys(PHASES, 54), 'unbalanced roles')
    return dict(calls=len(taken), checked_operations=len(gaps),
                min_store_to_read3_ns=min(gaps),
                with_position=compare(observations, labels, True),
                without_position=compare(observations, labels, False))


def matched(left, right):
    """Maximum disjoint cross-session pairs for one role comparison in a stratum."""
    assigned = {}

    def add(x, visited):
        for y in right:
            if x[0] == y[0] or y in visited:
                continue
            visited.add(y)
            if y not in assigned or add(assigned[y], visited):
                assigned[y] = x
                return 1
        return 0

    return sum(add(x, set()) for x in left)


def compare(observations, labels, include_position):
    groups = defaultdict(lambda: {phase: [] for phase in PHASES})
    for unit, prefix in observations.items():
        key = (unit[1], prefix) if include_position else prefix
        groups[key][labels[unit]].append(unit)
    mixed = [g for g in groups.values() if sum(map(bool, g.values())) > 1]
    # The upper bound allows hindsight majority choice within each exact key.
    # Pair counts are separate comparisons; they need not be additive.
    return dict(n=len(observations), groups=len(groups), mixed_groups=len(mixed),
                mixed_operations=sum(len(v) for g in mixed for v in g.values()),
                max_correct=sum(max(map(len, g.values())) for g in groups.values()),
                pairs_q0_q3=sum(matched(g[0], g[3]) for g in mixed),
                pairs_q0_q5=sum(matched(g[0], g[5]) for g in mixed))


def main():
    indices = parse(pinned(ROOT / 'index.json', INDEX))
    require(set(indices) == {'corrected', 'persisted', 'shared'}, 'unexpected conditions')
    results = {mode: archive(mode, pins) for mode, pins in indices.items()}
    print(json.dumps(results, sort_keys=True))


if __name__ == '__main__':
    main()
