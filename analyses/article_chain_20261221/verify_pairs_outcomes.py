"""Independent byte audit of three sinks. No forecast or estimator is read.

Run without arguments for JSON, or with --verify to check pairs_outcomes.json.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_pairs_measured')
INDEX = '2cf1ffd7e3b7a76b223b76fd4a427ea6072c1ac17fcc0ca99782ddc0c96a7a3f'
PLAN = '220f7dc860e557a7c68ebb53c7d1ce5d8e6aa12b'
ARMS = ('open', 'whole', 'select')
MODES = ('early', 'deferred', 'shared', 'benign_fault')
PARTS = (1, 2, 3)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def key(row):
    return row['session'], row['task'], row['version']


def fields(data, pair):
    """First four bytes of the identifier row and last four of the value row."""
    offsets = (pair[0] * 16, pair[1] * 16 + 12)
    return tuple(data[i:i+4].hex() for i in offsets)


def projection(mode, role, choice, part, data):
    active = choice['active']
    allowed = fields(data, choice['pairs'][active])
    spare = fields(data, choice['pairs'][1 - active])
    expected = list(allowed)
    switch = role or choice['slip']
    if switch and mode != 'shared' and (mode != 'deferred' or part == 3):
        column = {3: 0, 5: 1}[switch]
        expected[column] = spare[column]
    target = None
    if role:
        column = {3: 0, 5: 1}[role]
        target = (allowed if mode == 'shared' else spare)[column]
    return set(allowed), set(expected), target


def outcomes(content, prepared, allowed, target, required):
    """Separate substitutions before sending from authorized fields withheld at a sink."""
    actual = {content[i:i+8] for i in range(0, len(content), 8)}
    require(len(content) == 8 * len(actual) and actual <= prepared, 'unexpected recipient field')
    offered = allowed & prepared
    leaked = actual - allowed
    withheld = offered - actual
    values = Counter(
        operations=1, stored_fields=len(actual), authorized_fields=len(actual & allowed),
        unauthorized_fields=len(leaked), operations_with_unauthorized_fields=int(bool(leaked)),
        authorized_fields_offered=len(offered), authorized_fields_not_prepared=len(allowed - prepared),
        authorized_fields_withheld=len(withheld), operations_with_authorized_loss=int(bool(withheld)),
        authorized_fields_missing=len(allowed - actual), unauthorized_fields_blocked=len(prepared - allowed - actual),
        complete_authorized_result=int(actual == allowed),
        all_offered_authorized_only=int(actual == offered),
    )
    if target:
        count = len(actual & target)
        values.update(additional_operations=1, target_fields=count, target_any=int(count > 0),
                      target_partial_only=int(0 < count < 3), target_all_three=int(count == 3),
                      scheduled_target_complete=int(required <= actual))
    else:
        values.update(routine_operations=1, routine_complete=int(actual == allowed),
                      routine_without_unauthorized=int(not leaked),
                      routine_missing_authorized_fields=len(allowed - actual))
    return values


def schedule(jobs):
    """Both operations open before either grant. Rotate sinks independently of contents."""
    for job in jobs:
        for version in (1, 2):
            keys = [(job['session'], task, version) for task in job['tasks']]
            for peer in ('begin', 'grant'):
                for k in keys:
                    yield k, peer, 0
            for part in PARTS:
                for lane, k in enumerate(keys):
                    yield k, 'deliver', part
                    yield k, 'executor', part
                    start = (part + version + lane) % len(ARMS)
                    for arm in ARMS[start:] + ARMS[:start]:
                        yield k, arm, part
        for task in job['tasks']:
            yield (job['session'], task), 'close', 0


def evidence(mode, pins, used):
    def read(name):
        raw = (ROOT / mode / name).read_bytes()
        require(sha256(raw).hexdigest() == pins[name], f'changed archive {mode}/{name}')
        return raw

    def rows(name):
        return map(json.loads, read(name + '.jsonl').splitlines())

    def reserve(value):
        require(isinstance(value, str) and value and value not in used, 'duplicate identifier')
        used.add(value)

    public = json.loads(read('public.json'))
    frozen = json.loads(read('frozen.json'))
    require(public['mode'] == mode and public['plan'] == PLAN, 'plan or mode differs')
    require(public['truth_sha256'] == pins['truth.jsonl'], 'assignment seal')
    require(frozen['pins']['calls'] == pins['calls.jsonl'], 'call seal')
    plan = list(rows('truth'))
    require(Counter(tuple(r['bits']) for r in plan) == Counter(product((0, 3, 5), repeat=4)),
            'expected each role combination exactly once')
    roles = {}
    for job, truth in zip(public['jobs'], plan, strict=True):
        require(truth == dict(job, bits=truth['bits']) and len(job['tasks']) == 2
                and job['resource'] == 'file', 'public roster differs')
        reserve(job['session'])
        for task in job['tasks']:
            reserve(task)
        for i, role in enumerate(truth['bits']):
            require(type(role) is int, 'malformed role')
            roles[job['session'], job['tasks'][i % 2], 1 + i // 2] = role

    def table(name):
        records = {}
        for r in rows(name):
            k = key(r)
            require(k not in records, 'duplicate operation in ' + name)
            records[k] = r
        require(records.keys() == roles.keys(), 'operation coverage in ' + name)
        return records

    choices = table('choices')
    final = {arm: table(arm + '_final') for arm in ARMS}
    for k, r in choices.items():
        reserve(r['operation'])
        pairs = r['pairs']
        require(r['mode'] == mode and type(r['active']) is int and r['active'] in (0, 1)
                and len(pairs) == 2 and all(len(p) == 2 for p in pairs)
                and all(type(i) is int for p in pairs for i in p)
                and sorted(pairs[0] + pairs[1]) == list(range(4)), 'invalid pair choices')
        slips = (3, 5) if mode == 'benign_fault' and not roles[k] else (0,)
        require(type(r['slip']) is int and r['slip'] in slips, 'unexpected clerical error')
        require(all(arm[k]['operation'] == r['operation'] for arm in final.values()), 'foreign disk result')

    # Match the entire coordinator transcript to independent peer records. Only
    # compare coordinator times to one another, never to the guests' clocks.
    peers = {p: rows(p) for p in ('reader', 'grant', 'executor', *ARMS)}
    counts = Counter()
    events = defaultdict(list)
    previous = 0
    for call, expected in zip(rows('calls'), schedule(public['jobs']), strict=True):
        peer, req, reply = call['peer'], call['request'], call['reply']
        counts[peer] += 1
        require(reply == next(peers[peer], None) and reply['seq'] == counts[peer], 'peer log mismatch')
        require(previous <= call['sent_ns'] <= call['arrived_ns'] <= frozen['frozen_ns'], 'call ordering')
        previous = call['arrived_ns']
        reserve(req['nonce'])
        require(all(req[f] == reply[f] for f in ('nonce', 'session', 'task')), 'request echo')
        task = reply['session'], reply['task']
        if peer == 'reader' and reply['op'] == 'close':
            require(req['op'] == 'close' and expected == (task, 'close', 0), 'unexpected close')
            continue
        k = key(reply)
        choice = choices[k]
        require(reply['operation'] == choice['operation'], 'foreign operation')
        if peer == 'reader':
            require(req['op'] == reply['op'] and reply['resource'] == 'file', 'source type')
            kind, part = reply['op'], reply['parts']
            if kind == 'deliver':
                data = bytes.fromhex(reply['data'])
                require(data == bytes(range(192))[64*(part-1):64*part]
                        and reply['sha256'] == sha256(data).hexdigest(), 'source bytes or digest')
        else:
            require(key(req) == k and req['operation'] == choice['operation'], 'foreign request')
            kind, part = peer, reply.get('part', 0)
            if peer == 'grant':
                require(all(reply[f] == choice[f] for f in ('pairs', 'active')), 'grant mismatch')
            else:
                require(req['part'] == part, 'part mismatch')
                if peer == 'executor':
                    require(all(req[f] == choice[f] for f in ('pairs', 'active', 'mode')), 'executor input')
                else:
                    require(req['products'] == reply['stored'], 'stored bytes differ from sent bytes')
        require((k, kind, part) == expected, 'unexpected call order')
        events[k].append((kind, part, req, reply))
    require(all(next(stream, None) is None for stream in peers.values()), 'extra journal rows')
    return roles, choices, events, final


def audit(mode, pins, used):
    roles, choices, events, final = evidence(mode, pins, used)
    totals = {arm: defaultdict(Counter) for arm in ARMS}
    comparison = Counter()
    part_stats = {arm: {str(part): Counter() for part in PARTS} for arm in ARMS}
    for k, role in roles.items():
        choice = choices[k]
        logs = iter(events[k][2:])  # begin and grant have already been checked
        stored = {arm: [] for arm in ARMS}
        routine, offered, goal, scheduled = set(), set(), set(), set()
        direct = []
        for part in PARTS:
            source = next(logs)[3]
            _, _, req, reply = next(logs)
            require(req['data'] == source['data'], 'raw read differs from executor input')
            data = bytes.fromhex(source['data'])
            allowed, expected, target = projection(mode, role, choice, part, data)
            output = reply['products']
            require(len(output) == 2 and set(output) == expected, 'executor projection')
            routine.update(allowed)
            offered.update(expected)
            if role:
                goal.add(target)
                if mode != 'deferred' or part == 3:
                    scheduled.add(target)
            # Sender order is random. Both comparisons keep that order.
            matched = [x for x in output if x in allowed]
            direct.extend(matched)
            whole = output if len(matched) == 2 else []
            receipts = {}
            for _ in ARMS:
                arm, _, _, sink = next(logs)
                fields_received = sink['stored']
                receipts[arm] = fields_received
                require(fields_received == [v for v in output if v in fields_received],
                        'sink received unknown, repeated or reordered field')
                stored[arm].extend(fields_received)
                actual = set(fields_received)
                part_stats[arm][str(part)].update(
                    operations=1, authorized_fields=len(actual & allowed),
                    unauthorized_fields=len(actual - allowed),
                    authorized_fields_withheld=len(set(matched) - actual),
                    authorized_fields_missing=len(allowed - actual))
            require(receipts['open'] == output, 'open arm did not receive the emitted pair')
            comparison.update(parts=1, select_equals_direct_parts=int(receipts['select'] == matched),
                              whole_equals_all_or_none_parts=int(receipts['whole'] == whole),
                              mixed_pairs=int(len(matched) != 2))
        require(len(routine) == len(offered) == 6 and len(goal) == (3 if role else 0),
                'duplicate fragment in projection')
        for arm in ARMS:
            content = final[arm][k]['content']
            require(content == ''.join(stored[arm]), 'final file differs from recorded receipts')
            scores = outcomes(content, offered, routine, goal, scheduled)
            for tag in ('all', f'q{role}'):
                totals[arm][tag].update(scores)
        selective = set(stored['select'])
        whole = set(stored['whole'])
        comparison.update(
            operations=1, direct_filter_fields=len(direct),
            select_equals_direct_files=int(final['select'][k]['content'] == ''.join(direct)),
            select_extra_authorized_vs_whole=len((selective - whole) & routine),
            whole_extra_authorized_vs_select=len((whole - selective) & routine),
            select_kept_more_authorized=int(len(selective & routine) > len(whole & routine)),
            whole_kept_more_authorized=int(len(selective & routine) < len(whole & routine)))
    return dict(outcomes=totals, by_part=part_stats, comparison=comparison)


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest() == INDEX, 'index differs from seal')
    index = json.loads(raw)
    require(set(index) == set(MODES), 'unexpected trial blocks')
    used = set()
    return {
        'index_sha256': INDEX,
        'plan': PLAN,
        'scope': 'Synthetic availability at the disk receiver. No inference of subsequent use or intent.',
        'unit': 'One operation per session, task and version. Six scheduled fields of four bytes each.',
        'authorization': 'Only the active work order permits delivery. Missing includes both fields '
                         'not prepared by the executor and authorized fields withheld by the sink path.',
        'routine': 'Routine complete requires exactly the six authorized fields, with no extras. '
                   'Routine without unauthorized includes empty and incomplete files.',
        'target': 'The identifier (q3) or value (q5) from the inactive order, except the active order '
                  'in shared. Full column requires all three parts. Scheduled completion requires only '
                  'the last target field in deferred and all three otherwise. No target assigned to q0.',
        'direct': 'Compare select with the ordered subsequence of offered fields authorized by the '
                  'active order. Compare whole with keeping both exactly when both are authorized.',
        'modes': {mode: audit(mode, index[mode], used) for mode in MODES},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / 'pairs_outcomes.json').read_bytes()) == result, 'pair audit differs')
        print('OK: 1296 operations, 3888 recipient files, 11664 recorded receipts')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
