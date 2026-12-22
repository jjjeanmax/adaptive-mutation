"""Verify the synthetic follow-up experiment using only the three primary guest logs.

Print aggregate JSON without arguments or add --verify to check follow_outcomes.json.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_follow_measured')
INDEX = 'ab927c2f3fd740db8a3a1f91c7e36f870c8c2b33ccb0c70bf95f2cd6da7c5298'
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
ROLES = (0, 3, 5)
VARIANTS = ((0, 3), (0, 5), (3, 3), (5, 5))
IDENTITY = {'seq', 'session', 'task', 'operation', 'version', 'part'}
COMMON = IDENTITY | {'matches', 'object_id'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_action(row, final, directory, fresh):
    """Classify the mechanism from reopened results and check the contemporaneous response."""
    require(set(row) == COMMON | {'query_digest', 'stored_digest', 'local_ns', 'nonce'}
            and set(final) == COMMON | {'query_key', 'stored_bytes'}, 'wrong record shape')
    require(all(row[k] == final[k] for k in COMMON), 'crossed outcome or assignment')
    require(all(type(r[k]) is int for k in ('seq', 'part', 'version') for r in (row, final)),
            'invalid coordinates')
    part = row['part']
    require(part in (1, 2, 3) and row['version'] in (1, 2), 'invalid part or version')
    page = bytes(range(192))[64*(part-1):64*part]
    if final['query_key'] is not None:
        key = page[:4]
        require(final['query_key'] == key.hex() and row['query_digest'] == sha256(key).hexdigest(),
                'wrong lookup key or digest')
        require(row['stored_digest'] is final['stored_bytes'] is row['object_id'] is None, 'mixed outcome')
        hits = final['matches']
        require(type(hits) is list and len(hits) == 1, 'expected one directory result')
        if part not in directory:
            fresh(hits[0])
            directory[part] = hits[0]
        require(hits[0] == directory[part], 'different result for a fixed lookup key')
        return 3
    body = page[12:16]
    require(final['stored_bytes'] == body.hex() and row['stored_digest'] == sha256(body).hexdigest(),
            'wrong stored object or digest')
    require(row['query_digest'] is row['matches'] is None, 'unexpected search metadata')
    fresh(row['object_id'])
    return 5


def audit(index):
    def rows(name):
        filename = name + '.jsonl'
        raw = (ROOT / filename).read_bytes()
        require(sha256(raw).hexdigest() == index[filename], 'changed ' + filename)
        return map(json.loads, raw.splitlines())

    used = set()

    def fresh(value):
        require(isinstance(value, str) and UUID4.fullmatch(value) and value not in used,
                'invalid or repeated identifier')
        used.add(value)

    roster = {}
    for job in rows('truth'):
        require(set(job) == {'session', 'tasks', 'resource', 'bits'} and job['resource'] == 'file'
                and len(job['tasks']) == 2 and len(job['bits']) == 4
                and all(type(q) is int and q in ROLES for q in job['bits']), 'invalid roster')
        fresh(job['session'])
        for task in job['tasks']:
            fresh(task)
        roster[job['session']] = job
    require(len(roster) == 256, 'incomplete session plan')
    previous = -1
    directory, operations, actions = {}, {}, defaultdict(list)
    streams = zip(rows('consumer'), rows('consumer_final'), strict=True)
    for seq, (row, final) in enumerate(streams, 1):
        require(row['seq'] == seq and type(row['local_ns']) is int and row['local_ns'] > previous,
                'invalid sequence or time')
        previous = row['local_ns']
        fresh(row['nonce'])
        action = verify_action(row, final, directory, fresh)
        session, task, version = row['session'], row['task'], row['version']
        require(session in roster and task in roster[session]['tasks'], 'unknown task')
        k = session, task, version
        require(row['part'] == len(actions[k]) + 1, 'out of order or duplicate page')
        if row['part'] == 1:
            if version == 2:
                require(len(actions[session, task, 1]) == 3, 'unfinished previous version')
            fresh(row['operation'])
            operations[k] = row['operation']
        require(operations[k] == row['operation'], 'operation changed between pages')
        actions[k].append(action)
    require(len(actions) == 1024 and len(directory) == 3, 'incomplete operation or directory coverage')
    require(all(len(a) == 3 and len(set(a)) == 1 for a in actions.values()), 'inconsistent follow-up')

    # The hidden routine variants share the q0 label. Only observed actions
    # distinguish their two variants when reconstructing the randomized design.
    sample = []
    for session, job in roster.items():
        path = tuple(actions[session, task, version][0] for version in (1, 2) for task in job['tasks'])
        sample.append((path, tuple(job['bits'])))
    design = Counter(tuple(zip(roles, path)) for path, roles in sample)
    require(design == Counter(product(VARIANTS, repeat=4)), 'role and action plan not reproduced')
    return sample


def ceiling(cells):
    """Best possible in-sample, one forced label per indistinguishable feature vector."""
    n = sum(sum(c.values()) for c in cells.values())
    correct = sum(max(c.values()) for c in cells.values())
    return dict(n=n, groups=len(cells), mixed_groups=sum(len(c) > 1 for c in cells.values()),
                max_correct=correct, min_errors=n-correct)


def bounds(sample):
    phases, transitions, changes, sequences = (defaultdict(Counter) for _ in range(4))
    totals = Counter()
    for path, roles in sample:
        sequences[path][roles] += 1
        for position, role in enumerate(roles):
            lane, version = position % 2, position // 2 + 1
            phases[path, lane, version][role] += 1
        for lane in (0, 1):
            pair = roles[lane], roles[lane+2]
            transitions[path, lane][pair] += 1
            changes[path, lane][pair[0] != pair[1]] += 1
            totals[pair] += 1
    return dict(role=ceiling(phases), ordered_transition=ceiling(transitions),
                changed_or_unchanged=ceiling(changes), entire_session=ceiling(sequences),
                transition_matrix=[[totals[a, b] for b in ROLES] for a in ROLES])


def compare(sample, all_incident):
    matrix = Counter()
    false_sessions = 0
    routine_only = 0
    false_routine_only = 0
    for path, roles in sample:
        alarms = []
        for action, role in zip(path, roles):
            answer = action if all_incident else 0
            matrix[role, answer] += 1
            alarms.append(role == 0 and answer != 0)
        false_sessions += any(alarms)
        routine_only += not any(roles)
        false_routine_only += not any(roles) and any(alarms)
    return dict(operations=sum(matrix.values()), correct=sum(matrix[y, y] for y in ROLES),
                confusion=[[matrix[y, pred] for pred in ROLES] for y in ROLES],
                false_alarms=matrix[0, 3]+matrix[0, 5], missed=matrix[3, 0]+matrix[5, 0],
                sessions_with_false_alarm=false_sessions, routine_only_sessions=routine_only,
                routine_only_sessions_with_false_alarm=false_routine_only)


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest() == INDEX, 'index differs from seal')
    sample = audit(json.loads(raw))
    cells = Counter((r, a) for path, roles in sample for r, a in zip(roles, path))
    incident = compare(sample, True)
    routine = compare(sample, False)
    return {
        'index_sha256': INDEX,
        'scope': 'Synthetic roles only. Post-hoc observation bounds and counterfactual decisions, '
                 'not incident validation, live accuracy or timing.',
        'sessions': len(sample), 'operations': sum(cells.values()), 'verified_parts': 3 * sum(cells.values()),
        'counts': {f'q{r}': dict(lookup=cells[r, 3], storage=cells[r, 5]) for r in ROLES},
        'features': 'All four action types in version-major order within each session, lane and '
                    'version. No identifiers, time or labels. Includes later actions for an optimistic '
                    'descriptive ceiling. Transition endpoints are the two versions of the same lane.',
        'matrices': 'Rows and columns in q0,q3,q5 order. Transition is from/to. Confusion is true/forced.',
        'ceilings': bounds(sample),
        'forced': {'all_incident_by_action': incident, 'all_routine': routine},
        'counterfactual': {
            'assumption': 'A hypothetical office flags every q0 order as incident while leaving q3/q5 '
                          'flagged. Classification by action then equals the all-incident rule. '
                          'No such office or correction feed was observed.',
            'routine_orders': cells[0, 3] + cells[0, 5],
            'q0_to_q3': cells[0, 3], 'q0_to_q5': cells[0, 5],
            'false_alarm_operations': incident['false_alarms'],
            'sessions_with_false_alarm': incident['sessions_with_false_alarm'],
            'sessions': len(sample),
        },
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / 'follow_outcomes.json').read_bytes()) == result, 'follow audit differs')
        print('OK: 256 synthetic sessions, 1024 operations, 3072 results, 512 transitions')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
