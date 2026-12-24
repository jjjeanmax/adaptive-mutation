"""Merge task-local input and receiver journals before the holder releases any labels."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from .delivery_endpoint import policy_settings, receiver_index
from .evaluate import (anchored, binding, load_task_observation, parse, pinned, pred_index, require,
                       roster_index)
from .external_gate import (OPERATION_PROFILE, STRICT_PROFILES, cohort_identity_issue, prepare,
                            registered_sources, reproducible)
from .task_replay import WORK_INPUT


def encode(value):
    return (json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n').encode()


def combine(folder, plan_sha, captures_sha):
    """Keep immutable enrollment, original decision bytes, and exact input registration order."""
    root = Path(folder).resolve(strict=True)

    def read(name, pin):
        return parse(pinned(anchored(root, name), pin))

    plan = prepare(read('external_plan.json', plan_sha))
    roster = roster_index(read('roster.json', plan['roster_sha256']), task_bound=True)
    policy = read('delivery_policy.json', plan['policy_sha256'])
    require(policy['roster_sha256'] == plan['roster_sha256'] and policy['layout'] == 'paired_envelope' and
            policy['max_exclusion_risk'] == plan['max_truth_exclusion_fraction'], 'policy differs from plan')
    membership = policy_settings(policy, roster, task_bound=True)
    if plan['profile'] == OPERATION_PROFILE:
        issue = cohort_identity_issue(membership)
        if issue:
            raise ValueError(issue)
    sources = registered_sources(pinned(anchored(root, 'source_registration.json'), plan['registration_sha256']),
                                 profile=plan['profile'])
    receiver = dict(profile='Lab02-phase-receiver/2', source_id=policy['receiver_source_id'], receipts=[])
    index, observed, records, wire, seen = {}, {}, [], [], set()
    captures = read('captures.json', captures_sha)
    require(isinstance(captures, list) and len(captures) == len(roster), 'incomplete task capture list')
    for entry in captures:
        require(isinstance(entry, dict) and set(entry) == {'inputs', 'receiver', 'observations_sha256',
                'predictions_sha256', 'receiver_sha256'}, 'expected pinned task captures')
        inputs = anchored(root, entry['inputs'] + '/observations.json')
        task = parse(pinned(inputs, entry['observations_sha256']))
        require(task.get('profile') == WORK_INPUT and
                json.dumps(task['sources'], sort_keys=True) == json.dumps(sources, sort_keys=True),
                'unregistered task sources')
        single = roster_index(read(entry['inputs'] + '/roster.json', task['roster_sha256']), task_bound=True)
        require(len(single) == 1, 'expected a single enrolled task')
        key, = single
        require(key not in seen and key in roster and single[key][:3] == roster[key][:3],
                'duplicate, foreign or rescheduled task')
        if plan['profile'] in STRICT_PROFILES:
            require(single[key][3] == roster[key][3], 'task enrollment end changed')
        seen.add(key)
        for ref, local in task['online_evidence'].items():
            require(ref not in index, 'reused observation identifier')
            receipt, _ = load_task_observation(inputs.parent, ref, local)
            require(binding(receipt, task_bound=True) == key and receipt['source_id'] in sources,
                    'foreign or unregistered observation')
            paths = {name: anchored(inputs.parent, local[name]).relative_to(root).as_posix()
                     for name in ('file', 'observation_file')}
            index[ref] = {**local, **paths}
            observed[ref] = {**receipt, **paths}
        data = pinned(anchored(root, entry['receiver'] + '/predictions.jsonl'), entry['predictions_sha256'])
        require(not data or data.endswith(b'\n'), 'unterminated decision stream')
        part = [parse(line) for line in data.splitlines()]
        pred_index(part, single, 'live', task_bound=True)
        received = read(entry['receiver'] + '/receiver.json', entry['receiver_sha256'])
        require(received['profile'] == receiver['profile'] and received['source_id'] == receiver['source_id']
                and all(binding(row, task_bound=True) == key for row in received['receipts']),
                'foreign task receiver')
        receiver['receipts'].extend(received['receipts'])
        records.extend(part)
        wire.append(data)
    online = dict(profile=WORK_INPUT, roster_sha256=plan['roster_sha256'], sources=sources, online_evidence=index)
    rows = {(binding(row, task_bound=True), row['tick_ns']): row for row in records}
    received = receiver_index(receiver, policy, rows, dict(online_source_ids=list(sources), evidence={}),
                              'live', task_bound=True, strict_stream=plan['profile'] in STRICT_PROFILES)
    require(reproducible(root, roster, sources, observed, records), 'predictions differ from registered input')
    result = dict(tasks=len(seen), scheduled_ticks=sum(grid[2] for grid in roster.values()),
                  decisions=len(records), received_pairs=len(received)//2)
    outputs = [('predictions.jsonl', b''.join(wire), 'predictions_sha256'),
               ('receiver.json', encode(receiver), 'receiver_sha256'),
               ('observations.json', encode(online), 'observations_sha256')]
    require(not any((root/name).exists() for name, _, _ in outputs), 'combined archive already exists')
    for name, payload, field in outputs:
        with (root/name).open('xb') as f:
            f.write(payload)
        result[field] = sha256(payload).hexdigest()
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--captures-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(combine(args.folder, args.plan_sha256, args.captures_sha256), indent=2))
