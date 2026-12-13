"""Exhaustive synthetic delivery-order check of the two task-observer input profiles.

Each order contributes three decisions with a partial prefix and one with all four
receipts. The declared inventory permits both phases; there is no incident phase label.
"""
import hashlib
import itertools
import json
from pathlib import Path
import tempfile

from .task_replay import replay


# Source times stay fixed. Only the time of receipt changes between permutations.
EVENTS = {
    'case': ('context', 'incident_exclusive_task', 1),
    'access': ('access-sensor', 'access_attempt_recorded', 2),
    'cross': ('cross-zone-sensor', 'cross_zone_session_verified', 3),
    'inventory': ('inventory-owner', 'mechanism_inventory_complete', 4),
}
OWNER = {'binding': ['node', 'session', 'epoch', 'resource', 'clock'], 'task_id': 'task'}
PAIR = {'q2', 'q4'}


def write_json(path, value):
    raw = json.dumps(value, sort_keys=True).encode('utf-8')
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def replay_order(root, version, order):
    sources = {}
    observations = {}
    for position, event_id in enumerate(order, start=1):
        source, kind, source_time = EVENTS[event_id]
        sources[source] = {'kinds': [kind], 'max_age_ns': 100}
        body = {**OWNER, 'source_id': source, 'kind': kind, 'asof_ns': source_time}
        if event_id == 'inventory' and version == 2:
            body['member_ids'] = ['access', 'cross']
        body_path = root / (event_id + '.json')
        receipt_path = root / (event_id + '.receipt')
        receipt = {**OWNER, 'profile': 'Lab02-task-observation-receipt/1',
                   'source_id': source, 'evidence_id': event_id, 'available_ns': 10 * position - 1,
                   'observation_sha256': write_json(body_path, body)}
        observations[event_id] = {'source_id': source, 'observation_file': body_path.name,
                                  'file': receipt_path.name, 'sha256': write_json(receipt_path, receipt)}
    roster = [{**OWNER, 'origin_ns': 0, 'period_ns': 10, 'tick_count': len(order)}]
    pin = write_json(root / 'observations.json', {
        'profile': f'Lab02-task-observer-input/{version}',
        'sources': sources, 'online_evidence': observations,
        'roster_sha256': write_json(root / 'roster.json', roster),
    })
    rows = list(replay(root, pin))
    if [row['tick_ns'] for row in rows] != [10, 20, 30, 40]:
        raise ValueError('incomplete replay grid')
    return [set(row['phases']) for row in rows]


def compare():
    results = {}
    with tempfile.TemporaryDirectory() as directory:
        for version in (1, 2):
            counts = dict(orders=0, incomplete_ticks=0, premature_singleton_ticks=0,
                          orders_with_premature_singleton=0, incomplete_ticks_excluding_a_member_phase=0,
                          full_delivery_ticks=0, full_delivery_exact_pair=0)
            for order in itertools.permutations(EVENTS):
                *prefix, final = replay_order(Path(directory), version, order)
                singletons = sum(len(phases) == 1 for phases in prefix)
                counts['orders'] += 1
                counts['incomplete_ticks'] += len(prefix)
                counts['premature_singleton_ticks'] += singletons
                counts['orders_with_premature_singleton'] += int(singletons > 0)
                counts['incomplete_ticks_excluding_a_member_phase'] += sum(
                    not PAIR.issubset(phases) for phases in prefix)
                counts['full_delivery_ticks'] += 1
                counts['full_delivery_exact_pair'] += int(final == PAIR)
            results[f'Lab02-task-observer-input/{version}'] = counts
    return {'experiment': 'synthetic_inventory_delivery_order_control', 'profiles': results}


if __name__ == '__main__':
    print(json.dumps(compare(), indent=2))
