"""Validate independent reference labels before fitting the r07 estimator."""
from collections import Counter, defaultdict
import json
from pathlib import Path


def audit_records(records, taxonomy_path=None):
    taxonomy_path = taxonomy_path or Path(__file__).parent / 'config/behavior_taxonomy_r07.json'
    taxonomy = json.loads(Path(taxonomy_path).read_text(encoding='utf-8'))
    mappings = {x['behavior']: set(x.get('attack_ids', [])) for x in taxonomy['mappings']}
    seen = set()
    family_scenarios = {}
    scenarios = defaultdict(Counter)
    labels_seen = Counter()
    ids_seen = Counter()
    for index, row in enumerate(records):
        required = {'family_id', 'scenario', 'window_index', 'state_label',
                    'attack_binary', 'behavior_labels', 'attack_ids', 'events'}
        if required - row.keys():
            raise ValueError(f'record {index}: missing fields {sorted(required - row.keys())}')
        state, attack = row['state_label'], row['attack_binary']
        if type(state) is not int or state not in range(6):
            raise ValueError(f'record {index}: state_label must be an integer q0-q5')
        if type(attack) is not int or attack not in (0, 1) or attack != int(state > 0):
            raise ValueError(f'record {index}: attack_binary contradicts state_label')
        family, scenario, window = row['family_id'], row['scenario'], row['window_index']
        if not isinstance(family, str) or not family or not isinstance(scenario, str) or not scenario:
            raise ValueError(f'record {index}: nonempty family and scenario required')
        if type(window) is not int or window < 0 or (family, window) in seen:
            raise ValueError(f'record {index}: duplicate or invalid family window')
        seen.add((family, window))
        if family in family_scenarios and family_scenarios[family] != scenario:
            raise ValueError(f'record {index}: family crosses scenario strata')
        family_scenarios[family] = scenario
        behaviors, attack_ids = row['behavior_labels'], row['attack_ids']
        if not isinstance(behaviors, list) or any(not isinstance(x, str) for x in behaviors):
            raise ValueError(f'record {index}: behavior_labels must be a string list')
        if not isinstance(attack_ids, list) or any(not isinstance(x, str) for x in attack_ids):
            raise ValueError(f'record {index}: attack_ids must be a string list')
        if len(set(behaviors)) != len(behaviors) or len(set(attack_ids)) != len(attack_ids):
            raise ValueError(f'record {index}: duplicate behavior or ATT&CK labels')
        if set(behaviors) - mappings.keys():
            raise ValueError(f'record {index}: unknown behavior label')
        expected = set().union(*(mappings[x] for x in behaviors)) if behaviors else set()
        if set(attack_ids) != expected:
            raise ValueError(f'record {index}: ATT&CK IDs do not match behavior taxonomy')
        if not attack and (behaviors or attack_ids):
            raise ValueError(f'record {index}: benign window has attack labels')
        if attack and not behaviors:
            raise ValueError(f'record {index}: attack window has no behavior label')
        singular = behaviors[0] if len(behaviors) == 1 else None
        if 'behavior_label' in row and row['behavior_label'] != singular:
            raise ValueError(f'record {index}: singular behavior label disagrees with multilabel target')
        if not isinstance(row['events'], list):
            raise ValueError(f'record {index}: events must be a list')
        scenarios[scenario]['windows'] += 1
        scenarios[scenario]['attack_windows'] += attack
        labels_seen.update(behaviors)
        ids_seen.update(attack_ids)
    return {'records': len(records), 'families': len(family_scenarios),
            'scenarios': {k: dict(v) for k, v in sorted(scenarios.items())},
            'behavior_support': dict(sorted(labels_seen.items())),
            'attack_id_support': dict(sorted(ids_seen.items())),
            'unrepresented_behaviors': sorted(mappings.keys() - labels_seen.keys()),
            'reference_labels_valid': True}
