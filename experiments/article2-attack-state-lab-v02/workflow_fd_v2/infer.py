"""Reproduce the W5 decision for one registered session and original tick."""
import argparse
import json
from pathlib import Path
import re

import numpy as np
from scipy.special import expit

from .admission import CODES, _bind_stream, _read, _registration, _rows, _sessions, require
from .study import decide, sealed
from .training import heads, load_model


def one_session(root, group, sid, tick_ns, *, policy_sha256, source_sha256):
    root = Path(root)
    require(type(group) is str and re.fullmatch(r'g[0-9]{3}', group), 'expected group gNNN')
    require(type(tick_ns) is int, 'expected original tick in nanoseconds')
    require(type(source_sha256) is str and re.fullmatch('[a-f0-9]{64}', source_sha256),
            'expected source digest')
    policy = sealed(root, policy_sha256)
    model = load_model(root / 'w5-model.json', policy['model_sha256'])
    reg, _, groups = _registration(root)
    index = int(group[1:])
    require(index in groups, 'unregistered group')
    spec = _sessions(groups[index]['sessions'])
    require(sid in spec, 'unregistered session')
    stream, _ = _read(root / group / 'source.json', source_sha256)
    bounds = _bind_stream(stream, reg, index, groups[index]['split'])
    sessions = _sessions(stream['sessions'])
    require(sessions.keys() == spec.keys(), 'source roster mismatch')
    obs = sessions[sid]
    offsets = spec[sid]['tick_offsets_ns']
    require(obs['ticks'] == [obs['origin_ns'] + ns for ns in offsets] and tick_ns in obs['ticks'],
            'expected registered original tick')
    # Admit only measurements received before the requested decision time.
    prefix = dict(obs, ticks=[tick_ns], samples=[s for s in obs['samples'] if s['received_ns'] < tick_ns])
    target = {'tick_offsets_ns': [tick_ns - obs['origin_ns']]}
    row, = _rows(reg, group, groups[index]['split'], target, prefix, None, bounds)
    artifact = model.record()
    vector = heads._matrix([row], artifact['feature_names'], artifact['TRAIN_medians'])[0]
    vector = (vector - np.asarray(artifact['scaler']['mean'])) / np.asarray(artifact['scaler']['scale'])
    probabilities, decisions, reasons = {}, {}, {}
    for code in CODES:
        head = artifact['heads'][code]
        logit = float(vector @ np.asarray(head['coefficients']) + head['intercept'])
        temperature = artifact['calibration']['temperatures'][code]
        p = float(expit(logit / temperature)) if row['source_eligible'] else None
        threshold = policy['thresholds'][code]
        probabilities[code] = p
        decisions[code] = decide(p, threshold)
        if row['source_gaps']:
            reasons[code] = row['source_gaps'][0]
        elif threshold is None:
            reasons[code] = 'policy_unavailable'
        elif decisions[code] is None:
            reasons[code] = 'between_policy_thresholds'
        else:
            reasons[code] = None
    return {'tick_id': row['tick_id'], 'run_id': reg['run_id'], 'mode': 'causal_as_of_replay',
            'source_sha256': source_sha256, 'model_sha256': model.sha256, 'policy_sha256': policy_sha256,
            'features': row['X'], 'probabilities': probabilities, 'W5': decisions, 'reasons': reasons}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('group', help='group identifier, e.g. g032')
    parser.add_argument('sid', help='enrolled session identifier')
    parser.add_argument('tick_ns', type=int, help='original Linux monotonic tick, ns')
    parser.add_argument('--policy-sha', required=True)
    parser.add_argument('--source-sha', required=True)
    args = parser.parse_args()
    print(json.dumps(one_session(args.root, args.group, args.sid, args.tick_ns,
                                 policy_sha256=args.policy_sha, source_sha256=args.source_sha), indent=2))
