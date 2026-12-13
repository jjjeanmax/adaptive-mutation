"""Replay a pinned, observation-only archive into retrospective task-scoped phase rows."""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from .evaluate import (anchored, binding, binding_fields, load_task_observation, names, natural, parse,
                       pinned, require, roster_index)
from .relation import CODES, KINDS, UNKNOWN, Witness, interpret


def replay(folder, manifest_sha):
    root = Path(folder).resolve(strict=True)
    manifest = parse(pinned(anchored(root, 'observations.json'), manifest_sha))
    require(isinstance(manifest, dict) and set(manifest) == {'profile','roster_sha256','online_evidence','sources'}
            and manifest['profile'] == 'Lab02-task-observer-input/1'
            and isinstance(manifest['online_evidence'], dict), 'invalid observation-only manifest')
    sources = manifest['sources']
    require(isinstance(sources,dict) and names(list(sources)), 'invalid source registry')
    for policy in sources.values():
        require(isinstance(policy,dict) and set(policy)=={'kinds','max_age_ns'} and names(policy['kinds'])
                and set(policy['kinds']) <= KINDS and natural(policy['max_age_ns']) and policy['max_age_ns']>0,
                'invalid source kinds or maximum age')
    roster = parse(pinned(anchored(root, 'roster.json'), manifest['roster_sha256']))
    enrollment = roster_index(roster, task_bound=True)
    events = defaultdict(list)
    for ref, entry in manifest['online_evidence'].items():
        receipt, raw = load_task_observation(root, ref, entry)
        key = binding(receipt, task_bound=True)
        require(key in enrollment, 'observation outside enrolled tasks')
        body = parse(raw)
        require(isinstance(body,dict) and set(body)=={'kind','source_id','binding','task_id','asof_ns'},
                'expected atomic operational assertion without reference labels or future end')
        source = receipt['source_id']
        require(source in sources and body['source_id']==source and binding(body,task_bound=True)==key
                and body['kind'] in sources[source]['kinds'], 'unregistered issuer, kind or foreign binding')
        asof = body['asof_ns']
        require(natural(asof) and asof<=receipt['available_ns'], 'observation as-of time after receipt')
        # Validity is a registered freshness horizon, never an adjudicated end time.
        end = asof+sources[source]['max_age_ns']
        events[key].append(Witness(key[:5], body['kind'], asof, end, receipt['available_ns'], ref))

    # This profile has no verified A/B queue measurement; these placeholders satisfy
    # the archived relation signature. Its binary point does not select a phase.
    point, work = dict.fromkeys(CODES, 0), dict.fromkeys(CODES, UNKNOWN)
    for key, (origin, period, count, _) in enrollment.items():
        pending = iter(sorted(events[key], key=lambda w: w.available_ns))
        following = next(pending, None)
        active = []
        for i in range(1, count+1):
            tick = origin+i*period
            while following is not None and following.available_ns < tick:
                active.append(following)
                following = next(pending, None)
            active = [w for w in active if w.end_ns > tick]
            row = interpret(key[:5], tick, point, work, active)
            yield {**binding_fields(key), 'tick_ns':tick, 'issued_ns':None, 'phases':row['phases'],
                   'context_only_phases':row['phases'], 'work_evidence_used':False,
                   'reason':row['reason'], 'evidence_ids':row['evidence_ids'],
                   'observer_profile':'Lab02-context-task-replay/1', 'telemetry':'unknown'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    for row in replay(args.archive, args.manifest_sha256):
        print(json.dumps(row, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
