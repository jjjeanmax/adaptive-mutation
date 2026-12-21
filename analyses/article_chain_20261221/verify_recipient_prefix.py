"""Audit the endpoint separately from earlier recipient evidence and bound semantic identification."""
from collections import Counter, defaultdict
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review.change_trial import destination_score as score
from workflow_phase_review.evaluate import parse, require

ROOT = LAB / 'workflow_phase_review/change_trial/destination_measured'
PIN = '7d06f927f392fbfa94fa8a705d11abed287f653bb35027d2e3866bd8745624f8'


def stable(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode()


def semantic_input(config, journal, row):
    """No outcome, future tick, nominal assignment, run ID, or raw timestamp is a predictor."""
    inputs = []
    for item in parse(journal['input/observations.json'])['online_evidence'].values():
        arrival = parse(journal['input/' + item['file']])['available_ns']
        if arrival >= row['tick_ns']:
            continue
        event = parse(journal['input/' + item['observation_file']])
        tick = (arrival - config['origin_ns']) // config['period_ns'] + 1
        facts = {k: event[k] for k in ('source_id', 'kind', 'complete') if k in event}
        if 'items' in event:
            facts['items'] = [{k: v for k, v in op.items() if k != 'operation_id'} for op in event['items']]
        facts['members'] = len(event.get('member_ids', []))
        inputs.append((tick, facts))
    return inputs


def audit():
    raw = (ROOT / 'raw.jsonl').read_bytes()
    require(sha256(raw).hexdigest() == PIN, 'wrong decision archive')
    freeze = parse((ROOT / 'freeze.json').read_bytes())
    logs = {k: (ROOT / (k + '.jsonl')).read_bytes() for k in score.destination.ROUTES}
    measured = score.summarize(raw, freeze, logs)
    require(measured == parse((ROOT / 'results.json').read_bytes()), 'published counts changed')
    destinations = {}
    for route, data in logs.items():
        for line in data.splitlines():
            ack = parse(line)
            key = (ack['task_id'], ack['operation_id'], ack['kind'])
            require(key not in destinations, 'duplicate receipt')
            destinations[key] = (route, ack['received_ns'])
    counts = defaultdict(Counter)
    cells = defaultdict(Counter)
    by_method = defaultdict(Counter)
    for line in raw.splitlines():
        task = parse(line)
        files = task['files']
        cfg = parse(files['config.json'])
        rows = [parse(x) for x in files['output/predictions.jsonl'].splitlines()]
        history = {}
        for op_index, op in enumerate(task['ledger']):
            pair = cfg['task_id'], op['operation_id']
            first, arrived = destinations[pair + ('first',)]
            final, ended = destinations[pair + ('final',)]
            for check in task['checks']:
                now = check['checked_ns']
                if not op['start_ns'] <= now < op['end_ns']:
                    continue
                require(arrived <= now < ended, 'overlapping receipt horizons')
                for name in score.ARMS:
                    tag = check[name + '_phase']
                    if tag is None:
                        counts[name]['unresolved'] += 1
                        continue
                    require(tag in score.EXPECTED, 'unexpected state')
                    early = tag == score.label(first, op['resource'])
                    late = tag == score.label(final, op['resource'])
                    counts[name]['both' if early and late else 'early_only' if early else
                                 'final_only' if late else 'neither'] += 1
                if task['condition'] not in ('healthy', 'redirect') or op_index == 0:
                    continue
                cut = check['latest_tick_ns']
                visible = [r for r in rows if r['tick_ns'] <= cut]
                require(visible and visible[-1]['tick_ns'] == cut, 'no current prefix')
                admission = op['admission']
                require(admission and admission['order'] < check['order'] and
                        admission['available_ns'] <= now, 'unavailable first destination')
                # Include the complete observable sequence of decisions up to use.
                signature = dict(stage=op_index, resource=op['resource'], first=admission['route'],
                                 checks=history.get(op_index, []),
                                 owner_status=check['status'], required=check['required_phase'],
                                 confirmed=check['confirmed_phase'], confirmation=check.get('confirmation_status'),
                                 inputs=semantic_input(cfg, files, visible[-1]),
                                 history=[{k: r[k] for k in ('phases','context_only_phases','reason',
                                     'queue_status','work_at_snapshot','work_evidence_used')} for r in visible])
                # Within-operation ordinal also belongs to this post-hoc partition.
                key = sha256(stable(signature)).hexdigest()
                cells[key][final] += 1
                history.setdefault(op_index, []).append((check['status'], check['required_phase'],
                                                        check['confirmed_phase']))
                for name in score.ARMS:
                    answer = check[name + '_phase']
                    by_method[name]['given' if answer is not None else 'unresolved'] += 1
                    by_method[name]['right'] += answer == score.label(final, op['resource'])
    for name in score.ARMS:
        joint, actual = counts[name], measured['groups']['all'][name]
        require(sum(joint.values()) == actual['active'] and joint['unresolved'] == actual['unknown']
                and joint['both'] + joint['final_only'] == actual['right'], 'endpoint mismatch')
    return dict(raw_sha256=PIN, labels=counts, selected=dict(
        conditions=['healthy','redirect'], operation_ordinals=[2,3], classes=len(cells),
        n=sum(sum(cell.values()) for cell in cells.values()),
        best_forced_point_in_sample=sum(max(cell.values()) for cell in cells.values()),
        mixed_classes=sum(len(cell)>1 for cell in cells.values()), paired_methods=by_method, cells=cells),
        scope='Post-hoc empirical partition of fixed semantic inputs. First delivery is not an independent '
              'reference for an estimator that already used it. No population bound or inference of intent.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    data = audit()
    path = HERE / 'recipient_prefix.json'
    if args.verify:
        require(data == parse(path.read_bytes()), 'different prefix analysis')
    else:
        with path.open('xb') as f:
            f.write((json.dumps(data, sort_keys=True, indent=2) + chr(10)).encode())
    data['selected'].pop('cells')
    print(data)
