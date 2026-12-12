"""Use the frozen Q1 point model as a paired control on the Q2 replication."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

from workflow_queue_v1.dataset import digest, partition, read, registration
from workflow_queue_v1.runtime import CODES, load_model, positive_probability, require
from workflow_queue_v1.study import write


MODEL = 'f91c2be56bf19ff37ccf0c9622be2b0806d2d2ea0af4ac451b10f2e5758315e5'
POLICY = 'dff5a4921aab316b4b1a5b4885dad6d5f4d70f549d2b2d1f3bbc2bcd08e7f9b4'


def forecast(root, parent, destination):
    registration_record, _ = registration(root)
    declared = registration_record['replication']['paired_reference']
    require(registration_record['replication']['model_profile'] == 'W-Q2' and
            registration_record['replication']['parent_registration_sha256'] == digest(parent/'registration.json'),
            'expected a new replication of the parent instrumented service')
    engine = load_model(parent/'wq1-model.json', MODEL, parent/'wq1-policy.json', POLICY)
    require(declared['profile'] == 'W-Q1' and declared['model_sha256'] == MODEL
            and declared['policy_sha256'] == POLICY and declared['runtime_sha256'] == engine.policy['runtime_sha256'],
            'control differs from the preregistered reference')
    rows, _, source_sha, span = partition(root, 'TEST', False)
    require(span[0] > engine.policy['policy_end_ns'], 'TEST precedes policy freeze')
    answers = {}
    for row in rows:
        sample = row['sample']
        probabilities = (dict.fromkeys(CODES) if sample is None else
                         {c:positive_probability(sample, engine.model, c) for c in CODES})
        scores = engine.model['train_prevalence'] if sample is None else probabilities
        answers[row['tick_id']] = {
            'point': {c:int(scores[c] >= engine.policy['thresholds'][c]) for c in CODES},
            'measured_probability': probabilities
        }
    require(len(answers) == len(rows) == 3360, 'incomplete paired inventory')
    return write(destination, dict(profile='W-Q1-control-on-W-Q2', parent_model_sha256=MODEL,
                                   parent_policy_sha256=POLICY, run_id=registration_record['run_id'],
                                   registration_sha256=digest(root/'registration.json'),
                                   source_dataset_sha256=source_sha, predictions=answers))


def compare(root, point_path, point_pin, memory_path, memory_pin):
    point = read(point_path, point_pin)
    memory = read(memory_path, memory_pin)
    reg_pin = digest(root/'registration.json')
    rows, _, source_sha, _ = partition(root, 'TEST', False)
    ids = {row['tick_id'] for row in rows}
    require(point['profile'] == 'W-Q1-control-on-W-Q2' and point['parent_model_sha256'] == MODEL
            and point['parent_policy_sha256'] == POLICY and memory['profile'] == 'W-Q2'
            and point['registration_sha256'] == memory['registration_sha256'] == reg_pin
            and point['run_id'] == memory['run_id']
            and set(point['predictions']) == set(memory['predictions']) == ids
            and point['source_dataset_sha256'] == source_sha, 'unpaired forecasts')
    labeled, absent, _, _ = partition(root, 'TEST', True)
    def counts():
        return Counter({'both':0,'Q1_only':0,'Q2_only':0,'neither':0})
    result = {}
    for c in CODES:
        bins = {key: counts() for key in ('positive_tick_hit', 'negative_tick_false',
                'positive_session_hit_on_known_tick','absent_session_false')}
        # A session hit must occur inside an independently known active interval.
        ever, hit = defaultdict(lambda: [False,False]), defaultdict(lambda: [False,False])
        unknown = Counter()
        def category(a,b):
            return ('both' if b else 'Q1_only') if a else ('Q2_only' if b else 'neither')
        for row in labeled:
            sid, tid, y = row['session'], row['tick_id'], row['Y'][c]
            flags = [p['predictions'][tid]['point'][c] for p in (point,memory)]
            require(all(type(v) is int and v in (0,1) for v in flags), 'expected two binary forecasts')
            for i, flag in enumerate(flags):
                ever[sid][i] |= bool(flag)
                if y == 1:
                    hit[sid][i] |= bool(flag)
            if y is None:
                unknown['ticks'] += 1
            else:
                bins['positive_tick_hit' if y else 'negative_tick_false'][category(*flags)] += 1
        for pair in hit.values():
            bins['positive_session_hit_on_known_tick'][category(*pair)] += 1
        for sid in absent[c]:
            bins['absent_session_false'][category(*ever[sid])] += 1
        result[c] = dict(bins, truth_unknown_ticks=unknown['ticks'])
    return {'registration_sha256':reg_pin, 'Q1_forecast_sha256':point_pin,
            'Q2_forecast_sha256':memory_pin, 'paired_test_ticks':len(ids),'per_code':result}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='mode', required=True)
    run = subs.add_parser('forecast')
    run.add_argument('test', type=Path)
    run.add_argument('development', type=Path)
    run.add_argument('output', type=Path)
    audit = subs.add_parser('score')
    audit.add_argument('test', type=Path)
    for opt in ('point','point-pin','memory','memory-pin','output'):
        audit.add_argument('--'+opt, required=True)
    args = parser.parse_args()
    if args.mode == 'forecast':
        print(forecast(args.test, args.development, args.output))
    else:
        print(write(Path(args.output), compare(args.test, Path(args.point), args.point_pin,
                                              Path(args.memory), args.memory_pin)))
