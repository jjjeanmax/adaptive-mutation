"""Reproduce the observed cuts, join actual receiving logs and count both members in time."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from .estimator import CLASSES, PROFILES, estimate
from .study import DIGEST, HERE, MS, PLAN, canonical, registered


def require(ok, message):
    if not ok:
        raise ValueError(message)


def by_task(records):
    result = {row['binding']['task']: row for row in records}
    require(len(result) == len(records), 'duplicate task reference')
    return result


def score(folder):
    source = (folder / 'predictions.jsonl').read_bytes()
    rows = [json.loads(line) for line in source.splitlines()]
    freeze = json.loads((folder / 'freeze.json').read_bytes())
    ref = json.loads((folder / 'reference.json').read_bytes())
    require(sha256(source).hexdigest() == freeze['predictions_sha256'] == ref['predictions_sha256']
            and registered() == freeze['registration_sha256']
            and freeze['frozen_ns'] < ref['opened_ns'], 'prediction freeze differs')
    intervals, receipts = by_task(ref['intervals']), by_task(ref['receipts'])
    require(set(intervals) == set(receipts), 'incomplete reference stream')
    require(Counter(row['condition'] for row in rows) ==
            Counter(PLAN['conditions'] * PLAN['pairs_per_condition']), 'incomplete condition schedule')
    counter_keys = ('pairs', 'tasks', 'delivered_in_time', 'singleton', 'correct_singleton',
                    'wrong_singleton', 'timely_correct', 'unknown', 'false_exercise_on_maintenance',
                    'pairs_both_timely_correct')
    def blank():
        return Counter(dict.fromkeys(counter_keys, 0))
    totals = {p: blank() for p in PROFILES}
    by_condition = {mode: {p: blank() for p in PROFILES} for mode in PLAN['conditions']}
    seen = set()
    sessions = set()
    for row in rows:
        mode = row['condition']
        items = row['bindings']
        require(len(items) == 2 and items[0]['task'] != items[1]['task'], 'expected a pair')
        require({k:v for k,v in items[0].items() if k != 'task'} ==
                {k:v for k,v in items[1].items() if k != 'task'}, 'mismatched observable signature')
        require(items[0]['session'] not in sessions, 'reused session')
        sessions.add(items[0]['session'])
        labels = set()
        successes = Counter()
        for binding in items:
            key = binding['task']
            require(key not in seen and key in intervals and key in receipts, 'missing or repeated task')
            seen.add(key)
            job, receipt = intervals[key], receipts[key]
            require(job['binding'] == receipt['binding'] == binding and receipt['sha256'] == job['sha256'] == DIGEST,
                    'unverified content or binding')
            started, ended = job['start_ns'], job['end_ns']
            require(started < ended <= receipt['received_ns'], 'inconsistent interval')
            tick, delivered = row['tick_ns'], row['delivered_ns']
            require(tick <= delivered < freeze['frozen_ns'], 'delivery outside collection')
            timely = started <= tick <= delivered <= min(ended, started + PLAN['technical_deadline_ms_from_task_start'] * MS)
            label = receipt['actual_destination']
            labels.add(label)
            for profile in PROFILES:
                predicted = estimate(binding, row['evidence'], tick, profile)
                require(predicted == row['predictions'][key][profile], 'observer replay differs')
                point = len(predicted) == 1
                correct = point and predicted[0] == label
                successes[profile] += bool(timely and correct)
                by_condition[mode][profile].update(
                    tasks=1, delivered_in_time=int(timely), singleton=int(point),
                    correct_singleton=int(correct), wrong_singleton=int(point and not correct),
                    timely_correct=int(correct and timely), unknown=int(not point),
                    false_exercise_on_maintenance=int(label == 'maintenance' and predicted == ['exercise']))
        require(labels == set(CLASSES), 'pair lacks opposing independently observed destinations')
        for profile in PROFILES:
            by_condition[mode][profile].update(pairs=1, pairs_both_timely_correct=int(successes[profile] == 2))
    require(set(intervals) == seen, 'orphan reference')
    for cell in by_condition.values():
        for profile in PROFILES:
            totals[profile].update(cell[profile])
    return dict(pairs=len(sessions), known_destinations=len(seen), independently_labelled_attack_phase_intervals=0,
                predictions_sha256=freeze['predictions_sha256'], reference_sha256=sha256((folder / 'reference.json').read_bytes()).hexdigest(),
                totals=totals, conditions=by_condition)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=HERE / 'measured')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    if args.verify:
        require(result == json.loads((args.folder / 'result.json').read_bytes()), 'published counts differ')
    print(json.dumps(result, indent=2, sort_keys=True))
