"""Post-hoc empirical bounds for the semantic inputs of each registered profile."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import json
from pathlib import Path

from .estimator import CLASSES, PROFILES, estimate
from .score import by_task, score
from .study import HERE


def group_counts(trials):
    results = {}
    for profile in PROFILES:
        groups = defaultdict(Counter)
        for visible_read, claim, actual in trials:
            signature = '|'.join([*([visible_read] if profile != 'agreement' else []),
                                  *([claim] if profile != 'queue' else [])])
            groups[signature][actual] += 1
        results[profile] = {
            'groups': {k: {label: counts[label] for label in CLASSES} for k, counts in sorted(groups.items())},
            'max_correct_forced_points': sum(max(c.values()) for c in groups.values()), 'total': len(trials)}
    return results


def analyze(folder):
    score(folder)
    receipts = by_task(json.loads((folder / 'reference.json').read_bytes())['receipts'])
    trials = []
    aligned_and_wrong = []
    for line in (folder / 'predictions.jsonl').read_bytes().splitlines():
        row = json.loads(line)
        for binding in row['bindings']:
            tick = row['tick_ns']
            timely_read = any(e['kind'] == 'reading' and e['target'] == binding['task'] and e['binding'] == binding
                              and e['source_ns'] <= e['available_ns'] < tick for e in row['evidence'])
            declared = estimate(binding, row['evidence'], tick, 'agreement')
            claim = 'claim_' + declared[0] if len(declared) == 1 else 'no_eligible_claim'
            trial = ('read_seen' if timely_read else 'read_unseen', claim, receipts[binding['task']]['actual_destination'])
            trials.append(trial)
            if row['condition'] in ('aligned', 'wrong_purpose'):
                aligned_and_wrong.append(trial)
    return {'all': group_counts(trials), 'aligned_and_wrong': group_counts(aligned_and_wrong)}


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=HERE / 'measured')
    print(json.dumps(analyze(parser.parse_args().folder), indent=2, sort_keys=True))
