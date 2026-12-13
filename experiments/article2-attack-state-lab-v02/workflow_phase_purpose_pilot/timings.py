"""Descriptive timing after the registered experiment, using the QPC clock of the local run."""
from argparse import ArgumentParser
import json
from pathlib import Path
from statistics import median

from .score import by_task, score
from .study import HERE


def summary(values):
    return {'min_ns': min(values), 'median_ns': median(values), 'max_ns': max(values), 'n': len(values)}


def times(folder):
    score(folder)
    receipts = [json.loads(line) for line in (folder / 'predictions.jsonl').read_bytes().splitlines()]
    ref = json.loads((folder / 'reference.json').read_bytes())
    intervals = by_task(ref['intervals'])
    task_latency, receipt_latency, durations, overlap = [], [], [], []
    for row in receipts:
        jobs = [intervals[b['task']] for b in row['bindings']]
        overlap.append(min(job['end_ns'] for job in jobs) - max(job['start_ns'] for job in jobs))
        receipt_latency.append(row['delivered_ns'] - row['tick_ns'])
        for job in jobs:
            task_latency.append(row['delivered_ns'] - job['start_ns'])
            durations.append(job['end_ns'] - job['start_ns'])
    return {'start_to_delivery': summary(task_latency), 'decision_cut_to_delivery': summary(receipt_latency),
            'task_duration': summary(durations), 'pair_overlap': summary(overlap)}


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, default=HERE / 'measured')
    print(json.dumps(times(parser.parse_args().folder), indent=2))
