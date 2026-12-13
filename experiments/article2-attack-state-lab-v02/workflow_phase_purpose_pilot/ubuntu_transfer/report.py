"""Verify transfer provenance and display original and transferred counts from raw records."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import sys

from ..score import score
from ..study import HERE, PROFILES, registered
from ..timings import times


TRANSFER = Path(__file__).resolve().parent


def verify_plan():
    plan = json.loads((TRANSFER / 'registration.json').read_bytes())
    if registered() != plan['original_registration_sha256']:
        raise ValueError('original registered estimator or collector differs')
    files = {'transfer_protocol': TRANSFER / 'PROTOCOL.md', 'report': Path(__file__),
             'workflow': HERE.parents[2] / '.github/workflows/lab02-purpose-transfer.yml',
             'windows_predictions': HERE / 'measured/predictions.jsonl',
             'timings_analysis': HERE / 'timings.py'}
    for key, path in files.items():
        if sha256(path.read_bytes()).hexdigest() != plan['sha256'][key]:
            raise ValueError('transfer input differs: ' + key)


def record(folder):
    verify_plan()
    row = {'platform': platform.system(), 'kernel': platform.release(), 'machine': platform.machine(),
           'python': platform.python_version(), 'run_id': os.environ['GITHUB_RUN_ID'],
           'attempt': os.environ['GITHUB_RUN_ATTEMPT'], 'commit': os.environ['GITHUB_SHA'],
           'image': os.environ.get('ImageOS'), 'image_version': os.environ.get('ImageVersion')}
    (folder / 'run.json').write_text(json.dumps(row, indent=2) + '\n', encoding='utf-8')
    if row['platform'] != 'Linux' or sys.version_info[:2] != (3, 12):
        raise ValueError('unexpected platform for the held-out run')


def report(folder):
    verify_plan()
    print('| Host | Inputs | Both timely / pairs | Timely correct / tasks | Wrong / singletons | Unknown / tasks | False exercise / routine sessions | Wrong on conflicting intent / tasks |')
    print('|---|---|---:|---:|---:|---:|---:|---:|')
    latencies = []
    for host, dataset in [('Windows', HERE / 'measured'), ('Ubuntu', folder)]:
        freeze = json.loads((dataset / 'freeze.json').read_bytes())
        expected = 'Windows' if host == 'Windows' else 'Linux'
        if freeze['os_family'] != expected:
            raise ValueError('incorrect host label')
        summary = score(dataset)
        timing = times(dataset)['start_to_delivery']
        latencies.append(f"{host}: {timing['min_ns'] / 1e6:.4f}, {timing['median_ns'] / 1e6:.4f}, {timing['max_ns'] / 1e6:.4f} ms.")
        for profile in PROFILES:
            s = summary['totals'][profile]
            wrong = summary['conditions']['wrong_purpose'][profile]
            print(f"| {host} | {profile} | {s['pairs_both_timely_correct']}/{s['pairs']} | "
                  f"{s['timely_correct']}/{s['tasks']} | {s['wrong_singleton']}/{s['singleton']} | "
                  f"{s['unknown']}/{s['tasks']} | {s['false_exercise_on_maintenance']}/{s['pairs']} | "
                  f"{wrong['wrong_singleton']}/{wrong['tasks']} |")
    print('\nTask start to consumer delivery (minimum, median, maximum): ' + ' '.join(latencies))


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record', type=Path)
    mode.add_argument('--summary', type=Path)
    args = parser.parse_args()
    if args.record:
        record(args.record)
    else:
        report(args.summary)
