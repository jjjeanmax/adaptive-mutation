"""Compare returned bytes and scenario provenance for published CloudTrail reads."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
REV = '18d3f248f4def592f4e86152c3fcb54506fbcbf6'
URL = f'https://raw.githubusercontent.com/ArielCyber/cloud_log_sampling/{REV}/TestOn/labeled_cloudtrail_a.zip'
DIGEST = 'd5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0'
CASES = ('MassGetMultipleBuckets', 'MassGetSingleBucket')


def has_transferred_bytes(event):
    transferred = event.get('additionalEventData', {}).get('bytesTransferredOut')
    return (event['eventSource'] == 's3.amazonaws.com' and event['eventName'] == 'GetObject'
            and not event.get('errorCode') and type(transferred) is int and transferred > 0)


def audit(raw):
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError('public TEST archive differs from the declared revision')
    with ZipFile(BytesIO(raw)) as archive:
        records = json.loads(archive.read('merged_cloudtrail.json'))['Records']
    unique = {}
    rows = Counter()
    groups = {'routine': [], **{name: [] for name in CASES}}
    skipped = 0
    for event in records:
        if (event['eventName'], event['eventSource']) != ('GetObject', 's3.amazonaws.com'):
            continue
        # This fixed observation rule sees no scenario name, task role, clock or label.
        completed = has_transferred_bytes(event)
        name = event['attack_name'] if event['should_sample'] else 'routine'
        if name not in groups:
            skipped += 1
            continue
        rows[name] += 1
        key = event['eventID']
        if key in unique:
            if unique[key] != event:
                raise ValueError('conflicting copies of one CloudTrail event ID')
            continue
        unique[key] = event
        groups[name].append((event, completed))
    stats = {}
    buckets = {}
    for name, events in groups.items():
        times = [e['eventTime'] for e, _ in events]
        buckets[name] = {e['requestParameters']['bucketName'] for e, _ in events}
        stats[name] = {
            'rows': rows[name], 'distinct_events': len(events),
            'distinct_requests': len({e['requestID'] for e, _ in events}),
            'first_service_time_utc': min(times), 'last_service_time_utc': max(times),
            'observed_positive_transfer': sum(done for _, done in events),
            'distinct_buckets': len(buckets[name]),
        }
    during = sum(any(stats[name]['first_service_time_utc'] <= e['eventTime'] <= stats[name]['last_service_time_utc']
                     for name in CASES) for e, _ in groups['routine'])
    matched = sum(stats[name]['observed_positive_transfer'] for name in CASES)
    false = stats['routine']['observed_positive_transfer']
    return {
        'test_rows_read': len(records), 'other_scenario_getobject_rows_excluded': skipped, 'cohorts': stats,
        'buckets_common_to_routine_and_collection': len(buckets['routine'] & set.union(*(buckets[n] for n in CASES))),
        'routine_events_during_observed_collection_read_spans': during,
        'transfer_only_as_collection_scenario_proxy': {
            'true_positives': matched, 'false_positives': false,
            'false_negatives': sum(len(groups[n]) for n in CASES) - matched,
            'true_negatives': len(groups['routine']) - false,
        },
        'task_phase_accuracy': None, 'delivery_latency': None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, help='local copy of the public TEST zip')
    parser.add_argument('--record', action='store_true', help='print aggregate without comparing saved result')
    args = parser.parse_args()
    if args.archive:
        data = args.archive.read_bytes()
    else:
        with urlopen(URL, timeout=30) as response:
            data = response.read()
    result = audit(data)
    if not args.record and result != json.loads((HERE / 'result.json').read_bytes()):
        raise ValueError('aggregate differs')
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
