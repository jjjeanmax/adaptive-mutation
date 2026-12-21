"""Metadata-only sensitivity audit of concurrent jobs and SAR telemetry."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
URL = 'https://zenodo.org/records/17175371/files/measure_data.tar.gz?download=1'
PIN = '5c81363e7528a3d6dc346ce093dc4eae0c7d30f570d0be8a7b00bdcfeaa43ac6'
SCENARIOS = ('base', 'caching', 'parallel', 'caching-parallel')
SECOND = 1_000_000


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def us(value):
    stamp = datetime.fromisoformat(value)
    check(stamp.tzinfo is not None, 'expected explicit offset')
    return (stamp - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(microseconds=1)


def collect(raw=None):
    if raw is None:
        with urlopen(URL, timeout=60) as response:
            raw = response.read(5_082_423)
    check(sha256(raw).hexdigest() == PIN, 'unexpected Zenodo archive')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        def rows(name):
            handle = archive.extractfile(name)
            with io.TextIOWrapper(handle, encoding='utf-8', newline='') as fp:
                yield from csv.DictReader(fp, delimiter=';')

        for scenario in SCENARIOS:
            pipelines = {}
            scenario_labels = set()
            for row in rows(scenario + '/pipeline_meta.csv'):
                scenario_labels.add(row['scenario'])
                iteration = int(row['iteration'])
                check(iteration not in pipelines, 'duplicate pipeline key')
                pipelines[iteration] = int(row['pipeline_id'])
            jobs = defaultdict(dict)
            for record in rows(scenario + '/job_meta.csv'):
                scenario_labels.add(record['scenario'])
                iteration = int(record['iteration'])
                job = record['job']
                check(job not in jobs[iteration], 'duplicate scheduler label')
                jobs[iteration][job] = dict(id=int(record['job_id']), start=us(record['started_at']),
                                            end=us(record['finished_at']))
            metric_fields = None
            telemetry = defaultdict(list)
            for stream in ('jobs_sar', 'pipeline_sar'):
                for record in rows(scenario + '/' + stream + '.csv'):
                    scenario_labels.add(record['scenario'])
                    check(record['interval'] == '1' and record['CPU'] == '-1', 'unexpected sampling scope')
                    fields = sorted(set(record) - {'scenario', 'iteration', 'job', 'timestamp', 'interval'})
                    metric_fields = metric_fields or fields
                    check(metric_fields == fields, 'different SAR fields')
                    iteration = int(record['iteration'])
                    stamp = us(record['timestamp'])
                    check(stamp % SECOND == 0, 'expected second resolution')
                    values = tuple(record[col] for col in fields)
                    label = jobs[iteration][record['job']]['id'] if stream == 'jobs_sar' else None
                    telemetry[iteration].append((stamp, values, label))
            check(len(scenario_labels) == 1 and set(pipelines) == set(jobs) == set(telemetry),
                  'inconsistent scenario or iteration membership')
            yield scenario, jobs, telemetry, metric_fields, pipelines


def candidates(jobs, stamp, margin=0):
    """No telemetry label, row ordinal, status, duration or job name is passed here."""
    return frozenset(job['id'] for job in jobs
                     if job['start'] <= stamp - margin and stamp + margin < job['end'])


def assess(claim, active):
    if claim not in active:
        return 'outside'
    return 'unique' if len(active) == 1 else 'ambiguous'


def score_iteration(jobs, published):
    check(len({row['id'] for row in jobs}) == len(jobs)
          and all(row['start'] < row['end'] for row in jobs), 'inconsistent job ledger')
    truth, host_counts = defaultdict(dict), Counter()
    for stamp, values, owner in published:
        if owner is None:
            host_counts[stamp] += 1
        else:
            check(owner not in truth[stamp], 'same owner twice at a timestamp')
            truth[stamp][owner] = values
    check({owner for group in truth.values() for owner in group} == {j['id'] for j in jobs},
          'incomplete link between SAR labels and job ledger')
    totals = Counter(iterations=1, jobs=len(jobs), host_samples=sum(host_counts.values()))
    for arm in ('actual', 'wrong', 'same_tick_wrong'):
        for state in ('outside', 'unique', 'ambiguous'):
            totals[arm + '_' + state] = 0
    owners_with_overlap, owners_with_swap, owners_without_unique = set(), set(), {j['id'] for j in jobs}
    for stamp, group in truth.items():
        # All rows observed simultaneously within this scheduled run get an identical
        # candidate set. Look up the true task *only* when checking the answers below.
        active = candidates(jobs, stamp)
        robust = candidates(jobs, stamp, SECOND)
        n = len(group)
        totals['samples'] += n
        totals['unique_host_timestamp'] += n * (host_counts[stamp] == 1)
        totals['missing_host_timestamp'] += n * (host_counts[stamp] == 0)
        totals['duplicate_host_timestamp'] += n * (host_counts[stamp] > 1)
        totals['timestamp_top1_ceiling'] += 1
        totals['time_and_sar_top1_ceiling'] += len(set(group.values()))
        totals['same_tick_pairs'] += n * (n - 1) // 2
        totals['identical_sar_pairs'] += sum(k * (k - 1) // 2 for k in Counter(group.values()).values())
        for owner in group:
            verdict = assess(owner, active)
            totals['actual_' + verdict] += 1
            if verdict == 'unique':
                owners_without_unique.discard(owner)
            if verdict == 'ambiguous':
                owners_with_overlap.add(owner)
            totals['window_entirely_inside_two_jobs'] += owner in robust and len(robust) > 1
            # Exhaustively evaluate all other scheduled jobs. No synthetic task ID.
            for job in jobs:
                claim = job['id']
                if claim == owner:
                    continue
                verdict = assess(claim, active)
                totals['wrong_' + verdict] += 1
                if claim in group:
                    # Directed pair. Both channels actually produced a sample at this second.
                    totals['same_tick_wrong_' + verdict] += 1
                    owners_with_swap.add(owner)
                    totals['same_tick_wrong_both_active'] += {owner, claim} <= active
                    totals['same_tick_wrong_interior'] += {owner, claim} <= robust
                    totals['same_tick_wrong_one_host_record'] += host_counts[stamp] == 1
                    totals['same_tick_wrong_equal_sar'] += group[claim] == group[owner]
    totals['jobs_with_overlap'] = len(owners_with_overlap)
    totals['jobs_without_unique_sample'] = len(owners_without_unique)
    totals['jobs_with_same_tick_swap'] = len(owners_with_swap)
    totals['iterations_with_overlap'] = int(bool(owners_with_overlap))
    totals['iterations_with_same_tick_swap'] = int(bool(owners_with_swap))
    return totals


def compact(parts):
    """Keep local boundaries, SAR sampling times, ties and host multiplicities only."""
    saved = {}
    for scenario, jobs, telemetry, fields, pipelines in parts:
        check(len(fields) == 25, 'changed schema')
        records = []
        for iteration, mapping in sorted(jobs.items()):
            samples, host = defaultdict(dict), Counter()
            for stamp, vector, owner in telemetry[iteration]:
                if owner is None:
                    host[stamp] += 1
                else:
                    check(owner not in samples[stamp], 'duplicate job measurement')
                    samples[stamp][owner] = vector
            start = min(row['start'] for row in mapping.values()) // SECOND * SECOND
            tasks = []
            for row in mapping.values():
                ticks = [(stamp - start) // SECOND for stamp in sorted(samples) if row['id'] in samples[stamp]]
                tasks.append([row['id'], row['start'] - start, row['end'] - start, ticks])
            equal = []
            for stamp, values in samples.items():
                check(len(values) <= 2, 'new concurrency beyond projection')
                if len(values) == 2 and len(set(values.values())) == 1:
                    equal.append((stamp - start) // SECOND)
            count = {(stamp - start) // SECOND: host[stamp] for stamp in samples if host[stamp] != 1}
            records.append([iteration, pipelines[iteration], tasks, sorted(equal), sorted(map(list, count.items())),
                            sum(host.values())])
        saved[scenario] = records
    return saved


def expand(saved):
    # Synthetic equality codes preserve only exact ties. They are never estimator inputs.
    for scenario, records in saved.items():
        jobs, telemetry, pipelines = {}, {}, {}
        for iteration, pipeline, tasks, equal, counts, host_total in records:
            check(iteration not in jobs, 'duplicate iteration')
            jobs[iteration] = {key: dict(id=key, start=start, end=end) for key, start, end, _ in tasks}
            pipelines[iteration] = pipeline
            samples = [(tick * SECOND, 0 if tick in equal else ordinal, key)
                       for ordinal, (key, _, _, ticks) in enumerate(tasks, 1) for tick in ticks]
            matched = [(t, None, None) for t in {v[0] for v in samples}
                       for _ in range(dict(counts).get(t // SECOND, 1))]
            check(host_total >= len(matched), 'inconsistent host count')
            # Only the total count of host rows outside job sampling seconds is preserved.
            telemetry[iteration] = samples + matched + [(None, None, None)] * (host_total - len(matched))
        yield scenario, jobs, telemetry, range(25), pipelines


def projected_result(raw):
    parts = list(collect(raw))
    result = analyze(parts)
    saved = compact(parts)
    check(result == analyze(expand(saved)), 'projection changes the counts')
    return saved, result



def analyze(parts):
    by_scenario, all_counts = {}, Counter()
    ids, runs = set(), set()
    for scenario, jobs, telemetry, fields, pipelines in parts:
        counts = Counter()
        for iteration, mapping in jobs.items():
            pipeline_id = pipelines[iteration]
            check(pipeline_id not in runs, 'reused pipeline ID')
            runs.add(pipeline_id)
            records = list(mapping.values())
            check(not ids.intersection(row['id'] for row in records), 'job ID reused')
            ids.update(row['id'] for row in records)
            counts.update(score_iteration(records, telemetry[iteration]))
        check(len(fields) == 25 and scenario not in by_scenario, 'changed schema')
        by_scenario[scenario] = dict(counts)
        all_counts.update(counts)
    check(set(by_scenario) == set(SCENARIOS), 'missing scenario')
    return dict(archive_sha256=PIN, source='https://doi.org/10.5281/zenodo.17175371',
                scope='Offline diagnostic of concurrent job attribution, no phase truth or live receipts.',
                by_scenario=by_scenario, total=dict(all_counts))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, help='local measure_data.tar.gz instead of requesting the public copy')
    parser.add_argument('--refresh-check', action='store_true', help='also repeat the original archive projection')
    args = parser.parse_args()
    saved = json.loads((HERE / 'projection.json').read_bytes())
    result = analyze(expand(saved))
    check(result == json.loads((HERE / 'result.json').read_bytes()), 'unexpected result')
    if args.refresh_check or args.archive:
        check(projected_result(args.archive.read_bytes() if args.archive else None) == (saved, result),
              'changed public projection')
    print(json.dumps(result, indent=2, sort_keys=True))
