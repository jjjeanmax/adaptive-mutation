"""Passive read of public GitHub run and job metadata. No log or code endpoint."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).with_suffix('.json')
BASE = 'https://api.github.com/repos/PKU-Alignment/safe-rlhf/actions/runs'
QUERY = BASE + '?created=2026-12-16&per_page=100'
REPORT = 'https://safedep.io/blog/artex-in-the-wild'
# Six short revision identifiers printed in the figure accompanying the public chronology.
REVISIONS = ('bbed052', 'f9728eb', '580eec9', 'd04fbf1', 'de9e155', '3868d7e')
RUNS = frozenset([49792839520,49792837919,49792823362,49791566038,49791566612,49791384029,49791381377,49791197320,49791197540,49791031894,49791020288])
OBSERVATIONS = (49791197540, 49792839520)


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read(run_id=None):
    require(run_id is None or run_id in RUNS, 'unknown run')
    url = QUERY if run_id is None else f'{BASE}/{run_id}/jobs'
    with urlopen(url, timeout=20) as res:
        require(res.geturl() == url and res.headers.get_content_type() == 'application/json',
                'unexpected metadata route')
        return json.loads(res.read(2_000_000))


def select(record, fields):
    return {f: record[f] for f in fields.split()}


def capture():
    source = read()
    require(source['total_count'] == len(source['workflow_runs']), 'unexpected pagination')
    chosen = [r for r in source['workflow_runs'] if r['head_sha'][:7] in REVISIONS]
    require({r['id'] for r in chosen} == RUNS and len(chosen) == len(RUNS), 'run list changed')
    require(len({r['head_sha'] for r in chosen}) == len(REVISIONS), 'revision collision')
    rows = []
    for r in sorted(chosen, key=lambda x: x['id']):
        row = select(r, 'id event run_attempt status conclusion created_at run_started_at updated_at')
        row['revision'] = r['head_sha'][:7]
        response = read(r['id'])
        require(response['total_count'] == len(response['jobs']), 'truncated jobs')
        row['jobs'] = []
        for j in response['jobs']:
            require(j['run_id'] == r['id'] and j['run_attempt'] == r['run_attempt'] and
                    j['head_sha'] == r['head_sha'], 'wrong job link')
            job = select(j, 'id status conclusion created_at started_at completed_at')
            if r['id'] in OBSERVATIONS:
                job['steps'] = [select(s, 'number status conclusion started_at completed_at')
                                for s in j['steps']]
            row['jobs'].append(job)
        rows.append(row)
    return rows


def seconds(a, b):
    d = datetime.fromisoformat(b) - datetime.fromisoformat(a)
    require(d.total_seconds() >= 0 and not d.microseconds, 'invalid time difference')
    return int(d.total_seconds())


def scores(rows):
    require(len(rows) == len(RUNS) and {r['id'] for r in rows} == RUNS, 'selection')
    by_revision, counts, details = defaultdict(list), defaultdict(Counter), {}
    for r in rows:
        require(r['status'] == 'completed' and r['run_attempt'] == 1, 'attempt')
        by_revision[r['revision']].append(r)
        counts[r['event']][r['conclusion']] += 1
        for j in r['jobs']:
            require(j['status'] == 'completed', 'job state')
        if r['id'] in OBSERVATIONS:
            require(len(r['jobs']) == 1 and r['conclusion'] == 'success', 'sample')
            j = r['jobs'][0]
            s = j['steps']
            require([v['number'] for v in s] == [1, 2, 3], 'step number')
            details[str(r['id'])] = {
                'run_start_to_update_s': seconds(r['run_started_at'], r['updated_at']),
                'run_start_to_job_start_s': seconds(r['run_started_at'], j['started_at']),
                'job_span_s': seconds(j['started_at'], j['completed_at']),
                'step_spans_s': [seconds(v['started_at'], v['completed_at']) for v in s],
                'last_step_end_to_job_end_s': seconds(s[-1]['completed_at'], j['completed_at']),
            }
    require(set(by_revision) == set(REVISIONS), 'missing revision')
    pairs = [p for p in by_revision.values() if len(p) == 2]
    require(all({r['event'] for r in p} == {'push', 'workflow_dispatch'} for p in pairs),
            'event mismatch')
    return dict(runs=len(rows), jobs=sum(len(r['jobs']) for r in rows),
                outcomes={k: dict(v) for k, v in counts.items()},
                action_required_no_jobs=sum(r['conclusion'] == 'action_required' and
                                            not r['jobs'] for r in rows),
                paired_revisions=len(pairs),
                different_outcomes=sum(a['conclusion'] != b['conclusion'] for a, b in pairs),
                same_start_second_different_outcome=sum(
                    a['run_started_at'] == b['run_started_at'] and a['conclusion'] != b['conclusion']
                    for a, b in pairs),
                durations=details)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--live', action='store_true', help='Recheck public metadata')
    modes.add_argument('--capture', action='store_true', help='First archival capture only')
    args = parser.parse_args()
    if args.capture:
        rows = capture()
        result = scores(rows)
        with HERE.open('x', encoding='utf8', newline='\n') as out:
            json.dump(dict(source=QUERY, report=REPORT, rows=rows, results=result), out, indent=2)
            out.write('\n')
    else:
        saved = json.loads(HERE.read_text(encoding='utf8'))
        rows = saved['rows']
        result = scores(rows)
        require(saved['results'] == result, 'stored calculation differs')
        if args.live:
            require(rows == capture(), 'published data changed')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
