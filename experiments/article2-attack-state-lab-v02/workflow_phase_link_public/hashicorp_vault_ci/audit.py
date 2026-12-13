"""Verify the platform timestamps of one workflow attempt in the HashiCorp CI incident."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
REPO = 'hashicorp/vault'
RUN = 47527988287
ATTEMPT = 1
BASE = f'https://api.github.com/repos/{REPO}/actions/runs/{RUN}/attempts/{ATTEMPT}'


def fetch(url):
    request = Request(url, headers={'User-Agent': 'incident-clock-study', 'Accept': 'application/vnd.github+json'})
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def summarize(run, jobs):
    if (run['repository']['full_name'], run['id'], run['run_attempt']) != (REPO, RUN, ATTEMPT):
        raise ValueError('run or attempt mismatch')
    if not run['head_sha'].startswith('418be9a1') or run['run_started_at'] != '2026-12-05T13:59:46Z':
        raise ValueError('run does not match the published incident timeline')
    if jobs['total_count'] != len(jobs['jobs']) or jobs['total_count'] != 1:
        raise ValueError('expected exactly one job for this attempt')
    job, = jobs['jobs']
    if (job['run_id'], job['run_attempt']) != (RUN, ATTEMPT):
        raise ValueError('job belongs to another run or attempt')
    start = datetime.fromisoformat(job['started_at'])
    end = datetime.fromisoformat(job['completed_at'])
    if not datetime.fromisoformat(run['run_started_at']) <= start <= end:
        raise ValueError('inconsistent clock sequence')
    return {
        'repository': REPO, 'workflow_id': run['workflow_id'], 'run_id': RUN,
        'attempt': ATTEMPT, 'workflow_started_utc': run['run_started_at'],
        'workflow_conclusion': run['conclusion'], 'jobs_in_attempt': jobs['total_count'],
        'job_id': job['id'], 'job_started_utc': job['started_at'], 'job_completed_utc': job['completed_at'],
        'job_conclusion': job['conclusion'], 'job_elapsed_seconds': (end - start).total_seconds(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='print projection without comparing the saved aggregate')
    args = parser.parse_args()
    result = summarize(fetch(BASE), fetch(BASE + '/jobs?per_page=100'))
    if not args.record and result != json.loads((ROOT / 'result.json').read_bytes()):
        raise ValueError('published run or job projection changed')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
