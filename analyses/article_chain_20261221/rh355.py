"""Audit one historical incident using published metadata only. Python 3.10+."""
import json
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

SOURCE = 'https://www.microsoft.com/en-us/security/blog/2026/06/02/preinstall-persistence-inside-red-hat-npm-miasma-credential-stealing-campaign/'
LABEL_HASH = 'c68c324e799cbc3944d27d5f84ec02d3d15966b6cff483586063268c7e99ba84'
DAY = '2026-06-01'
REPOS = ('javascript-clients', 'frontend-components', 'platform-frontend-ai-toolkit')
BASE = 'https://api.github.com/repos/RedHatInsights/'
REGISTRY = 'https://registry.npmjs.org/@redhat-cloud-services/'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return sha256(json.dumps(value, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def read(url, html=False):
    for attempt in range(3):
        if attempt:
            time.sleep(attempt)
        try:
            headers = {'Accept': 'text/html' if html else 'application/json'}
            with urlopen(Request(url, headers=headers), timeout=20) as r:
                require(r.status == 200 and r.geturl() == url, 'Redirect or incomplete response')
                require(html or 'json' in r.headers.get_content_type(), 'Expected JSON')
                payload = r.read(12_000_001)
                require(len(payload) <= 12_000_000, 'Metadata size exceeded')
            return payload.decode() if html else json.loads(payload)
        except (URLError, TimeoutError, json.JSONDecodeError):
            continue
    raise RuntimeError('Unavailable metadata. No verdict.')


def labels():
    table = re.findall(r'<td[^>]*>\s*([a-z0-9-]+)\s*</td>\s*<td[^>]*>([0-9., ]+)</td>',
                       read(SOURCE, html=True))
    rows = [(name, [v.strip() for v in vv.split(',')]) for name, vv in table]
    require(digest(rows) == LABEL_HASH and len(rows) == len(dict(rows)) == 32,
            'Microsoft table changed. Review before reusing labels.')
    require(len({(p, v) for p, vs in rows for v in vs}) == 95, 'Label count mismatch')
    return rows


def stamp(value):
    require(isinstance(value, str) and value.endswith('Z'), 'Missing UTC time')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def registry(pair):
    name, versions = pair
    info = read(REGISTRY + name)
    require(info['name'] == '@redhat-cloud-services/' + name, 'Unexpected package')
    repos = [r for r in REPOS if info['repository']['url'] ==
             'git+https://github.com/RedHatInsights/' + r + '.git']
    require(len(repos) == 1, 'Unknown current repository')
    return [(name, v, repos[0], info['time'].get(v), v in info['versions']) for v in versions]


def jobs(repo):
    base = BASE + repo + '/actions/runs'
    runs = read(base + '?created=' + DAY + '&per_page=100')
    require(len(runs['workflow_runs']) == runs['total_count'] <= 100, 'Incomplete run list')
    result = []
    for run in runs['workflow_runs']:
        require(run['created_at'].startswith(DAY) and run['run_attempt'] == 1
                and run['repository']['full_name'].lower() == ('redhatinsights/' + repo).lower(),
                'Check run dates, repository or retries')
        page = read(base + '/' + str(run['id']) + '/jobs')
        require(len(page['jobs']) == page['total_count'] <= 30, 'Incomplete job list')
        for job in page['jobs']:
            require(job['run_id'] == run['id'] and job['status'] == 'completed', 'Unbound job')
            require(stamp(run['created_at']) <= stamp(job['started_at']) <= stamp(job['completed_at']),
                    'Inconsistent clock order')
            result.append((repo, run['id'], job['id'], run['created_at'], job['started_at'],
                           job['completed_at'], len(job.get('steps') or [])))
    return result


def summarize(events, intervals):
    require(len({j[2] for j in intervals}) == len(intervals), 'Repeated job')
    stats = Counter()
    by_repo = {r: Counter() for r in REPOS}
    hours = Counter()
    for _, _, repo, t, present in events:
        stats['still_listed'] += int(present)
        if t is None:
            stats['missing_timestamp'] += 1
            continue
        require(t.startswith(DAY), 'Date outside requested interval')
        hours[t[11:13]] += 1
        stats['timestamp'] += 1
        by_repo[repo]['timestamp'] += 1
        active = [j for j in intervals if stamp(j[4]) <= stamp(t) < stamp(j[5])]
        local = [j for j in active if j[0] == repo]
        stats['time_only'] += int(bool(active))
        stats['time_and_repo'] += int(bool(local))
        stats['time_and_repo_unique'] += int(len(local) == 1)
        stats['no_candidate'] += int(not local)
        by_repo[repo]['time_only'] += int(bool(active))
        by_repo[repo]['time_and_repo'] += int(bool(local))
        stats['prior_run_in_repo'] += int(any(j[0] == repo and stamp(j[3]) < stamp(t)
                                              for j in intervals))
    return dict(incident_count=1, packages=len({x[0] for x in events}), labels=len(events),
                runs=len({x[1] for x in intervals}), jobs=len(intervals),
                jobs_without_steps=sum(j[6] == 0 for j in intervals),
                counts=stats, hours_utc=hours, repositories=by_repo,
                labels_sha256=LABEL_HASH, publication_sha256=digest(sorted(events)),
                job_sha256=digest(sorted(intervals)))


if __name__ == '__main__':
    source = labels()
    with ThreadPoolExecutor(max_workers=3) as pool:
        events = [entry for batch in pool.map(registry, source) for entry in batch]
    intervals = [entry for repo in REPOS for entry in jobs(repo)]
    result = summarize(events, intervals)
    path = Path(__file__).with_suffix('.json')
    if sys.argv[1:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
    else:
        require(not sys.argv[1:], 'No options expected')
        require(result == json.loads(path.read_bytes()), 'Projection changed. Recheck sources.')
    print(result)
