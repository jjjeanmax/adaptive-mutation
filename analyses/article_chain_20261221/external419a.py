"""Audit only public scheduling metadata and four published references.

No logs, artifacts or contents of the repositories are loaded. Retain
only pooled counts and durations. Re-check the availability of the jobs
before using these numbers. The issue texts can change.
"""
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from external417 import API, data, ms, check

# Project, issue with a specific example, earlier merged PR if available.
SOURCES = [('circle', 16, 15), ('chainlink', 16, None),
           ('stripe', 10, None), ('fordefi', 11, 10)]


def seconds(a, b):
    diff = ms(a) - ms(b)
    check(diff >= 0 and not diff % 1000)
    return diff // 1000


def audit():
    import re
    delays, comparisons = [], []
    counts = Counter()
    for project, issue_id, prior in SOURCES:
        repo = 'w3-io/w3-' + project + '-action'
        prefix = API + repo
        issue = data(f'{prefix}/issues/{issue_id}')
        pairs = set(re.findall(re.escape(f'github.com/{repo}/actions/runs/') +
                               r'(\d+)/job/(\d+)\b', issue['body']))
        check(len(pairs) == 1)
        run_id, job_id = map(int, pairs.pop())
        runs = data(prefix + '/actions/runs?event=push&per_page=100')
        rows = runs['workflow_runs']
        check(len({x['id'] for x in rows}) == len(rows) == runs['total_count'])
        panel = [x for x in rows if '2026-10-04' <= x['created_at'][:10] <= '2026-12-04']
        check(len(panel) == 3 and all(x['event'] == 'push' for x in panel))
        counts.update(x['conclusion'] for x in panel)
        counts['first'] += sum(x['run_number'] == 1 for x in panel)
        check(len({x['workflow_id'] for x in panel}) == 3 or project != 'fordefi')
        run, = (x for x in panel if x['id'] == run_id)
        job = data(f'{prefix}/actions/jobs/{job_id}')
        check(job['id'] == job_id and job['run_id'] == run_id)
        check(run['run_attempt'] == job['run_attempt'] == 1)
        check(job['conclusion'] == run['conclusion'] == 'failure')
        delays.append([seconds(job['created_at'], run['created_at']),
                       seconds(job['started_at'], run['created_at']),
                       seconds(job['completed_at'], job['started_at']),
                       seconds(issue['created_at'], job['completed_at']),
                       seconds(issue['updated_at'], issue['created_at'])])
        earlier = [x for x in rows if x['created_at'][:10] < '2026-11-04']
        if not earlier:
            check(prior is None)
            continue
        check(prior is not None)
        prev = max(earlier, key=lambda x: x['created_at'])
        merged = data(f'{prefix}/pulls/{prior}')
        check(merged['merged'] and merged['merge_commit_sha'] == prev['head_sha'])
        doc = data(prefix + f"/actions/runs/{prev['id']}/attempts/1/jobs")
        old, = doc['jobs']
        check(doc['total_count'] == 1 and old['run_id'] == prev['id'])
        check(old['conclusion'] == 'success' and old['run_attempt'] == 1)
        comparisons.append([seconds(prev['created_at'], merged['merged_at']),
                            seconds(old['started_at'], merged['merged_at'])])
    grouped = [sorted(col) for col in zip(*delays)]
    check(counts == {'first': 12, 'failure': 12})
    check(grouped == [[1]*4, [4, 4, 4, 5], [2, 2, 3, 4],
                      [100743, 100891, 101079, 101384], [0, 0, 0, 187]])
    check(sorted(comparisons) == [[3, 6], [3, 7]])
    return dict(counts=counts, intervals_s=grouped, earlier_s=sorted(comparisons))


if __name__ == '__main__':
    print(json.dumps(audit(), sort_keys=True))
