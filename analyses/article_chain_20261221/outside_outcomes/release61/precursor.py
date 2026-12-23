"""Additional descriptive comparison. Public workflow starts have no measured arrival."""
import json
import sys
from collections import defaultdict
from collect61 import GH, PROJECT, HERE, check, pin, read, wire
from review61 import ns, S, CASES

DATES = ('2026-09-01..2026-09-30', '2026-10-01..2026-10-08')
WORKFLOWS = {'.github/workflows/publish_'+k+'.yaml': k for k in ('pypi','npm','crates_io','cli')}


def collect():
    pages = []
    for span in DATES:
        data = read(GH+'/actions/runs?event=workflow_dispatch&created='+span+'&per_page=100')
        check(data['total_count'] == len(data['workflow_runs']))
        rows = []
        for r in data['workflow_runs']:
            check(r['repository']['full_name']==PROJECT and r['event']=='workflow_dispatch')
            if r['path'] in WORKFLOWS:
                rows.append(dict(workflow=WORKFLOWS[r['path']], run=r['id'], branch=r['head_branch'],
                                 commit=r['head_sha'], attempt=r['run_attempt'], start=r['run_started_at']))
        pages.append(dict(span=span, total=data['total_count'], rows=sorted(rows,key=lambda x:x['run'])))
    return pages


SNAPSHOT = 'fb70f5ef77f792d562e2112f279e73d7ae344d72829cf570333cf83f7bfe9019'


def prior_starts(commit, branch, run, tick_ns, rows, assumption):
    """IDs only. No status, finish, current-run listing or incident outcome required."""
    if assumption is None:
        return []
    delay, skew = assumption
    check(all(type(x) is int and x >= 0 for x in (delay, skew)))
    return sorted(r['run'] for r in rows
                  if r['workflow'] == 'pypi' and r['attempt'] == 1
                  and r['commit'] == commit and r['branch'] == branch and r['run'] != run
                  and ns(r['start']) + S - 1 + (delay + 2*skew)*S < tick_ns)


def evidence(task, rows, case):
    ids = prior_starts(task['commit'], task['branch'], task['run'],
                       ns(task['step_started']), rows, CASES[case])
    registered = bool(task['views'][case]['records'])
    return dict(pypi=bool(ids), multiple=len(ids)>1, registry=registered,
                either=registered or bool(ids), unique_or_registry=registered or len(ids)==1)


def compare(items, pages):
    check([p['span'] for p in pages] == list(DATES))
    rows = [r for p in pages for r in p['rows']]
    index = {r['run']:r for r in rows}
    check(len(index) == len(rows))
    per_run = defaultdict(list)
    for task in items:
        check(task['linked'])
        per_run[task['run']].append(task)
    report = {}
    for run, jobs in per_run.items():
        first = jobs[0]
        check(len({j['job'] for j in jobs}) == len(jobs) == 6)
        for key in ('version','commit','branch','attempt'):
            check(all(j[key] == first[key] for j in jobs))
        if run in index:
            check(index[run]['workflow'] == 'npm')
            check(all(index[run][k]==first[k] for k in ('commit','branch','attempt')))
        v = first['version']
        check(v not in report)
        # Listing presence is a retrospective completeness diagnostic only.
        group = dict(listed=run in index, npm=run, views={})
        for case in CASES:
            flags = [evidence(task,rows,case) for task in jobs]
            group['views'][case] = {k:sum(f[k] for f in flags) for k in flags[0]}
        report[v] = group
    return report


def replay():
    pages = json.loads((HERE/'precursors.json').read_bytes())
    check(pin(pages)==SNAPSHOT)
    result = json.loads((HERE/'result.json').read_bytes())
    items = result['items']
    check(pin([items[:36], items[36:]]) == result['seal'] ==
          '0f97ffbee6520183e0b0052d871e42daa835eb7e46020f87191f366a2f680b71')
    return compare(items, pages)


def main():
    if sys.argv[1:] == ['--verify']:
        check(pin(collect()) == SNAPSHOT)
    else:
        check(not sys.argv[1:])
    report = replay()
    print('Not in workflow list:',sorted(k for k,r in report.items() if not r['listed']))
    for case in CASES:
        for lo,hi in ((126,136),(139,143),(144,144)):
            group = [report[f'0.5.{v}']['views'][case] for v in range(lo,hi+1)]
            print(case,lo,hi,'(tasks, all six)',{
                k:(sum(g[k] for g in group),sum(g[k]==6 for g in group)) for k in group[0]})


if __name__ == '__main__':
    main()
