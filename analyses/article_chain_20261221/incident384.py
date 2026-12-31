"""Read public workflow metadata only. Persist no names, branches or job logs."""
import json
import sys
from collections import Counter
from datetime import datetime
from itertools import groupby
from pathlib import Path
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'))
from phase_trigger_context import Trigger, TriggerHistory

REPO = 'fivetran/terraform-provider-fivetran'
WORKFLOW = 17745498
CASES = (48180186492, 48186271053, 48205581294)
REMOVED = ('2026-12-08T22:53:01Z', '2026-12-08T23:30:02Z', None)


def gh(path):
    req = Request(f'https://api.github.com/repos/{REPO}/actions/{path}',
                  headers={'Accept': 'application/vnd.github+json',
                           'User-Agent': 'Lab02-public-lifecycle-research'})
    with urlopen(req, timeout=18) as response:
        raw = response.read(2500001)
        if len(raw) > 2500000:
            raise ValueError('oversize metadata')
        return json.loads(raw)


def seconds(text):
    return int(datetime.fromisoformat(text).timestamp())


def match_table(cases, background):
    """Minimum background nominations for each attainable exact case count."""
    pos, bg = Counter(cases), Counter(background)
    costs = {0: 0}
    for pattern, weight in pos.items():
        for count, penalty in list(costs.items()):
            costs[count + weight] = min(costs.get(count + weight, len(background) + 1),
                                        penalty + bg[pattern])
    return dict(sorted(costs.items()))


def summary(ids, predictions):
    rows = [predictions[i] for i in ids]
    return dict(n=len(rows), nominated=[sum(r[k] is True for r in rows) for k in range(4)],
                missing=[sum(r[k] is None for r in rows) for k in range(5)],
                kinds=dict(Counter(r.kind for r in rows)))


def compare(cases, background, pred):
    affected = [pred[i] for i in cases]
    reference = [pred[i] for i in background]
    return dict(affected=summary(cases, pred), background=summary(background, pred),
                same_pattern=[reference.count(p) for p in affected],
                min_background=match_table(affected, reference))


def registration():
    fetched = gh(f'workflows/{WORKFLOW}/runs?created=2026-11-15..2026-12-09&per_page=100')
    runs = sorted(fetched['workflow_runs'], key=lambda r: (r['created_at'], r['id']))
    if len(runs) != fetched['total_count'] or len(runs) != 86:
        raise ValueError('changed cohort or pagination')
    target = runs[0]['repository']['id']
    history = TriggerHistory(target)
    pred, created = {}, {}
    for timestamp, group in groupby(runs, key=lambda r: r['created_at']):
        batch = list(group)
        inputs = []
        for run in batch:
            if run['repository']['id'] != target or run['workflow_id'] != WORKFLOW:
                raise ValueError('mixed stream')
            inputs.append(Trigger((run.get('actor') or {}).get('id'), run.get('event'),
                                  (run.get('head_repository') or {}).get('id'),
                                  run.get('head_branch')))
        signals = history.register(seconds(timestamp), inputs)
        for row, signal in zip(batch, signals, strict=True):
            i = row['id']
            if i in pred:
                raise ValueError('duplicate')
            pred[i], created[i] = signal, timestamp
    return pred, created


def test_step(i):
    jobs = gh(f'runs/{i}/attempts/1/jobs?per_page=100')
    if len(jobs['jobs']) != jobs['total_count']:
        raise ValueError('job pagination')
    steps = [(j, s) for j in jobs['jobs'] for s in j.get('steps', [])
             if s['name'] == 'Test' and s['conclusion'] != 'skipped' and s.get('started_at')]
    if len(steps) != 1:
        return None, 'multiple' if steps else 'absent'
    j, s = steps[0]
    if j['run_id'] != i or j.get('run_attempt') != 1:
        raise ValueError('wrong attempt')
    if not s.get('completed_at') or not j.get('completed_at'):
        return None, 'incomplete'
    return (seconds(s['started_at']), seconds(s['completed_at']),
            seconds(j['completed_at']), s['conclusion'], j['conclusion']), 'matched'


def measure():
    pred, created = registration()
    bg = [i for i in pred if '2026-11-25' <= created[i] < '2026-12-08T22:00:00Z']
    if set(bg).intersection(CASES):
        raise ValueError('overlap')
    selected = [i for kind in ('push', 'pull_request')
                for i in [i for i in bg if pred[i].kind == kind][-10:]]
    counts = Counter()
    matched, labelled, details = [], [], []
    for i, removed in zip(CASES, REMOVED, strict=True):
        step, status = test_step(i)
        detail = dict(run=i, signals=list(pred[i]), step=status)
        if step is not None:
            start, end, stop, outcome, job = step
            if not seconds(created[i]) <= start <= end <= stop:
                raise ValueError('bad time order')
            detail.update(created_to_step=start-seconds(created[i]), step_seconds=end-start,
                          step_outcome=outcome, job_outcome=job)
            if removed is not None:
                detail.update(removal_to_step_end=end-seconds(removed),
                              removal_to_job_end=stop-seconds(removed))
            labelled.append(i)
        details.append(detail)
    for i in selected:
        result, status = test_step(i)
        counts[status] += 1
        if result is not None:
            matched.append(i)
    return dict(total=len(pred), cases=details, history=sum(t < '2026-11-25' for t in created.values()),
                other=len(pred)-len(bg)-len(CASES)-sum(t < '2026-11-25' for t in created.values()),
                creation=compare(CASES, bg, pred), selected=len(selected), step_counts=dict(counts),
                same_step=compare(labelled, matched, pred))


if __name__ == '__main__':
    result = json.dumps(measure(), indent=2, ensure_ascii=True) + '\n'
    print(result, end='')
    if sys.argv[1:] == ['--save']:
        with (HERE / 'results384.json').open('x', encoding='utf8', newline='\n') as dest:
            dest.write(result)
