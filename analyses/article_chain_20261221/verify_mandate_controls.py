"""Retrospective scope-only controls. No phase labels and no reconstructed live time."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial'
ROOT = LAB / 'eve_mandate_measured'
RESOURCE = {'A': 'directory', 'B': 'file'}


def check(condition):
    if not condition:
        raise ValueError('inconsistent mandate comparison')


def direct(grant, row):
    """No final read, reply to lookup, scheduled fault injection or other task."""
    claim = row['operation_binding']
    record = grant['reply']
    check(record['op'] == 'issue' and grant['arrived_ns'] < claim['asof_ns']
          and claim['asof_ns'] <= row['snapshot_ns'] < row['tick_ns']
          and row['tick_ns'] < min(grant['sent_ns']+5_000_000_000, row['valid_until_ns'])
          and (record['session'],record['task'],record['version']) ==
              (row['binding'][1],row['task_id'],claim['operation_version'])
          and claim['status'] == 'verified' and row['queue_status'] == 'complete_census')
    active, = [RESOURCE[k] for k,v in row['work_at_snapshot'].items() if v == 'present_at_snapshot']
    return active == record['scope'], active, record['scope']


def recount():
    summary = json.loads((ROOT/'summary.json').read_bytes())

    def read(name):
        raw = (ROOT/(name+'.jsonl')).read_bytes()
        check(sha256(raw).hexdigest() == summary['pins'][name])
        return [json.loads(line) for line in raw.splitlines()]

    grants = {}
    for r in read('grants'):
        q = r['request']
        if q['op'] == 'issue':
            key = q['session'],q['task'],q['version']
            check(key not in grants)
            grants[key] = r
    rows = read('ticks')
    observations = []
    for r in rows:
        basic, guarded = [r['decisions'][k] for k in ('serial','scoped')]
        task = basic['binding'][1],basic['task_id'],r['version']
        verdict, resource, scope = direct(grants[task], basic)
        status = guarded['mandate_status']
        observations.append((task,r['step'],verdict,resource,scope,status))
    # Only now read the two physical journals. Compare against all three reads.
    permits = {(r['session'],r['task'],r['version']):r['scope']
               for r in read('mandates') if r['op']=='issue'}
    executed = defaultdict(list)
    for r in read('journal'):
        if r['op'] == 'read':
            executed[r['session'],r['task'],r['version']].append(r['resource'])
    check(permits.keys()==executed.keys()==grants.keys() and len(executed)==320)
    counts, paired = defaultdict(Counter),defaultdict(dict)
    signatures = {k:defaultdict(Counter) for k in ('resource','scope','joint')}
    seen=set()
    for task,step,verdict,resource,scope,status in observations:
        check(step in (0,1) and (task,step) not in seen and len(executed[task])==3)
        seen.add((task,step))
        outcome = all(r == permits[task] for r in executed[task])
        check(executed[task] == [resource]*3 and permits[task] == scope)
        c = counts[step]
        c['n'] += 1
        c['direct_correct'] += int(verdict == outcome)
        c['outside_without_full_confirmation'] += int(not verdict and status not in ('within_mandate','outside_mandate'))
        c['inside_without_full_confirmation'] += int(verdict and status not in ('within_mandate','outside_mandate'))
        c['strict_correct'] += int(status == ('within_mandate' if outcome else 'outside_mandate'))
        if step == 0:
            paired[task[0],task[2]][task[1]] = (resource,scope,outcome)
            for name,key in [('resource',resource),('scope',scope),('joint',(resource,scope))]:
                signatures[name][key][outcome] += 1
    check(len(seen)==640 and len(paired)==160 and all(len(v)==2 for v in paired.values()))
    mixed=0
    for v in paired.values():
        a,b = v.values()
        check(a[0]==b[0])
        mixed += int(a[2]!=b[2])
    return dict(operations=len(executed), mixed_pairs=mixed,
                first=dict(counts[0]), second=dict(counts[1]),
                empirical_maximum={k:sum(max(cell.values()) for cell in f.values()) for k,f in signatures.items()},
                contingency={r+'_'+s:dict(inside=c[True],outside=c[False])
                             for (r,s),c in signatures['joint'].items()},
                incident_phase_accuracy=None, live_direct_delays=None)


if __name__ == '__main__':
    report = recount()
    if sys.argv[1:] == ['--verify']:
        check(report == json.loads((HERE/'mandate_controls.json').read_bytes()))
        print('scope controls reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
