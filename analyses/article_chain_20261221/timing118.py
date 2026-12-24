"""Paired timing and decisions by actual role. The independent audit runs first."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import verify_calls118 as independent

HERE = Path(__file__).resolve().parent
DUE = 250_000_000


def times(values):
    # Upper median and nearest-rank p95. Preserve both central values for even n.
    x = sorted(values)
    return dict(n=len(x), min=x[0], central=[x[(len(x)-1)//2],x[len(x)//2]],
                p95=x[(95*len(x)-1)//100], max=x[-1], over=sum(v>DUE for v in x))


def score(action, answer, at):
    name, candidates, expiry = answer
    lag = at-action['begin']
    bound = name == action['call']
    right = candidates == [action['role']]
    timely = 0 <= lag <= DUE and at < action['finish'] and expiry is not None and at < expiry
    if name is None:
        return 'no_current'
    if not bound:
        return 'stale'
    if action['role'] not in candidates:
        return 'excluded'
    if not right:
        return 'ambiguous'
    return 'hit' if timely else 'late'


def calculate(path):
    report = independent.audit(path)
    delay = defaultdict(list)
    by_role = defaultdict(Counter)
    appeared = Counter()
    early = Counter()
    together = Counter()
    for line in path.read_bytes().splitlines():
        row = json.loads(line)
        reads = row['reads']
        for view in reads:
            delay['roundtrip'].append(view['received']-view['ask'])
        for side, worker in enumerate(row['workers']):
            for i, action in enumerate(worker):
                latest = reads[3*i]
                t = latest['received']
                elapsed = t-action['begin']
                key = str(row['width'])+'/q'+str(action['role'])
                delay['receipt_from_begin'].append(elapsed)
                delay['receipt_from_product'].append(t-action['delivered'])
                delay['receipt_from_computed'].append(t-action['computed'])
                delay['to_close'].append(action['finish']-t)
                if action['opened'] is not None:
                    delay['opening'].append(action['opened']-action['begin'])
                answers = latest['answers'][side]
                independent.require(answers[0] == answers[1] == answers[2],'control drift')
                result = score(action, answers[2], t)
                for k in ('total', 'q'+str(action['role']),key):
                    by_role[k][result] += 1
                    by_role[k]['n'] += 1
                if result=='hit':
                    delay['first_hit'].append(elapsed)
                active = [0] if not i else [1,2,3]
                found = next((index for index in active if score(action,reads[index]['answers'][side][2],
                                     reads[index]['received'])=='hit'),None)
                appeared[str(found) if found is not None else 'none'] += 1
                if i:
                    # Same question on a task which changed roles or kept the same role.
                    state = 'same' if action['role']==worker[0]['role'] else 'different'
                    for m, ans in zip(independent.RULES,reads[1]['answers'][side],strict=True):
                        early[m+'/'+state+'/n'] += 1
                        if ans[0] and len(ans[1])==1:
                            early[m+'/'+state+'/singleton'] += 1
                        if action['role'] not in ans[1]:
                            early[m+'/'+state+'/excluded'] += 1
        for j in (0,3):
            both = [score(w[int(j>0)],reads[j]['answers'][k][2],reads[j]['received'])
                    for k,w in enumerate(row['workers'])]
            together['n'] += 1
            together['both_hit'] += both == ['hit','hit']
    independent.require(by_role['total']['n']==report['counts']['calls']==sum(appeared.values()),
                        'coverage')
    report.update(timing_ns={k:times(v) for k,v in delay.items()}, final_by_role=by_role,
                  first_hit_read=appeared, second_entry=early, paired_tasks=together)
    return report


if __name__ == '__main__':
    data = calculate(HERE/'calls118.jsonl')
    target = HERE/'timing118_result.json'
    if sys.argv[1:] == ['--write']:
        with target.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        independent.require(len(sys.argv)==1 and data==json.loads(target.read_bytes()),'changed')
    print(data['sha256'], data['counts'])
