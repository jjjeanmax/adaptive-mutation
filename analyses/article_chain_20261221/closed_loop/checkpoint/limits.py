"""Two diagnostics outside the primary scores: corrupt-prefix replay and a twin test."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
import json
import sys

from audit import BASE, INDEX, AGE, archive, validate, check
from workflow_phase_review.task_checkpoint import validate_prefix

sys.path.append(str(BASE.parent/'enrollment'))
from observer import observe as old


def older(folder):
    previously = BASE.parent/'enrollment'/folder
    expected = {'observed':'c44ab47dcc8159442f0c15d745d8ade34e5f16350aeae6625a26ba3fab485821',
                'observed_mtd':'a139a0ede292186e4d39a13dc0df70f05226f0ec696e2f460367c272f7a0e19b'}
    payload = (previously/'index.json').read_bytes()
    check(sha256(payload).hexdigest()==expected[folder],'old index')
    raw = (previously/'issued.jsonl').read_bytes()
    check(sha256(raw).hexdigest()==json.loads(payload)['issued.jsonl'],'old receipts')
    results = defaultdict(Counter)
    for record in map(json.loads,raw.splitlines()):
        p,tick = record['prefix'],record['tick']
        check(old(p,tick)==record['results'],'original replay')
        for tx,r in record['results'].items():
            if not r['conforms']:
                continue
            for field in ('intact','sent','started','approved','returned','alias'):
                modified = deepcopy(p)
                item = modified['work'][tx]
                if field in ('sent','started'):
                    modified['ledger'][r['task']][field] = tick+1
                elif field=='approved':
                    modified['approved'] = min(v['returned'] for v in modified['work'].values())-1
                elif field=='returned':
                    item['returned'] = p['approved']+1
                elif field=='alias':
                    item['page'] = [item['arg']]*2
                prior = old(modified,tick)[tx]['conforms']
                try:
                    task,operand,_ = validate_prefix(modified,tx,tick,AGE)
                    valid = task==r['task'] and ('lookup','retain')[operand]==p['ledger'][task]['allowed']
                except ValueError:
                    valid = False
                results[field].update(n=1,old=int(prior),new=int(valid))
    return dict(results)


def compatible(prefix, jobs, fault):
    """Can this pair of enrollment records come from these private assignments?"""
    for i,job in enumerate(jobs):
        x = prefix['ledger'][job['task']]
        for source in ('order','ownership'):
            expected = jobs[i ^ int(fault=='both')]['cell']
            if expected!=x[source]['cell']:
                return False
        if prefix['work'][job['tx']]['target']!=job['requested']:
            return False
    return True


def twin(prefix, jobs, fault):
    """Under a common fault, swap the hidden ownership *and* the fault.

    No field of the visible frame is changed. No second execution is claimed.
    """
    check(fault in ('intact','both') and compatible(prefix,jobs,fault),'original owner')
    alternative = [dict(j,cell=jobs[1-i]['cell']) for i,j in enumerate(jobs)]
    check(compatible(prefix,alternative,'both' if fault=='intact' else 'intact'),'twin owner')
    for j in alternative:
        w = prefix['work'][j['tx']]
        yield 'q0' if w['target']==j['cell'] else ('q3' if w['page'][0]==w['arg'] else 'q5')


def observed_bound(folder):
    """Count collisions on the specified projection without identifiers or time."""
    rows,owners,effects = archive(BASE/folder)
    by_mode = defaultdict(lambda:defaultdict(Counter))
    for plan,row,ref,got in rows:
        mode = plan[-1]
        if plan[-2] not in ('both','intact'):
            continue
        p = row['prefix']
        jobs = ref['jobs']
        trials = validate(plan,row,ref,got,owners,effects)
        for i,q in enumerate(twin(p,jobs,plan[-2])):
            truth = trials[i]['truth']
            check(q!=truth,'unchanged label')
            def view(job):
                item = p['work'][job['tx']]
                task = p['ledger'][job['task']]
                return (item['page'].index(item['arg']),
                        task['order']['cell']==item['target'],task['ownership']['cell']==item['target'])
            key = view(jobs[i]),view(jobs[1-i])
            by_mode[mode][key][truth]+=1
    return {m:dict(groups=len(classes),n=sum(sum(c.values()) for c in classes.values()),
                   maximum=sum(max(c.values()) for c in classes.values()),
                   histogram={str(k):dict(v) for k,v in sorted(classes.items())})
            for m,classes in by_mode.items()}


if __name__=='__main__':
    data = {n:dict(older=older(n),projection=observed_bound(n)) for n in INDEX}
    print(json.dumps(data,sort_keys=True,indent=2))
