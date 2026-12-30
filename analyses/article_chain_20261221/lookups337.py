"""Cross-check what 'reading an address' counts for six offline series."""
import json
from hashlib import sha256
from pathlib import Path
from collections import defaultdict, Counter
import sys
HERE=Path(__file__).resolve().parent
LAB=HERE/'closed_loop'


def check(value):
    if not value:
        raise ValueError('inconsistent observation')


def key(row):
    return tuple(row['identity'][k] for k in ('session','task','operation'))


def run(name):
    folder=LAB/name
    if name!='measured':
        folder=folder/'observed'
    index=json.loads((folder/'index.json').read_bytes())
    for file in ('calls.jsonl','truth.jsonl','public.json'):
        check(sha256((folder/file).read_bytes()).hexdigest()==index[file])
    if name=='measured':
        code=json.loads((folder/'public.json').read_bytes())['code']
        check(sha256((LAB/'fixture.py').read_bytes()).hexdigest()==code['fixture.py'])
    tasks={}
    history=defaultdict(list)
    for line in (folder/'truth.jsonl').read_bytes().splitlines():
        t=json.loads(line)
        if t.get('reference')=='q0':
            check(key(t) not in tasks)
            tasks[key(t)]=t['job']
    counts=Counter()
    for line in (folder/'calls.jsonl').read_bytes().splitlines():
        msg=json.loads(line)['reply']
        if msg['kind'] not in ('reserve','step') or key(msg) not in tasks:
            continue
        old=history[key(msg)]
        if msg['kind']=='reserve':
            check(not old)
            counts['reserves']+=1
            continue
        row=msg['answer'].get('row',msg['answer'])
        check(row['slot']==len(old)+1)
        status=row['task']['status']
        if status=='renewed':
            counts['explicit_renewals']+=1
            check(old.count(410)==1)
        elif name=='measured' and status!='done' and old.count(410)>=2:
            job=tasks[key(msg)]
            check(job['retry']=='again' and job['need']=='s' and status==410)
            # fixture.py lines 145-150 fetch directory and refresh only the port.
            # No separate timestamp for that inner call is present.
            counts['inferred_directory_after_two_or_more']+=1
        old.append(status)
    check(set(history)==set(tasks) and all(len(seq)==4 for seq in history.values()))
    counts['q0_tasks']=len(tasks)
    counts['four_410']=sum(seq==[410]*4 for seq in history.values())
    return dict(counts)


if __name__=='__main__':
    data={name:run(name) for name in
          'measured reservation ledger48 contrast26 disagreement48 approval49'.split()}
    path=HERE/'lookups337.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,indent=2,sort_keys=True)+'\n')
    check(json.loads(path.read_bytes())==data)
    print(data)
