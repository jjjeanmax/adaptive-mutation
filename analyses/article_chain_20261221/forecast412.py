"""Download two anonymous timing tables directly to RAM. No tool arguments."""
from pathlib import Path
from collections import Counter
import csv
from hashlib import sha256
import io
import json
import subprocess
import sys
from decimal import Decimal
from itertools import pairwise

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE),str(LAB)]
from phase_activity412 import Task, Receipt, assess, lag95, IDLE, RUNNING, UNCERTAIN

DAY = '2026-12-24'
PINS = (
    ('https://optionos.app/blog/en/does-claude-code-run-parallel-bash-commands-at-the-same-time/calls.csv',
     'd185f78bdefcc6aee4a8bcfd4a14d7d013f5a10a9b0463a1f8904850559ed889'),
    ('https://optionos.app/blog/en/how-much-time-does-claude-code-add-around-every-bash-command/commands.csv',
     '37e429814c9d61f127f4bd4f67280554040e05e79b0f03093f16ee55d986df21'))
DELAYS = (1,5,10,20,50,100,250)
NAMES = ('pending','notice','guard','force','meter5','lost','late5','uncertain1')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation or revision')


def rows(k):
    u,pin=PINS[k]
    data=subprocess.check_output(['curl','-q','--fail','--silent','--show-error',
                                  '--max-time','60',u])
    check(sha256(data).hexdigest()==pin)
    return list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))


def ms(r,key):
    s=r[key+'_s']
    if not s:
        return None
    t=Decimal(s)*1000
    check(int(t)==t and t>=0)
    return int(t)


def mixed(records):
    ids={}
    for v in records:
        ids.setdefault(v['reply'],set()).add(v['chat'])
    return {k for k,values in ids.items() if len(values)>1}


def pairs(records):
    # Exclude whole ambiguous messages offline, even if this pair agrees.
    skip=mixed(records)
    for i,(a,b) in enumerate(pairwise(records)):
        if a['reply']==b['reply'] and a['reply'] not in skip:
            check(int(b['place'])==int(a['place'])+1 and a['chat']==b['chat'])
            if a['tool']==b['tool']=='Bash' and not a['background'] and not b['background']:
                yield i,a,b


def training(examples):
    # A cannot occur twice because positions are adjacent.
    return lag95((ms(a,'started'),ms(a,'process_started')) for _,a,b in examples
                 if a['day']<DAY and b['day']<DAY and a['started_s'] and a['process_started_s'])


def predictions(i,a,b,lag,d):
    t = ms(b,'written') + d
    task=Task('calls',a['chat'],a['claude_code'],a['reply'],'local',a['place'])
    def observed(k,delay=0):
        v=ms(a,k)
        if v is not None and v+delay<t:
            return Receipt(task,v,v+delay)
        return None
    notice=observed('started')
    answer=observed('answered')
    def vote(start,finish,threshold=lag,margin=0):
        return assess(task,t,start,finish,threshold,margin=margin,complete_binding=True).states
    safe=vote(notice,answer)
    return (IDLE if answer else RUNNING,
            RUNNING if notice and not answer else IDLE,
            safe, IDLE if safe==UNCERTAIN else safe,
            vote(observed('process_started',5),answer,0),
            vote(None if i%32<4 else notice,answer),
            vote(observed('started',5),observed('answered',5)),
            vote(notice,answer,margin=1))


def forecast(records):
    earlier={r['chat'] for r in records if r['day']<DAY}
    examples=list(pairs(records))
    lag=training(examples)
    hashes={str(d):sha256() for d in DELAYS}
    count=Counter()
    for i,a,b in examples:
        if b['day']!=DAY:
            continue
        count['last']+=1
        if b['chat'] not in earlier:
            count['new']+=1
        for d in DELAYS:
            v=predictions(i,a,b,lag,d)
            hashes[str(d)].update(i.to_bytes(4,'little')+bytes(v))
    return dict(pins=[x[1] for x in PINS],days=sorted({r['day'] for r in records}),
                lag95_ms=lag,pairs=count,methods=list(NAMES),
                outputs={d:h.hexdigest() for d,h in hashes.items()})


def record(name,result):
    path=HERE/name
    if path.exists():
        check(json.loads(path.read_bytes())==result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,ensure_ascii=False,indent=1,sort_keys=True)
            f.write('\n')


if __name__=='__main__':
    seal=forecast(rows(0))
    record('seal412.json',seal)
    print(seal['lag95_ms'],seal['pairs'])
