"""Read bounded public metadata and worker records only. Never invoke a job.

The input snapshot omits test names, queues, commands and run output. Only
timestamped download metadata through the common object receipt is retained.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
BASE = 'https://firefox-ci-tc.services.mozilla.com/api/queue/v1/'
GROUPS = {
    'Tn_OSaWzQxiJ_MG565Tm-w': ('Vt6l7poVRhyEYSct4SCOZQ', 7),
    'cRx4xlT2SpSxbLL9rnxcbg': ('JHbVMWvTTla9ww2MzFgfuA', 3),
    'Bh2x_pijRDaTDBk2trtjkw': ('DUq0Gnr8Q5qbLr-qu06_Sw', 5),
}
FETCH = '774e17aa6f8233a538d14c8806a519b2890e119cd69e0edc284fa5a9a37fbe16'
QUEUE = 'gecko-t/t-linux-docker-noscratch-amd'
COMMON = 'target.common.tests.tar.zst'
MOZ = re.escape(BASE+'task/') + r'([\w-]{22})/artifacts/public/build/'
PACKAGE = r'(target\.[\w.-]+\.tests\.tar\.zst)'
EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)


def check(test, why='invalid public metadata'):
    if not test:
        raise ValueError(why)


def pack(data):
    return (json.dumps(data, sort_keys=True, separators=(',',':'))+'\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def write(name, data, create):
    out = HERE/(name+'.json')
    raw = pack(data)
    if create:
        with out.open('xb') as f:
            f.write(raw)
    else:
        check(out.read_bytes()==raw, 'snapshot differs')
    print(name, digest(raw))


def millis(value):
    dt = datetime.fromisoformat(value)
    check(dt.utcoffset() is not None and dt.microsecond%1000==0)
    return (dt-EPOCH) // (datetime.resolution*1000)


def get(path, process):
    for trial in range(3):
        try:
            with urlopen(BASE+path,timeout=40) as raw:
                return process(raw)
        except (OSError, EOFError) as e:
            if trial==2:
                raise
            time.sleep(2**trial)


def read_json(path):
    def read(raw):
        data = raw.read(16_000_001)
        check(len(data)<=16_000_000)
        return json.loads(data)
    return get(path,read)


def select(group):
    build,n = GROUPS[group]
    page = read_json('task-group/'+group+'/list?limit=150')
    check(page['taskGroupId']==group and len(page['tasks'])==150)
    selected = {}
    for entry in page['tasks']:
        task = entry['task']
        fetch = task['payload'].get('env',{}).get('MOZ_FETCHES')
        if (task['taskQueueId']!=QUEUE or build not in task['dependencies']
                or not fetch or digest(fetch.encode())!=FETCH):
            continue
        key = entry['status']['taskId']
        check(task['taskGroupId']==group and key not in selected and re.fullmatch(r'[\w-]{22}',key))
        selected[key] = sorted((x['task'], x['artifact'].removeprefix('public/build/'))
                               for x in json.loads(fetch) if x['extract'] is True)
        check(len(selected[key])==4)
    check(len(selected)==n,'selection drift, use saved snapshot')
    return selected


def artifact(task,name):
    check(re.fullmatch(r'[\w-]{22}',task))
    return 'task/'+task+'/runs/0/artifacts/public/'+name


def prefix(raw,task,build,expected):
    size = 0
    hashed = sha256()
    objects,verified,extracted = {},[],[]
    prior = []
    manifest = fetching = fetched = start = None
    pending = header = None
    for line in raw:
        size += len(line)
        check(size<=4_000_000,'prefix too long')
        hashed.update(line)
        text = line.decode('utf-8','replace').rstrip('\r\n')
        if text.startswith('[taskcluster ') and '] Task ID: ' in text:
            check(text.endswith('] Task ID: '+task) and start is None)
            start = millis(text.split(' ',1)[1].split(']')[0])
        m = re.fullmatch(r'\[fetches (.+?)\] (fetching artifacts|finished fetching artifacts)',text)
        if m:
            if m[2]=='fetching artifacts':
                check(fetching is None)
                fetching = millis(m[1])
            else:
                check(fetching and fetched is None)
                fetched = millis(m[1])
            continue
        if fetching and not fetched:
            m = re.match(MOZ+r'([\w.-]+) resolved to (\d+) bytes with sha256 ([a-f0-9]{64})\b',text)
            if m:
                obj = m[1],m[2]
                check(obj not in objects)
                objects[obj] = int(m[3]),m[4]
            m = re.fullmatch('Verified size of '+MOZ+r'([\w.-]+)',text)
            if m:
                verified.append((m[1],m[2]))
            m = re.match(MOZ+r'([\w.-]+) extracted to ',text)
            if m:
                extracted.append((m[1],m[2]))
        m = re.match(r'\[task ([^]]+)\].*? INFO - (.*)',text)
        if not m:
            continue
        msg = m[2]
        if msg.startswith('Downloading '+BASE+'task/'+build+'/artifacts/public/build/target.test_packages.json to '):
            check(manifest is None)
            manifest = millis(m[1])
        hit = re.fullmatch('Fetch '+MOZ+PACKAGE+' into memory',msg)
        if hit:
            check(hit[1]==build and not pending)
            pending = hit[2],millis(m[1])
        elif pending and msg.startswith('Content-Length response header: '):
            check(header is None)
            header = int(msg.split()[-1])
        elif pending and msg.startswith('Bytes received: '):
            count = int(msg.split()[-1])
            check(header==count and count>0)
            name,at = pending
            event = dict(name=name,at=at,done=millis(m[1]),size=count)
            check(start<=fetching<=fetched<=manifest<=at<=event['done'])
            if name==COMMON:
                check(sorted(objects)==sorted(verified)==sorted(extracted)==expected)
                return dict(task=task,run=0,start=start,fetch_begin=fetching,fetch_end=fetched,
                            tools=[[*key,*objects[key]] for key in expected],manifest=manifest,
                            prior=prior,common=event,prefix_sha256=hashed.hexdigest(),length=size)
            prior.append(event)
            pending = header = None
    raise ValueError('common download unavailable')

def capture(group):
    build,_ = GROUPS[group]
    chosen = select(group)
    manifest = read_json('task/'+build+'/artifacts/public/build/target.test_packages.json')
    check('common' in manifest and all(type(v) is list for v in manifest.values()))
    def one(task):
        try:
            return get(artifact(task,'logs/live_backing.log'),
                       lambda f: prefix(f,task,build,chosen[task]))
        except (OSError,ValueError,TypeError) as err:
            print('not observed',task,type(err).__name__,str(err)[:55],flush=True)
            return dict(task=task,run=0,unobserved=True)
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(one,sorted(chosen)))
    print(group,len(rows),sum('common' in row for row in rows),flush=True)
    return dict(build=build,catalog=manifest,rows=rows)


if __name__=='__main__':
    write('moz196',{group:capture(group) for group in GROUPS},sys.argv[1:]==['--write'])
