"""Separate adjudication of completed tests. Only prefixes and checksums survive."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import re
import sys
from collect196 import LAB,HERE,BASE,PACKAGE,artifact,digest,get,check,write,pack,millis
from predict196 import predict,source

PINNED = '8e95af3068a7c33a6bc17d65a7e2571e3b9ae14a9c6a6cfb8456c26fec2f37b1'


def committed():
    raw = (HERE/'sealed196.json').read_bytes()
    check(digest(raw)==PINNED and pack(predict())==raw,'unsealed forecast')
    return json.loads(raw)['groups']


def summary(raw):
    suite = None
    opened = {}
    seen = 0
    size = 0
    pin = sha256()
    for line in raw:
        size += len(line)
        if size>8*1024*1024:
            break
        pin.update(line)
        event = json.loads(line)
        action = event.get('action')
        if action=='suite_start':
            if suite is not None:
                break
            suite = event.get('name')
            began = event['time']
        elif action=='suite_end':
            break
        elif action=='test_start' and suite:
            token = event['test']
            check(type(token) is str and token and token not in opened)
            opened[token] = event['time']
        elif action=='test_end' and suite:
            token = event['test']
            start = opened.pop(token,None)
            if start is None or not event.get('status') or event['status']=='SKIP':
                continue
            check(began<=start<=event['time'])
            if suite=='web-platform-test' and token.startswith('/'):
                kind = 'web-platform'
            elif suite=='reftest' and (' == ' in token or ' != ' in token):
                kind = 'reftest'
            else:
                kind = None
            return dict(family=kind,suite_start=began,test_start=start,test_end=event['time'],
                        prefix_length=size,prefix_sha256=pin.hexdigest(),skipped_before=seen)
        if action=='test_end' and event.get('status')=='SKIP':
            seen += 1
    return dict(family=None)


def later(raw,row,build):
    # This second read is exclusively a check. No later observations are features.
    before = raw.read(row['length'])
    check(digest(before)==row['prefix_sha256'])
    names = [e['name'] for e in row['prior']]+[row['common']['name']]
    size = 0
    pin = sha256()
    pending = header = None
    for line in raw:
        size += len(line)
        if size>4*1024*1024:
            break
        pin.update(line)
        m = re.match(r'\[task ([^]]+)\].*? INFO - (.*)',line.decode('utf-8','replace').rstrip('\r\n'))
        if not m:
            continue
        msg = m[2]
        hit = re.fullmatch('Fetch '+re.escape(BASE+'task/'+build+'/artifacts/public/build/')
                           +PACKAGE+' into memory',msg)
        if hit:
            check(not pending)
            pending = hit[1]
        elif pending and msg.startswith('Content-Length response header: '):
            header = int(msg.split()[-1])
        elif pending and msg.startswith('Bytes received: '):
            check(header and header==int(msg.split()[-1]))
            names.append(pending)
            pending = header = None
        elif 'TEST-START |' in msg:
            check(not pending)
            return dict(downloaded=sorted(names),first_test_line=millis(m[1]),
                        tail_length=size,tail_sha256=pin.hexdigest())
    return None


def get_results():
    committed()
    rows = [(r,group['build']) for group in source().values() for r in group['rows']]
    def read(entry):
        row,build = entry
        task = row['task']
        result = get(artifact(task,'test_info/summary.jsonl'),summary)
        result['subsequent'] = get(artifact(task,'logs/live_backing.log'),lambda f:later(f,row,build))
        return task,result
    with ThreadPoolExecutor(4) as pool:
        out = dict(pool.map(read,rows))
    check(len(out)==len(rows))
    return dict(predictions=PINNED,rows=out)


if __name__=='__main__':
    write('outcome196',get_results(),sys.argv[1:]==['--write'])
