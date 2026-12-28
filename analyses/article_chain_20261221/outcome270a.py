"""Independent completion stream. Never supply outcome paths to the predictor."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import sys
import predict270a as p
from predict270a import check, digest, write, read, HERE
from collect196 import get, artifact
from allocation196 import prefixes

LOCK = '0ed7aa75bbf91630713cf74aca332e920d5b6bab53ae364365abdf2d47015689'


def parse(f, first):
    n = 0
    pin = sha256()
    start = {}
    suite = None
    tests = []
    for line in f:
        if n+len(line)>8*1024*1024:
            break
        n += len(line)
        pin.update(line)
        row = json.loads(line)
        kind = row.get('action')
        if kind=='suite_start':
            if suite is not None:
                break
            suite = row['name']
            check(suite=='web-platform-test')
        elif kind=='suite_end':
            break
        elif kind=='test_start' and suite:
            check(row['test'] not in start)
            start[row['test']] = row['time']
        elif kind=='test_end' and suite:
            began = start.pop(row['test'],None)
            if began is None or not row.get('status') or row['status']=='SKIP':
                continue
            check(began<=row['time'])
            if not tests:
                check(first['prefix_sha256']==pin.hexdigest() and first['prefix_length']==n)
                check((first['test_start'],first['test_end'])==(began,row['time']))
            tests.append(prefixes(row['test']))
            if len(tests)==32:
                break
    check(bool(tests))
    return dict(observed=tests,sha256=pin.hexdigest(),length=n)


def capture():
    check(digest((HERE/'forecasts270a.json').read_bytes())==LOCK)
    refs = {**read('outcome196')['rows'],**read('outcome196d')['rows']}
    def one(j):
        g,b,x = j
        k = x['task']
        return k,get(artifact(k,'test_info/summary.jsonl'),lambda f:parse(f,refs[k]))
    with ThreadPoolExecutor(4) as pool:
        out = dict(pool.map(one,p.c.jobs()))
    check(len(out)==34)
    return dict(source=digest(Path(__file__).read_bytes()),seal=LOCK,rows=out)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    write('outcomes270a',capture(),len(sys.argv)==2)
