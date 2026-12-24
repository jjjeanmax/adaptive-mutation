"""Frozen continuation: exclude prior disagreements only, never infer task intent."""
from collections import Counter
import hashlib
from itertools import islice
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen

from edge125 import HERE, NAMES, calibration, clean, cohort, documents, edges
from phase_parent import attribute, contradictions, screen
from score_edges125 import evaluate
from verify_edges125 import verify


def download(root):
    url='https://zenodo.org/records/24065177/files/trace2_aa?download=1'
    a, b = 8 << 20, 16 << 20
    req = Request(url, headers={'Range':f'bytes={a}-{b-1}'})
    with urlopen(req,timeout=80) as response:
        data = response.read(a+1)
        if (response.status != 206 or len(data)!=a or
                not response.headers.get('Content-Range','').startswith(f'bytes {a}-{b-1}/')):
            raise ValueError('incomplete range')
    with (root/'trace2_aa.next').open('xb') as f:
        f.write(data)


def predict(trace, fit):
    links, reasons = edges(trace,initial=True)
    return {i:(attribute(v), screen(v,fit[0],False), screen(v,fit[1],True))
            for i,v in links.items()}, reasons


def prepare(root):
    orig = json.loads((HERE/'frozen125.json').read_text(encoding='utf-8'))
    development, dev, first = cohort(root/'trace1_aa')
    prefix, old, second = cohort(root/'trace2_aa')
    more = (root/'trace2_aa.next').read_bytes()
    if [first,second] != orig['prefix_sha256'] or len(more) != 8 << 20:
        raise ValueError('invalid calibration or continuation')
    full = prefix + more
    n = sum(old.values())
    prev = iter(old.elements())
    recent = Counter()
    for pos,t in enumerate(documents(full)):
        if pos<n:
            if t['traceID'] != next(prev):
                raise ValueError('prefix changed')
        else:
            recent[t['traceID']] += 1
    skip = {i for i in recent if i in old or i in dev or recent[i]!=1}
    def fresh():
        for t in islice(documents(full),n,None):
            if t['traceID'] not in skip:
                yield t
    examples = list(calibration(development,set()))
    fit = [contradictions(examples, flag) for flag in (False, True)]
    info = dict(added=sum(recent.values()), removed=sum(recent[k] for k in skip),
                continuation_sha256=hashlib.sha256(more).hexdigest(),
                registry=[list(map(len,reg)) for reg in fit])
    return info,fit,fresh


def freeze(info,fit,fresh):
    digest = hashlib.sha256()
    counts = Counter()
    for trace in fresh():
        if not clean(trace):
            continue
        table, _ = predict(trace,fit)
        for key in sorted(table):
            row = table[key]
            digest.update(json.dumps([trace['traceID'],key,row],separators=(',',':')).encode()+b'\n')
            for name, result in zip(NAMES,row):
                counts[name+'_'+result.reason] += 1
    return dict(info, choices=counts, predictions_sha256=digest.hexdigest())


def run(root, action):
    info,fit,fresh = prepare(root)
    locked = freeze(info,fit,fresh)
    lock = HERE/'veto125_frozen.json'
    if action=='freeze':
        with lock.open('x',encoding='utf-8',newline='\n') as out:
            print(json.dumps(locked,sort_keys=True,indent=2),file=out)
        print(locked)
        return
    if json.loads(lock.read_text(encoding='utf-8'))!=locked:
        raise ValueError('inconsistent predictions')
    result = evaluate(fresh(),fit,predict)
    if result['links'] != verify(fresh()):
        raise ValueError('graph mismatch')
    saved = HERE/'veto125_result.json'
    if action=='score':
        with saved.open('x',encoding='utf-8',newline='\n') as out:
            print(json.dumps(result,sort_keys=True,indent=2),file=out)
    elif action!='verify' or json.loads(saved.read_text(encoding='utf-8'))!=result:
        raise ValueError('result mismatch')
    print(result['links'])


if __name__ == '__main__':
    root = Path(sys.argv[1])
    if sys.argv[2]=='download':
        download(root)
    else:
        run(root,sys.argv[2])
