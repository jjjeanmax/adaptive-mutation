"""Trace preassigned work through public scheduler records and actual tests.

No downloaded instructions are evaluated. Keep equality tags for paths,
never the task payload, the original test paths, or any worker log contents.
"""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from gzip import GzipFile
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile

from collect196 import HERE,check,digest,get,artifact,read_json,write
from predict196 import source
from outcome196 import summary
from outcome196d import verify
from score196 import locked


def groups():
    audits,_ = verify()
    first = source()
    inputs = {g:group.get('data',first.get(g)) for g,group in audits.items()}
    keys = [r['task'] for group in inputs.values() for r in group['rows']]
    refs = {**locked('outcome196','42ac8b0cece2140f5f6574dc0375591a27fcfa76be06b194ae844f73d3fd2176')['rows'],
            **locked('outcome196d','a05a732803fa1aa7023988df3942a0066611d17c5e9a527487b80ebcd81ae95e')['rows']}
    check(len(set(keys))==len(keys)==40 and refs.keys()==set(keys))
    return inputs,refs


def clean(path):
    check(type(path) is str)
    return path.split('?',1)[0].split('#',1)[0].rstrip('/')


def paths(values):
    if not values:
        return []
    check(type(values) is list)
    return sorted({digest(clean(v).encode()) for v in values if clean(v)})


def prefixes(token):
    path = clean(token)
    check(path.startswith('/') and path!='/' and '//' not in path)
    result = []
    while path:
        result.append(digest(path.encode()))
        path = path.rsplit('/',1)[0]
    return result


def confirmed(raw,record):
    data = raw.read(record['prefix_length'])
    check(digest(data)==record['prefix_sha256'])
    actual = summary(BytesIO(data))
    check(actual['family']=='web-platform' and actual=={k:v for k,v in record.items() if k!='subsequent'})
    return prefixes(json.loads(data.split(b'\n')[-2 if data.endswith(b'\n') else -1])['test'])


def extract(entry):
    group,build,keys,refs = entry
    links = read_json(artifact(group,'label-to-taskid.json'))
    inverse = defaultdict(list)
    for label,key in links.items():
        if key in keys:
            inverse[key].append(label)
    def manifests(f):
        raw = f.read(16_000_001)
        check(len(raw)<16_000_001)
        if raw[:2]==b'\x1f\x8b':
            raw = GzipFile(fileobj=BytesIO(raw)).read(150_000_001)
        check(len(raw)<150_000_001)
        obj = json.loads(raw)
        return {key:paths(obj.get(labels[0])) for key,labels in inverse.items() if len(labels)==1}
    allocation = get(artifact(group,'manifests-by-task.json.gz'),manifests)

    def task(key):
        record = refs[key]
        actual = get(artifact(key,'test_info/summary.jsonl'),lambda f:confirmed(f,record))
        spec = read_json('task/'+key)
        check(spec['taskGroupId']==group and build in spec['dependencies'])
        raw = spec['payload']['env'].get('MOZHARNESS_TEST_PATHS')
        assigned = json.loads(raw) if raw else {}
        check(type(assigned) is dict)
        return key,dict(observed=actual,links=len(inverse.get(key,())),
                        dispatch=paths(next(iter(assigned.values()))) if len(assigned)==1 else [],
                        scheduler=allocation.get(key,[]))
    with ThreadPoolExecutor(3) as pool:
        return dict(pool.map(task,sorted(keys)))


def collect(directory):
    groups_in,refs = groups()
    directory.mkdir(exist_ok=True,parents=True)
    jobs = []
    for group,data in groups_in.items():
        keys = [r['task'] for r in data['rows'] if refs[r['task']]['family']=='web-platform']
        jobs.append((group,data['build'],keys,refs))

    def run(job):
        group = job[0]
        dest = directory/(group+'.json')
        if not dest.exists():
            result = extract(job)
            write(str(dest.with_suffix('')),result,True)
        saved = json.loads(dest.read_bytes())
        check(set(saved)==set(job[2]))
        return group,saved
    with ThreadPoolExecutor(2) as pool:
        return dict(pool.map(run,jobs))


if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='scope196-') as name:
        write('allocation196',collect(Path(name)),sys.argv[1:]==['--write'])
