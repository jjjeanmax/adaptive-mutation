"""Replay public workload controls in recording order. No request is sent.

The archive pins are checked before parsing, no extraction or network access.
Sealed rows only contain predictions, not object IDs, request text or labels.
"""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile
import json
import re
import sys

import request139 as p
from request139 import Query, Completion, RunHistory, HERE, LAB, read, save, digest, check
from phase_request_template import Prefix, Template, include

PACKAGES = ('doc','translate','text','queue')
MODES = ('clean','tenth','empty')
COLUMNS = ('base138','run139','exact','flex','force_exact','force_flex')
OMIT = ('auth','token','key','permission','credential','secret','sas','audience',
        'policy','signature','connection','encryption')
DELIMITER = '/tests/recordings/'


def pins():
    return {f.name:digest(f) for f in (Path(__file__), HERE/'PLAN140.md',
            HERE/'sources140.json', LAB/'phase_request_template.py',
            HERE/'request139.py', HERE/'table139.json', HERE/'history138.json')}


def checked(folder, name):
    path = folder / (name+'.zip')
    check(sha256(path.read_bytes()).hexdigest() == read('sources140')[name]['sha256'])
    return ZipFile(path)


def azure(folder, name):
    records = {}
    with checked(folder, name) as z:
        for path in sorted(z.namelist()):
            if (DELIMITER not in path or not path.endswith('.json') or
                    any(w in path.lower() for w in OMIT)):
                continue
            entries = json.loads(z.read(path).decode('utf-8-sig'))['Entries']
            if not entries or any(e['RequestMethod'] not in ('GET','POST') for e in entries):
                continue
            task = path.split(DELIMITER,1)[1]
            check(task not in records)
            objects = {}
            rows = []
            for item in entries:
                uri = urlsplit(item['RequestUri'])
                status = item['StatusCode']
                check(bool(uri.hostname) and type(status) is int and 100 <= status <= 599)
                obj = objects.setdefault((uri.hostname,uri.path),len(objects))
                rows.append((item['RequestMethod'],obj,status))
            records[task] = tuple(rows)
    return records


def pair(z, members):
    check(set(members) == {'Request','Response'})
    with z.open(members['Request']) as f:
        method,path,_ = f.readline(4096).split()
        hosts = []
        for _ in range(256):
            line = f.readline(16384)
            if not line.strip():
                break
            if line.lower().startswith(b'host:'):
                hosts.append(line.split(b':',1)[1].strip().lower())
        check(method == b'POST' and len(hosts) == 1 and bool(hosts[0]))
    with z.open(members['Response']) as f:
        status = int(f.readline(200).split()[1])
    check(status in (200,999))
    return (hosts[0],path.partition(b'?')[0]),status


def agent(folder, reverse):
    groups = defaultdict(dict)
    tasks = defaultdict(list)
    with checked(folder,'TaskSet') as z:
        for f in z.infolist():
            if f.filename.startswith('__MAC') or not f.filename.endswith('.txt'):
                continue
            t,j,kind,k = re.fullmatch(r'Task-(\d+)/\[(\d+)\] (Request|Response) - (.+)\.txt', f.filename).groups()
            entry = groups[int(t),int(j),k]
            check(kind not in entry)
            entry[kind] = f
        for (t,j,k),members in groups.items():
            tasks[t].append((j,k,*pair(z,members)))
    check(len(tasks)==18 and len(groups)==349 and len({(t,j) for t,j,k in groups})==348)
    for t,rows in sorted(tasks.items()):
        objects = {}
        # Stable second sort leaves only the within-tie order dependent on reverse.
        rows.sort(key=lambda r:r[1],reverse=reverse)
        rows.sort(key=lambda r:r[0])
        yield tuple(('POST',objects.setdefault(obj,len(objects)),s) for _,_,obj,s in rows)


def cases(folder):
    for package in PACKAGES:
        prior = azure(folder,package+'prior')
        current = azure(folder,package)
        for i,(name,seq) in enumerate(current.items()):
            # Opaque stand-in for the joined package and recording path.
            key = f'{package}/{i}'
            old = prior.get(name)
            version = read('sources140')[package+'prior']['sha256']
            doc = Template(key,version,0,2**63-1,old) if old else None
            yield key,seq,doc,version
    for reverse,name in enumerate(('agent','ties')):
        for i,seq in enumerate(agent(folder,bool(reverse))):
            yield f'{name}/{i}',seq,None,'absent'


def replay(seq, key, doc, version, mode, model):
    check(mode in MODES)
    h = RunHistory('lineage')
    exact,flex = [Prefix(doc,key,version,flexible=f) for f in (False,True)]
    for tick,(method,obj,status) in enumerate(seq,1):
        q = Query(str(tick),'line',obj,method)
        x = h.snapshot(tick,q)
        check(x is not None)
        base,run = p.predict_pair(*model,x)
        a,b = exact.begin(tick,q),flex.begin(tick,q)
        yield (base,run,include(run,a),include(run,b),1 if a else run,1 if b else run)
        observed = status != 999 and mode != 'empty' and (mode != 'tenth' or tick%10 != 0)
        exact.finish(q,status if observed else None)
        flex.finish(q,status if observed else None)
        # When observed is False the collector performs binding only, appending no symbol.
        h.commit(tick,(Completion(q,'line',status if observed else 200,observed),),complete=True)
        check(h.valid)


def series(folder):
    model = p.models()
    output = {}
    for key,seq,doc,version in cases(folder):
        check(key not in output)
        output[key] = {mode:list(replay(seq,key,doc,version,mode,model)) for mode in MODES}
    check(len(output)==690)
    return dict(files=pins(),columns=COLUMNS,sha256=sha256(p.pack(output)).hexdigest(),
                predictions=p.coded(output))


if __name__ == '__main__':
    save('trace140',series(Path(sys.argv[1])),sys.argv[2:])
