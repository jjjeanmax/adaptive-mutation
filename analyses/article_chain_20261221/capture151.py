"""Reproduce the 149 baseline, consume prior responses, seal unscored predictions."""
from collections import Counter
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit
from zipfile import ZipFile

import capture149 as a
from capture149 import p, read, save, digest, check, HERE
from phase_request_workload import Workloads, Endpoint, Intake, Observation

AZURE = ('clean', 'tenth', 'empty', 'no_progress')
METHODS = ('base', 'repeat', 'poll', 'strict', 'force')
ACTIVE = ('running', 'notstarted', 'inprogress', 'queued', 'pending')


def checked(folder, pkg):
    if pkg in a.ext.PACKAGES:
        return a.ext.checked(folder, pkg)
    pin = read('sources151')[pkg]
    path = folder / (pkg + '.zip')
    check(sha256(path.read_bytes()).hexdigest() == pin['sha256'])
    z = ZipFile(path)
    check(z.comment.decode('ascii') == pin['revision'])
    return z


def project(entries):
    """Keep only integer equality codes, HTTP method and prior status facts."""
    objects, addresses, origins = {}, {}, {}

    def addr(value):
        if type(value) is not str:
            return None
        try:
            u = urlsplit(value)
            if (not u.hostname or u.scheme not in ('http','https') or u.fragment or
                    u.username is not None or u.password is not None):
                return None
            origin = origins.setdefault((u.scheme,u.hostname,u.port), len(origins))
        except ValueError:
            return None
        return Endpoint(origin, addresses.setdefault(value, len(addresses)))

    ret = []
    for row in entries:
        address = addr(row['RequestUri'])
        url = urlsplit(row['RequestUri'])
        check(address is not None)
        obj = objects.setdefault((url.hostname, url.path),len(objects))
        verb, status = row['RequestMethod'], row['StatusCode']
        check(verb in ('GET','POST') and type(status) is int and 100 <= status <= 599)
        monitor, active = None, False
        if status == 202 and verb == 'POST':
            locations = [v for k,v in (row.get('ResponseHeaders') or {}).items()
                         if k.lower() == 'operation-location']
            if len(locations) == 1:
                monitor = addr(locations[0])
        if verb == 'GET' and 200 <= status < 300 and status not in (204,205):
            body = row.get('ResponseBody')
            value = body.get('status') if type(body) is dict else None
            active = type(value) is str and value.lower() in ACTIVE
        ret.append((verb, obj, status, address, monitor, active))
    return ret


def workload(folder, pkg):
    old = a.ext.azure(folder, pkg) if pkg in a.ext.PACKAGES else None
    with checked(folder, pkg) as z:
        seen = set()
        for name in sorted(z.namelist()):
            if (a.ext.DELIMITER not in name or not name.endswith('.json') or
                    any(w in name.lower() for w in a.ext.OMIT)):
                continue
            entries = json.loads(z.read(name).decode('utf-8-sig'))['Entries']
            if not entries or any(e['RequestMethod'] not in ('GET','POST') for e in entries):
                continue
            task = name.split(a.ext.DELIMITER, 1)[1]
            check(task not in seen)
            seen.add(task)
            events = project(entries)
            if old is not None:
                check(old[task] == tuple(t[:3] for t in events))
            yield [(j, 0, str(j), 's', 's', 0, obj, verb, status, None, None, full, link, flag)
                   for j,(verb,obj,status,full,link,flag) in enumerate(events,1)]
        if old is not None:
            check(seen == set(old))


def replay(rows, model, lost, *, progress=True):
    state = Workloads(*model)
    out = []
    gaps = iter(lost)
    for t, group in groupby(rows, key=lambda x:x[0]):
        calls, proofs, updates, notes = [], [], [], []
        for tick,lane,name,sid,after,svc,obj,verb,status,src,flag,addr,monitor,active in group:
            q = a.Query(name,sid,obj,verb)
            c = a.Call(a.Scope('common',str(lane),1),q,svc)
            calls.append(Intake(c,addr))
            proofs.append(a.Assignment(c,t-1,t+1))
            hidden = next(gaps)
            witness = a.Witness(q,after,t,src,flag) if src else None
            updates.append((a.Completion(q,after,200 if hidden else status,not hidden),witness))
            if not hidden:
                notes.append(Observation(name,progress and active,monitor))
        answers = state.begin(t,calls,proofs[::-1])
        for r in answers:
            check(r.original.bound and r.original.reason == 'verified')
            base = r.original.mask
            check(not r.linked or r.polling)
            check(not r.polling or r.repeated)
            out.append((base, base | int(r.repeated), r.mask, base | int(r.linked),
                        1 if r.polling else base, r.repeated, r.polling, r.linked))
        check(state.finish(updates[::-1],notes[::-1],complete=True))
    check(len(out)==len(rows) and next(gaps,None) is None)
    return out


def runs(root, old_folder, new_folder):
    p.provenance(root)
    check(digest(HERE/'times143c.json') == a.PREVIOUS)
    previous = read('times143c')['batches']
    model = p.models()
    for i,run in enumerate(p.m.source(root)):
        rows = [r+(Endpoint(r[5],r[6]),None,False) for r in a.records(run)]
        for mode in a.old.MODES:
            lost = p.m.losses(len(rows),mode,i) if mode != 'empty' else (True,)*len(rows)
            out = replay(rows,model,lost)
            baseline = p.unpack(previous[f'256/{mode}/{i}/0'][1])
            check([x[0] for x in out] == [x[0] for x in baseline])
            yield 'archive',str(i),0,mode,rows,out
    for category,folder,packages in (('old',old_folder,a.ext.PACKAGES),
                                     ('new',new_folder,read('sources151'))):
        for pkg in packages:
            for i,rows in enumerate(workload(folder,pkg)):
                for mode in AZURE:
                    lost = [mode=='empty' or (mode=='tenth' and j%10==0) for j in range(1,len(rows)+1)]
                    out = replay(rows,model,lost,progress=mode!='no_progress')
                    if mode == 'clean':
                        check([x[0] for x in out] == [x[0] for x in a.replay([r[:11] for r in rows],model)])
                    yield category,pkg,i,mode,rows,out


def pins():
    paths = (Path(__file__),HERE/'PLAN151.md',HERE/'sources151.json',HERE/'capture149.py',
             p.LAB/'phase_request_workload.py')
    return dict(a.pins(), **{f.name:digest(f) for f in paths})


def collect(*args):
    before = pins()
    h, totals, tasks = sha256(), Counter(), Counter()
    for source,pkg,i,mode,rows,out in runs(*args):
        h.update(p.pack([source,pkg,i,mode,rows,out])+b'\n')
        totals[f'{source}/{mode}'] += len(rows)
        if mode == 'clean':
            tasks[pkg] += 1
            if source == 'new':
                totals[pkg] += len(rows)
    check(all(totals[f'archive/{mode}']==6088 for mode in a.old.MODES))
    check(all(totals[f'old/{mode}']==3458 for mode in AZURE))
    check(sum(tasks[k] for k in a.ext.PACKAGES)==654)
    check(all(tasks[k]==v['tasks'] and totals[k]==v['calls'] for k,v in read('sources151').items()))
    check(before==pins())
    return dict(pins=before, cases=h.hexdigest(), totals=totals, tasks=tasks)


if __name__ == '__main__':
    result = collect(*map(Path,sys.argv[1:4]))
    check(result['cases'] == read('sealed151')['cases'])
    save('sealed151b', result, sys.argv[4:])
