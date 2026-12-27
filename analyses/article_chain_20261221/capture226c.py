"""Passive prefix counts. An archive replay, no phase truth used here."""
from collections import Counter
import json
from pathlib import Path
import sys

import workers_score223 as s
from workers_score223 import w, t, f, a, HERE, check, verify_or_write, decode
from phase_request_task_sources import Attribution, Observation, Task, UNKNOWN
from phase_request_task_counts import TaskCounts, Prefix
from phase_request_task_intake import TaskModel

FILE = HERE/'sealed226c.json'
ARMS = ('reference','constant','none','alternate','full','correlated')


class Client:
    """Complete prefixes only. No status, actor, purpose or task labels."""
    def __init__(self, clients):
        self.items = iter(clients)
        self.next = next(self.items, None)
        self.latest = -1
        self.live = {}
        self.counts = [0,0]
        self.ids = set()

    def before(self, at, jobs, through, served):
        while self.next is not None:
            timestamp = round(self.next['time_s']*1e9)
            if timestamp >= at:
                break
            check(timestamp >= self.latest)
            self.latest = timestamp
            binding = self.next['actual_response_binding']
            lane = self.live.pop(binding['prior_session_id'],len(self.live))
            check(lane in (0,1) and binding['server_session_id'] not in self.live)
            self.live[binding['server_session_id']] = lane
            self.counts[lane] += 1
            token = binding['request_id']
            check(token not in self.ids)
            self.ids.add(token)
            self.next = next(self.items,None)
        if served and served == self.ids:
            return Prefix(jobs,through,tuple(self.counts),max(through,self.latest))
        return None


def replay(rec, i, mode, job, model, flip=False):
    base = decode(job)
    rows = f.m.incoming(rec)
    faults = set(job['faults'])
    check(len(base)==len(rows))
    losses = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
    client = Client(rec['clients'])
    jobs = tuple(Task('renamed' if flip else 'session',name,1)
                 for name in (('z','k') if flip else ('a','b')))
    old = Attribution(model,jobs)
    observers = {name:TaskCounts(model,jobs) for name in ARMS if name!='constant'}
    results = {name:[] for name in ARMS}
    stopped = {}
    counts = Counter()
    served = set()
    through = -1
    for at,part in w.schedule(rows,faults):
        proof = client.before(at,jobs,through,served)
        counts['prefix' if proof else 'partial' if served else 'start'] += 1
        observed, reference, wrong, records, closures = [],[],[],[],[]
        for n,owner,visible,fault,op,status in part:
            req = 'n'+str(len(rows)-int(n) if flip else n)
            missing = next(losses)
            if missing:
                op = (*op[:2],0)
            code = None if missing else status
            right = jobs[owner] if visible else None
            left = other = right
            if fault:
                if counts['fault']%2==0:
                    left = jobs[1-owner]
                else:
                    other = jobs[1-owner]
                counts['fault'] += 1
            q = Observation(req,*op,left,other)
            observed.append(q)
            reference.append(q._replace(claim=right,endpoint=right))
            bad = jobs[1-owner] if fault else right
            wrong.append(q._replace(claim=bad,endpoint=bad))
            records.append((req,code,None if visible else jobs[owner]))
            closures.append((req,left or jobs[owner],other or jobs[owner],code))
            counts.update(operations=1,missing=int(missing),unresolved=int(not visible))
        start = len(served)
        results['constant'].extend(old.begin(at,q).possible for q in observed)
        for arm,observer in observers.items():
            batch = reference if arm=='reference' else wrong if arm=='correlated' else observed
            use = arm in ('full','correlated') or (arm=='alternate' and counts['prefix']%2)
            answers = observer.issue(at,tuple(batch),proof if use else None)
            check(len(answers)==len(part))
            results[arm].extend(answers)
            if observer.reason:
                stopped.setdefault(arm,[start,observer.reason])
                check(all(x==UNKNOWN for x in answers))
        check(old.close(tuple(closures)))
        for arm,observer in observers.items():
            if not observer.close(tuple(records)):
                stopped.setdefault(arm,[start+len(part),observer.reason])
            counts[arm+'_peak'] = max(counts[arm+'_peak'],len(observer.states))
        for n,*_ in part:
            served.add(rows[int(n)][1][0])
        through = at
    check(counts['fault']==len(faults) and len(served)==len(rows))
    check(results['reference']==[r[:2] for r in base])
    for name in ('none','alternate','full'):
        for original,recovered in zip(results['reference'],results[name],strict=True):
            check(all(x & y == x for x,y in zip(original,recovered,strict=True)))
    return (dict(counts=dict(counts),stopped=stopped,
                 pruned={name:observer.pruned for name,observer in observers.items()},
                 masks={k:a.pin(bytes(b for pair in v for b in pair)) for k,v in results.items()}),
            results)


def capture(root):
    _,data = s.verified()
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    records, answers = {},{}
    for i,rec in enumerate(f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            args = rec,i,mode,data['jobs'][key],model
            row,masks = replay(*args)
            check(replay(*args,flip=True)==(row,masks))
            records[key],answers[key] = row,masks
    check(len(records)==24)
    paths = (Path(__file__),HERE/'PLAN226C.md',a.LAB/'phase_request_task_counts.py',
             HERE/'workers_score223.py')
    return dict(pins={x.name:a.c.digest(x) for x in paths},previous=s.LOCK,
                records=records),answers


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(FILE,capture(Path(sys.argv[1]))[0],len(sys.argv)==3))
