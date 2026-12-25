"""Private archive reader and prediction pass. No client returns or truth fields as inputs."""
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from random import Random
from time import perf_counter_ns
import json
import sys
import prepare138 as p
from prepare138 import HERE, LAB, Query, Histories, Completion, predict, check, digest, read, pack, save
from phase_request_history import VIEWS, Estimate
from measure135 import coded, unpack

MODEL_SHA = '69be4427d254304d83aafa457f4327c8d9654ec94dd0f3a58765ed4896e34fe9'
PUBLIC = LAB/'results/published/r08b_loopback_entity_20261105.json'
PUBLIC_SHA = '25363af40e01a1f75fb0d18e837520a4f9c095975b02d3af49f8c3e832f9302c'
MODES = ('clean','single','bursts')
TRACE = 'capture138'


def pinned(path, pin):
    raw = path.read_bytes()
    check(sha256(raw).hexdigest()==pin)
    return json.loads(raw)


def source(root):
    check(digest(PUBLIC)==PUBLIC_SHA)
    pins = json.loads(PUBLIC.read_bytes())
    proof = pinned(root.parent/'loopback03-session-analysis-20261105-v2.json',
                   pins['full_private_analysis_sha256'])
    inventory = proof['source_inventory']
    check(len(inventory)==12)
    for name in sorted(inventory):
        yield pinned(root/'private_runs'/(name+'.json'),inventory[name]['run_sha256'])


def incoming(run):
    check(run['observation_end_s']==24)
    rows = []
    for e in run['events']:
        if e['source']!='http' or e['target']=='peer' or e['received_s']>=24:
            continue
        check(e['session_binding_status']=='actual_server_request_session')
        check(e['target_scope_id']==e['target'])
        # Keep the pre-existing relationship and later completion separate.
        rows.append((round(e['received_s']*1e9),
                     (e['request_id'],e['server_session_before_id'],
                      (e['target'],e['path']),e['method']),
                     (e['server_session_after_id'],e['status'])))
    check(all(0 <= a[0] <= b[0] for a,b in zip(rows,rows[1:])))
    return rows


def losses(n, case, run):
    rng = Random(138000 + 100*MODES.index(case)+run)
    lost = case=='bursts' and rng.random()<.1
    for _ in range(n):
        if case=='single':
            lost = rng.random()<.1
        yield lost
        if case=='bursts' and rng.random() < (.2 if lost else 1/45):
            lost = not lost


def replay(rows, case, run, view, model, prior=None):
    table, cutoff = model
    recorder = Histories(view)
    objects = {}
    stamp = sha256()
    timings = []
    answers = []
    saved = None if prior is None else iter(unpack(prior[1]))
    free = 0

    def charge(start, tick):
        nonlocal free
        used = perf_counter_ns()-start if saved is None else next(saved)
        check(type(used) is int and used > 0)
        timings.append(used)
        free = max(free,tick)+used
        return free

    mask = iter(losses(len(rows), case, run))
    for tick, block in groupby(rows,lambda r:r[0]):
        pending = []
        for _,(request,before,obj,method),pair in block:
            start = perf_counter_ns()
            q = Query(request,before,objects.setdefault(obj,len(objects)),method)
            x = recorder.snapshot(tick,q)
            guess = predict(table,cutoff,x)
            wire = pack(guess)
            received = Estimate(*json.loads(wire))
            ready = charge(start,tick)
            check(x is not None and received[:2]==guess[:2])
            stamp.update(pack((tick,ready,guess)))
            answers.append((ready,guess))
            pending.append((q,pair,not next(mask)))
        start = perf_counter_ns()
        recorder.commit(tick,tuple(Completion(q,a,s,ok) for q,(a,s),ok in pending),
                        complete=True)
        charge(start,tick)
        check(recorder.valid)
    check(len(answers)==len(rows) and next(mask,None) is None)
    if saved is not None:
        check(next(saved,None) is None)
    trace = [stamp.hexdigest(),coded(timings)]
    if prior is not None:
        check(trace==prior)
    return trace,answers


def weights():
    check(digest(HERE/(p.MODEL+'.json'))==MODEL_SHA)
    spec = read(p.MODEL)
    for name,pin in spec['files'].items():
        check(digest((LAB if name=='phase_request_history.py' else HERE)/name)==pin)
    return p.decode(spec),spec['cutoff']


def collect(root,flags):
    model = weights()
    stated = None if flags else read(TRACE)
    doc = dict(weights=MODEL_SHA, archive=PUBLIC_SHA, code=digest(Path(__file__)),
               runs=[])
    total = 0
    for i,run in enumerate(source(root)):
        rows = incoming(run)
        total += len(rows)
        entries = {}
        for case in MODES:
            for view in VIEWS:
                name = case+'/'+view
                prior = None if flags else stated['runs'][i][name]
                entries[name] = replay(rows,case,i,view,model,prior)[0]
        doc['runs'].append(entries)
    check(total==6088 and len(doc['runs'])==12)
    print(total,len(doc['runs']),len(doc['runs'][0]))
    save(TRACE,doc,flags)


if __name__ == '__main__':
    collect(Path(sys.argv[1]), sys.argv[2:])
