"""Passive matching in AgentLogs, all metadata and predictions in memory.

AgentLogs by RISEN Lab, CC BY 4.0, pinned files in agent_run_evidence/audit.
No current task or session link enters prediction. The timestamps are
availability assumptions only, not the time of receipt by a defender.
"""
from collections import defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB), str(HERE.parents[1]/'.venv/arena254/deps')]
import numpy as np
import polars as pl
from agent436b import load, align, check
from phase_dispatch_queue436 import Registration, Queue, METHODS

c = pl.col
MODES = ('full', 'delay1', 'delay10', 'loss8')


def project(tasks, sessions, runs):
    # Stable ordinal numbers allow only identity comparisons. IDs never rank ties.
    registry = tasks.select(
        c('id').alias('tid'), c('created_at').dt.epoch('s').alias('t'),
        c('repository').struct.field('full_name').alias('project')).with_row_index('task')
    openings = sessions.select(
        c('id').alias('sid'), c('task').struct.field('id').alias('tid'),
        c('created_at').dt.epoch('s').alias('opened')).with_row_index('session')
    records = openings.join(registry, on='tid', validate='m:1').select(
        'project', pl.max_horizontal('t', 'opened').alias('issued'),
        'opened', 'session', 'task', 'sid')
    check(records.height == 635886 and not sum(records.null_count().row(0)), 'registrations')
    enroll = defaultdict(list)
    lost = 0
    for repo, created, opened, sid, tid, name in records.iter_rows():
        removed = not sha256(('436/' + str(name)).encode()).digest()[0] % 8
        enroll[repo].append((created, Registration(opened, sid, tid), removed))
        lost += removed
    for items in enroll.values():
        items.sort(key=lambda t: t[0])
    events = runs.select(
        c('id').alias('rid'), c('repository').struct.field('full_name').alias('repo'),
        c('run_started_at').dt.epoch('s').alias('start')).sort('repo','start','rid')
    check(events.height == 554496 and not sum(events.null_count().row(0)), 'starts')
    return enroll, events, lost


def predict(enroll, events, mode):
    delay = {'delay1': 1, 'delay10': 10}.get(mode, 0)
    out = np.full((events.height,len(METHODS),2), -1, dtype='<i8')
    at = 0
    for repo, launches in groupby(events.select('repo','start').iter_rows(), lambda r:r[0]):
        source = enroll.get(repo, ())
        pos, engine = 0, Queue()
        for sec, bucket in groupby(launches, lambda r:r[1]):
            size = sum(1 for _ in bucket)
            ready = []
            while pos<len(source) and source[pos][0]+delay < sec:
                _, entry, removed = source[pos]
                if not (removed and mode=='loss8'):
                    ready.append(entry)
                pos += 1
            reply = engine.batch(sec, ready, size)
            out[at:at+size] = [(-1 if v.session is None else v.session,
                               -1 if v.task is None else v.task) for v in reply]
            at += size
    check(at == len(out), 'response count')
    out.flags.writeable = False
    return out


def digest(b):
    return sha256(b).hexdigest()


def freeze(collect, header):
    path = HERE/'sealqueue436.json'
    if collect:
        check(not path.exists(), 'new measurement')
        version = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
        header['program'] = version
        print(json.dumps(header),flush=True)
        for _ in range(1200):
            if path.exists():
                doc = subprocess.run(['git','show','HEAD:./'+path.name],cwd=HERE,capture_output=True)
                if doc.returncode==0 and json.loads(doc.stdout)==header:
                    break
            time.sleep(1)
        else:
            raise TimeoutError('no matching seal')
    else:
        header['program'] = json.loads(path.read_bytes())['program']
    check(header == json.loads(path.read_bytes()), 'forecasts changed')


def truth(raw, events):
    valid, refs = align(raw)
    ids = raw['agent_sessions'].select(c('id').alias('sid')).with_row_index('session')
    tids = raw['agent_tasks'].select(c('id').alias('tid')).with_row_index('task')
    # Both link directions have been checked by align(). Use the reverse for grading.
    reverse = raw['workflow_runs'].select(c('id').alias('rid'),
              c('session').struct.field('id').alias('sid')).join(ids, on='sid', validate='1:1')
    valid = valid.join(tids,on='tid',validate='m:1').join(reverse,on='rid',validate='1:1')
    rows = events.join(valid.select('rid','task','session'),on='rid',how='left',
                       maintain_order='left',validate='1:1')
    check(rows.height==refs['complete'] and not sum(rows.null_count().row(0)), 'run links')
    return rows.with_columns(pl.len().over('repo','start').alias('size'))


def counts(values, truth):
    return [int(np.sum(values == truth)), int(np.sum((values >= 0) & (values != truth))),
            int(np.sum(values < 0))]


def evaluate(rows, predictions):
    task = rows['task'].to_numpy()
    session = rows['session'].to_numpy()
    start = rows['start'].to_numpy()
    sizes = rows['size'].to_numpy()
    adjacent = (rows['repo'] == rows['repo'].shift()).fill_null(False).to_numpy()[1:]
    ordered = adjacent & (sizes[:-1]==1) & (sizes[1:]==1)
    same = task[:-1] == task[1:]
    check(ordered.sum()==513968 and (ordered & same).sum()==182749, '436B pairs')
    recent = (start[1:] - start[:-1]) <= 60
    prev = json.loads((HERE/'agent436b.json').read_bytes())['groups']
    subsets = {tag + relation: ordered & flag & target
               for tag,flag in (('all/',True),('recent/',recent))
               for relation,target in (('same',same),('new',~same))}
    for key, keep in subsets.items():
        cut, state = key.split('/')
        check(keep.sum()==prev['all' if cut=='all' else 'recent_60s'][state]['n'], key)
    result = {}
    for mode, methods in predictions.items():
        result[mode] = {}
        for j, name in enumerate(METHODS):
            s, p = methods[:,j,:].T
            known = (p[1:]>=0) & (p[:-1]>=0)
            equal = p[1:]==p[:-1]
            hit = p==task
            row = dict(session=counts(s, session), task=counts(p,task))
            for key,keep in subsets.items():
                exact = keep & hit[1:] & hit[:-1]
                decided = keep & known
                wrong = decided & (equal != same)
                row[key] = [int(x.sum()) for x in
                            (keep, exact, decided & ~exact, wrong, keep & ~known,
                             keep & (p[1:] != task[1:]) & (p[1:]>=0))]
            result[mode][name] = row
    return result


def main():
    check(sys.argv[1:] in (['--collect'],['--verify']), 'mode')
    collect = sys.argv[1]=='--collect'
    raw = load()
    enroll, events, lost = project(raw['agent_tasks'].drop('sessions'),
                                  raw['agent_sessions'].drop('workflow_run'),
                                  raw['workflow_runs'].drop('session'))
    estimates = {mode:predict(enroll,events,mode) for mode in MODES}
    def hashes():
        return {k:digest(memoryview(v)) for k,v in estimates.items()}
    header = dict(lost=lost, runs=events.height, forecasts=hashes(),
                  methods=list(METHODS), order=digest(events['rid'].to_numpy().tobytes()))
    freeze(collect,header)
    graded = evaluate(truth(raw,events),estimates)
    check(hashes()==header['forecasts'], 'modified')
    doc = dict(seal=header, units=['correct','wrong','unknown'],
               pairs=['n','both_tasks_exact','wrong_pair','wrong_relation',
                      'unknown_relation','wrong_current_task'], results=graded)
    path = HERE/'queue436.json'
    if collect:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    check(doc==json.loads(path.read_bytes()),'result mismatch')
    for k,v in graded['full'].items():
        print(k,v)


if __name__ == '__main__':
    main()
