"""Read public workflow records and status metadata only. Never contact monitored sites."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from urllib.request import urlopen
from urllib.error import HTTPError, URLError

from capture287 import HERE, check, verify_or_write

DATA = HERE/'observations287e.json'
SCORES = HERE/'scores287e.json'
API = 'https://api.github.com/repos/upptime/upptime/'
RAW = 'https://raw.githubusercontent.com/upptime/upptime/'
BEFORE = '2026-12-29'
WORK = ('response-time','uptime')
NAMES = ['Google','Wikipedia','Hacker News']


def request(address):
    check(address.startswith((API, RAW)))
    for i in range(3):
        try:
            with urlopen(address, timeout=30) as res:
                check(res.geturl().startswith((API, RAW)))
                return res.read()
        except (URLError, TimeoutError) as err:
            if i == 2 or (isinstance(err,HTTPError) and err.code < 500):
                raise
            time.sleep(i+1)


def api(suffix):
    return json.loads(request(API + suffix))


def file(ref, name):
    check(re.fullmatch('[a-f0-9]{40}', ref))
    return request(RAW + ref + '/' + name).decode('utf8')


def project(head):
    config = file(head, '.upptimerc.yml')
    names = re.findall(r'(?m)^  - name: (.+)$',config)
    check(names[:3] == NAMES)
    programs = {}
    for stem in WORK:
        data = file(head, '.github/workflows/' + stem + '.yml')
        uses, = re.findall(r'(?m)^\s+uses: (upptime/uptime-monitor@\S+)$',data)
        command, = re.findall(r'(?m)^\s+command: "([^"]+)"$',data)
        programs[stem] = dict(uses=uses,command=command,
                              digest=hashlib.sha256(data.encode()).hexdigest())
    return dict(config=hashlib.sha256(config.encode()).hexdigest(),
                site_count=len(names), programs=programs)


def runs(workflow, n):
    batch = api(f'actions/workflows/{workflow}/runs?event=schedule&per_page={n}&created=%3C{BEFORE}')
    out = []
    for r in batch['workflow_runs']:
        check(r['event']=='schedule' and r['created_at'][:10]<BEFORE)
        out.append({k:r[k] for k in ('id','head_sha','created_at','run_attempt','path')})
    check(len(out)==n and len({r['id'] for r in out})==n)
    return sorted(out, key=lambda x:x['created_at'],reverse=True)


def pairs(left,right):
    seen=set()
    for r in left:
        target = next((v for v in right if v['head_sha']==r['head_sha']
                       and v['created_at']<r['created_at'] and v['id'] not in seen),None)
        if target:
            seen.add(target['id'])
        yield r,target


def job(r):
    n = r['id']
    data = api(f'actions/runs/{n}/jobs')
    check(data['total_count']==1 and r['run_attempt']==1)
    j, = data['jobs']
    check(j['run_id']==n and j['head_sha']==r['head_sha'])
    steps = [s for s in j['steps'] if s['name'] in ('Update response time','Check endpoint status')]
    check(len(steps)<=1)
    return dict(run=n,attempt=r['run_attempt'],job=j['id'],name=j['name'],
                start=j['started_at'],end=j['completed_at'],status=j['conclusion'],
                step=({k: steps[0][k] for k in ('name','started_at','completed_at','conclusion')}
                      if steps else None))


def collect():
    left = runs(2142431,10)
    right = runs(2140157,100)
    specs, evidence = {}, []
    for r,other in pairs(left,right):
        specs[r['head_sha']] = project(r['head_sha'])
        evidence.append(job(r))
        if other:
            evidence.append(job(other))
        print('recorded',r['id'],flush=True)
    records = api('commits?until=2026-12-28T06:00:00Z&per_page=100')
    out = []
    for row in records:
        meta=row['commit']
        found=re.match(r'^. (Google|Wikipedia|Hacker News) is (up|down) \((\d+) in (\d+) ms\)',meta['message'])
        if found:
            site, outcome, status, ms = found.groups()
            out.append(dict(sha=row['sha'],parent=row['parents'][0]['sha'],site=site,
                            recorded=meta['committer']['date'],outcome=outcome,
                            status=int(status),ms=int(ms)))
    check(records[-1]['commit']['committer']['date'] < left[-1]['created_at'])
    return dict(left=left,right=right,programs=specs,jobs=evidence,reports=out)


def predict(run, assignment, specs):
    if not assignment or any(run.get(k)!=assignment.get(k) for k in ('id','run_attempt','head_sha')):
        return None
    match = re.fullmatch(r'\.github/workflows/(response-time|uptime)\.yml',assignment['path'])
    if not match:
        return None
    return specs[run['head_sha']]['programs'][match[1]]['command']


def at_cutoff(run, record, specs, received, cutoff):
    # Archive timestamps have second precision. Equal times do not establish order.
    return predict(run, record if received < cutoff else None, specs)


def score(doc):
    output = Counter()
    jobs = {j['run']:j for j in doc['jobs']}
    check(len(jobs)==len(doc['jobs'])==len({j['job'] for j in doc['jobs']}))
    kinds={'Update response time':'response-time','Check endpoint status':'update'}
    for left,right in pairs(doc['left'],doc['right']):
        output['selected']+=1
        if not right:
            output['unpaired']+=1
            continue
        output['paired']+=1
        answers = []
        specs = doc['programs']
        programs=specs[left['head_sha']]['programs']
        output['same_monitor'] += programs[WORK[0]]['uses']==programs[WORK[1]]['uses']
        output['same_job_name'] += jobs[left['id']]['name']==jobs[right['id']]['name']
        for run,other in ((left,right),(right,left)):
            j=jobs.pop(run['id'])
            check(j['attempt']==run['run_attempt'] and j['start']<j['end'])
            s = j['step']
            if not s:
                output['unknown_step']+=1
                answers.append(False)
                continue
            t0,t1 = s['started_at'],s['completed_at']
            check(j['start']<=t0<=t1<=j['end'])
            created = run['created_at']
            before = created < t0
            emitted = at_cutoff(run,run,specs,created,t0)
            lost = at_cutoff(run,None,specs,created,t0)
            swapped = at_cutoff(run,other,specs,created,t0)
            late = at_cutoff(run,run,specs,t1,t0)
            check(at_cutoff(run,run,specs,t0,t0) is None)
            wrong = at_cutoff(run,run | {'path':other['path']},specs,created,t0)
            ok = emitted==kinds[s['name']] and before
            answers.append(ok)
            output['recorded_before']+=before
            output['correct_assignment']+=ok
            output['lost_unknown']+=lost is None
            output['swapped_unknown']+=swapped is None
            output['late_unknown']+=late is None
            output['wrong_path_mismatch']+=wrong!=kinds[s['name']]
            output['successful_steps']+=s['conclusion']=='success'
            group = 'left' if run==left else 'right'
            reports = [r for r in doc['reports'] if t0<=r['recorded']<=t1]
            inside = [r for r in reports if t0<r['recorded']<t1]
            output[group+'/in_window']+=len(reports)
            output[group+'/strict']+=len(inside)
            output[group+'/same_second']+=len(reports)-len({r['recorded'] for r in reports})
            output[group+'/complete']+=Counter(r['site'] for r in reports)==Counter(NAMES)
            output[group+'/strict_complete']+=Counter(r['site'] for r in inside)==Counter(NAMES)
            output[group+'/direct_parent']+=sum(r['parent']==run['head_sha'] for r in reports)
            output[group+'/success']+=sum(200<=r['status']<300 for r in reports)
        output['both_correct']+=all(answers)
    check(not jobs)
    return dict(counts=output,request_ids=None,incident_intervals=None,phase_scores=None,
                delivery=None,scheduled_data_only=True)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect'],['--score']))
    if sys.argv[1:]==['--collect']:
        print(verify_or_write(DATA,collect(),True))
    else:
        results=score(json.loads(DATA.read_bytes()))
        print(verify_or_write(SCORES,results,len(sys.argv)>1))
        print(results['counts'])
