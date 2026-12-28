"""Public version metadata only. Never fetch distributions, logs or credentials."""
from base64 import b64decode
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError

from capture289e import read, ms, NOTICE, FLOW, BASE, HERE, check, save

VER = r'[0-9]+\.[0-9]+\.[0-9]+'
GITHUB = 'https://api.github.com/repos/TanStack/router'
REG = 'https://registry.npmjs.org/'
DAYS = '2026-05-09..2026-05-15'
PAIRS = HERE/'pairs296.json'
JOBS = HERE/'jobs296.json'
REFS = HERE/'references296.json'
NAMES = HERE/'manifests296.json'
MIRROR = HERE.parents[1]/'experiments/article2-attack-state-lab-v02/workflow_phase_link_public/registry_releases/tanstack_case/result.json'


def sha(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pull(url,project=lambda x:x):
    for try_no in range(3):
        try:
            return project(read(url))
        except HTTPError as err:
            if err.code==404:
                return None
            if err.code<500 and err.code!=429 or try_no==2:
                raise
        except (URLError,TimeoutError,ConnectionError):
            if try_no==2:
                raise
        time.sleep(2**try_no)


def parallel(fn,seq):
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(fn,seq))


def registry(name):
    check(re.fullmatch(r'@tanstack/[a-z0-9._-]+',name))
    return name.replace('/','%2f')


def releases(item):
    name,pair = item
    obj = pull(REG+registry(name))
    check(obj['name']==name and len(pair)==2)
    times = obj['time']
    versions = [v for v in obj['versions'] if re.fullmatch(VER,v) and v in times]
    earlier = [v for v in versions if ms(times[v])<ms('2026-05-11T19:00:00Z')]
    later = [v for v in versions if ms(times[v])>=ms('2026-05-12T00:00:00Z')]
    selected = [max(earlier,key=times.get),*sorted(pair,key=times.get),min(later,key=times.get)]
    check(len(set(selected))==4)
    output = []
    for pos,v in enumerate(selected):
        d = dict(version=v,at=times[v])
        if pos in (0,3):
            meta = obj['versions'][v]
            check(meta['name']==name and meta['version']==v)
            d['integrity'] = meta['dist']['integrity']
        output.append(d)
    return name,output


def pairs():
    bulletin = pull(NOTICE)
    keys = defaultdict(set)
    for entry in bulletin['vulnerabilities']:
        package = entry['package']
        check(package['ecosystem']=='npm')
        v = re.fullmatch('= *('+VER+')',entry['vulnerable_version_range'])
        check(v)
        keys[package['name']].add(v[1])
    check(len(keys)==42 and len(bulletin['vulnerabilities'])==84)
    out = dict(parallel(releases,sorted(keys.items())))
    prev = json.loads((HERE/'intervals289e.json').read_bytes())
    check(prev['receipts']==sorted([r['at'] for r in group[1:3]] for group in out.values()))
    return out


def origin(item):
    name,obj = item
    ver = obj['version']
    url = REG+'-/npm/v1/attestations/'+registry(name)+'@'+ver
    record = pull(url)
    if record is None:
        return None
    provenance = []
    for row in record['attestations']:
        if row['predicateType']!='https://slsa.dev/provenance/v1':
            continue
        envelope = json.loads(b64decode(row['bundle']['dsseEnvelope']['payload'],validate=True))
        alg,encoded = obj['integrity'].split('-',1)
        check(alg=='sha512' and envelope['predicateType']==row['predicateType'])
        check(envelope['subject']==[dict(name='pkg:npm/'+name.replace('@','%40')+'@'+ver,
                                        digest={alg:b64decode(encoded,validate=True).hex()})])
        claim = envelope['predicate']
        source, = claim['buildDefinition']['resolvedDependencies']
        inv = claim['runDetails']['metadata']['invocationId']
        m = re.fullmatch(r'https://github\.com/TanStack/router/actions/runs/(\d+)/attempts/(\d+)',inv)
        check(m and source['uri']=='git+https://github.com/TanStack/router@refs/heads/main')
        stamp = source['digest']['gitCommit']
        check(re.fullmatch('[a-f0-9]{40}',stamp))
        provenance.append(dict(run=int(m[1]),attempt=int(m[2]),revision=stamp))
    check(len(provenance)<=1)
    return provenance[0] if provenance else None


def references():
    data = json.loads(PAIRS.read_bytes())
    tag = [(k,row) for k,events in data.items() for row in (events[0],events[-1])]
    return {f"{k}@{e['version']}":r for (k,e),r in zip(tag,parallel(origin,tag),strict=True)}


def job_times(run):
    key = run['id']
    n = run['run_attempt']
    check(run['workflow_id']==FLOW and run['repository']['full_name']=='TanStack/router')
    resp = pull(f'{BASE}/runs/{key}/jobs?filter=all&per_page=100')
    check(resp is not None and 0<n==len(resp['jobs'])==resp['total_count']<100)
    check({r['run_attempt'] for r in resp['jobs']}==set(range(1,n+1)))
    out = []
    for r in resp['jobs']:
        i = r['run_attempt']
        check(r['run_id']==key and r['name']=='Release' and r['head_sha']==run['head_sha'])
        ar = run if i==n else pull(f'{BASE}/runs/{key}/attempts/{i}')
        check(ar['id']==key and ar['run_attempt']==i and ar['head_sha']==r['head_sha'])
        stamps = [run['created_at'],ar['run_started_at'],r['started_at'],r['completed_at']]
        times = list(map(ms,stamps))
        check(times==sorted(times) and times[-1]>times[-2])
        out.append(dict(run=key,attempt=i,job=r['id'],created=stamps[0],started=stamps[1],
                        active=stamps[2],closed=stamps[3],revision=r['head_sha'],steps=len(r['steps'])))
    return out


def jobs():
    examples = json.loads(PAIRS.read_bytes())
    days = {date.fromisoformat(r['at'][:10]) for group in examples.values() for r in group}
    windows = {DAYS}
    for day in days:
        if not '2026-05-09'<=day.isoformat()<='2026-05-15':
            windows.add(str(day-timedelta(days=2))+'..'+str(day))
    seen = {}
    counts = {}
    for period in sorted(windows):
        data = pull(f'{BASE}/workflows/{FLOW}/runs?created={period}&per_page=100')
        rows = data['workflow_runs']
        check(0<=len(rows)==len({r['id'] for r in rows})==data['total_count']<100)
        counts[period] = len(rows)
        for row in rows:
            check(period[:10]<=row['created_at'][:10]<=period[-10:])
            seen[row['id']] = row
    events = sorted((j for group in parallel(job_times,seen.values()) for j in group),
                    key=lambda t:t['active'])
    check(len({t['job'] for t in events})==len(events))
    return dict(periods=counts,jobs=events)


if __name__=='__main__':
    method = {'pairs':(PAIRS,pairs),'jobs':(JOBS,jobs),'refs':(REFS,references)}
    path,fn = method[sys.argv[1]]
    data = fn()
    save(path,data,sys.argv[2:])
    print(path.name,len(data),sha(path))
