"""Only JSON metadata. No distribution files, repository contents, job logs or personal names."""
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import re
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
PROJECT = 'tensorlakeai/tensorlake'
GH = 'https://api.github.com/repos/' + PROJECT
NPM = 'https://registry.npmjs.org'
ADV = 'GHSA-8g63-53c9-65j2'
SLSA = 'https://slsa.dev/provenance/v1'
PUBLISH = 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1'
VERSIONS = [f'0.5.{i}' for i in range(139,145)]
PLATFORMS = ['darwin-arm64','linux-arm64-gnu','linux-arm64-musl',
             'linux-x64-gnu','linux-x64-musl','win32-x64']
PACKAGES = ['tensorlake-native-' + p for p in PLATFORMS] + ['tensorlake']


def check(ok, msg='inconsistent archived observation'):
    if not ok:
        raise ValueError(msg)


def wire(obj):
    return json.dumps(obj, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n'


def pin(obj):
    return sha256(wire(obj)).hexdigest()


def read(url, missing=False):
    check(url.startswith((NPM+'/', GH+'/')))
    request = Request(url, headers={'User-Agent':'lab02-observations/1', 'Accept':'application/json'})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as f:
                check(f.geturl()==url and 'next"' not in f.headers.get('Link',''), 'redirect or truncated query')
                return json.load(f)
        except HTTPError as exc:
            if missing and exc.code==404:
                return None
            if exc.code<500 or attempt==2:
                raise
            time.sleep(2**attempt)


def registry(name):
    doc=read(NPM+'/'+name)
    check(doc['name']==name)
    return {v:(doc['time'].get(v), doc['versions'].get(v)) for v in VERSIONS}


def receipt(pair):
    (name,v),(timestamp,entry)=pair
    item=dict(package=name, version=v, registered=timestamp, listed=entry is not None)
    a=read(NPM+'/-/npm/v1/attestations/'+name+'@'+v,missing=True)
    if entry is None or a is None:
        return dict(**item, has_statements=a is not None)
    check(entry['name']==name and entry['version']==v)
    alg,b64=entry['dist']['integrity'].split('-',1)
    check(alg=='sha512')
    want=b64decode(b64,validate=True).hex()
    check(len(want)==128)
    logs={}
    for stmt in a['attestations']:
        kind=stmt['predicateType']
        if kind not in (SLSA,PUBLISH):
            continue
        bundle=stmt['bundle']
        payload=json.loads(b64decode(bundle['dsseEnvelope']['payload'],validate=True))
        check(payload['predicateType']==kind and kind not in logs)
        check(payload['subject']==[dict(name=f'pkg:npm/{name}@{v}',digest={'sha512':want})],
              'different package or digest')
        line,=bundle['verificationMaterial']['tlogEntries']
        logs[kind]=[int(line['logIndex']), int(line['integratedTime'])]
        p=payload['predicate']
        if kind==PUBLISH:
            check(p==dict(registry=NPM,name=name,version=v))
        if kind==SLSA:
            build=p['buildDefinition']
            wf=build['externalParameters']['workflow']
            repo='https://github.com/'+PROJECT
            check(wf['repository']==repo)
            dep,=build['resolvedDependencies']
            commit=dep['digest']['gitCommit']
            check(dep['uri']=='git+'+repo+'@'+wf['ref'] and commit==entry['gitHead'])
            url=p['runDetails']['metadata']['invocationId']
            run,attempt=map(int,re.fullmatch(re.escape(repo)+r'/actions/runs/(\d+)/attempts/(\d+)',url).groups())
            item.update(commit=commit,run=run,attempt=attempt,branch=wf['ref'],workflow=wf['path'],
                        event=build['internalParameters']['github']['event_name'])
    check(set(logs)=={SLSA,PUBLISH})
    return dict(**item,has_statements=True,sha512=want,build_log=logs[SLSA],publish_log=logs[PUBLISH])


def jobs(index):
    run,attempt=index
    batch=read(GH+f'/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100',missing=True)
    if batch is None:
        return None
    check(batch['total_count']==len(batch['jobs']))
    out=[]
    for j in batch['jobs']:
        check((j['run_id'],j['run_attempt'])==index)
        if not j['name'].startswith('Publish '):
            continue
        step,=[s for s in j['steps'] if s['name'] in ('Publish native package to npm','Publish to npm')]
        out.append(dict(id=j['id'],name=j['name'],branch=j['head_branch'],commit=j['head_sha'],
                        start=j['started_at'],end=j['completed_at'],status=j['conclusion'],
                        step=step['number'],begin=step['started_at'],finish=step['completed_at'],
                        result=step['conclusion']))
    return dict(run=run,attempt=attempt,count=len(batch['jobs']),
                successful=sum(j['conclusion']=='success' for j in batch['jobs']),
                jobs=sorted(out,key=lambda j:j['id']))


def approval(sha):
    # The association endpoint describes a PR at the date of extraction.
    # Do not infer the final head, time or state from a PR's title.
    linked=read(GH+'/commits/'+sha+'/pulls?per_page=100',missing=True)
    if linked is None:
        return dict(commit=sha,links=None)
    out=[]
    for pr in linked:
        if pr['merge_commit_sha']!=sha or pr['base']['repo']['full_name']!=PROJECT or not pr['merged_at']:
            continue
        no=pr['number']
        reviews=read(GH+f'/pulls/{no}/reviews?per_page=100',missing=True)
        people={}
        events=[]
        for r in sorted(reviews or [],key=lambda r:r['id']):
            if 'submitted_at' not in r or not r['submitted_at'] or not r.get('user'):
                continue
            who=r['user']['id']
            alias=people.setdefault(who,len(people)+1)
            events.append(dict(actor=alias,self_review=who==pr['user']['id'],state=r['state'],
                               head=r['commit_id'],at=r['submitted_at']))
        out.append(dict(number=no,branch=pr['base']['ref'],head=pr['head']['sha'],
                        merged=pr['merged_at'],sha=sha,reviews=events if reviews is not None else None))
    return dict(commit=sha,links=sorted(out,key=lambda p:p['number']))


def labels():
    a=read(GH+'/security-advisories/'+ADV)
    check(a['ghsa_id']==ADV and '0.5.143 and all prior versions are unaffected' in a['description'])
    affected={x['package']['name']:[x['vulnerable_version_range'],x['patched_versions']]
              for x in a['vulnerabilities'] if x['package']['ecosystem']=='npm'}
    check(set(affected)==set(PACKAGES) and all(t==['= 0.5.144','0.5.143'] for t in affected.values()))
    return dict(advisory=ADV,published=a['published_at'],packages=affected,
                controls=VERSIONS[:-1],affected=[VERSIONS[-1]])


def collect():
    with ThreadPoolExecutor(4) as pool:
        inventory=dict(zip(PACKAGES,pool.map(registry,PACKAGES)))
        rows=list(pool.map(receipt,[((n,v),inventory[n][v]) for n in PACKAGES for v in VERSIONS]))
        keys=sorted({(r['run'],r['attempt']) for r in rows if 'run' in r})
        commits=sorted({r['commit'] for r in rows if 'commit' in r})
        print('Receipts, workflow runs, revisions',len(rows),len(keys),len(commits),flush=True)
        runs=list(pool.map(jobs,keys))
        links=list(pool.map(approval,commits))
    return dict(receipts=rows,runs=runs,changes=links),labels()


if __name__=='__main__':
    check(sys.argv[1:] in (['--record'],['--verify']))
    snapshots=collect()
    for name,value in zip(('evidence','outcomes'),snapshots):
        path=HERE/(name+'.json')
        if sys.argv[1:] == ['--record']:
            with path.open('xb') as f:
                f.write(wire(value))
        check(json.loads(path.read_bytes())==value,'public record has changed')
        print(name,pin(value))
