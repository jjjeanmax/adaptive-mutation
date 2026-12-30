"""Passive public metadata only. Never fetch commits, diffs, logs or artifacts."""
from datetime import datetime
import json
from urllib.request import Request, urlopen

API = 'https://api.github.com/repos/CircuitVerse/cv-frontend-vue/'
# Publicly adjudicated heads from issue 1586, plus the control reviewed in 1399.
# The build IDs identify the published desktop workflow. Unit = revision.
CASES = (
    (1399,38529936829,'a3e7e12260bb19277600df802568b3bac40d6037'),
    (1437,39186322295,'c3d3f36443c98c6ee8473a87deeb1e4ce8a81bee'),
    (1439,39186303576,'6d02cf0d9f0934b2dcb53665b6733bf1e55a5005'),
    (1440,39186307449,'fb5cc0d9df383faad3da948dfac2eb914b1c87e8'),
    (1447,39186313571,'ac920783edc40ce5e96d6e4dbb1c0cd8103dc2a8'),
    (1450,39186316926,'06a363753cf08d9e3b4ad338ac560c7f942922ab'),
    (1455,39205000281,'05e3ffbbfcdf5ab9e8f31b9313e46bef3ae35d6a'),
    (1456,39204977095,'4e4339ed5a7477511803456d1796c1a3f69d859b'),
    (1457,39204984916,'c4fbe7ceebc011b75ee77c9d1c44551c3994a9a4'),
    (1458,39204991892,'fbabbe7a4a875a038f58e5385d52396b6884f7ae'),
    (1459,39204995296,'d7943db7f571f0d0df877759c35c3701b301d449'))
STEPS = ('Checkout repository','Build Frontend (Vue)','Upload Artifacts')


def get(url):
    with urlopen(Request(API+url,headers={'User-Agent':'lab02-validation'}), timeout=20) as r:
        if 'rel="next"' in r.headers.get('Link',''):
            raise ValueError('incomplete page')
        return json.load(r)


def delta(x,y):
    return int((datetime.fromisoformat(x)-datetime.fromisoformat(y)).total_seconds())


def main():
    report = {}
    lag,offsets,windows = [],[],[]
    templates = []
    for pr,run,rev in CASES:
        timeline = get(f'issues/{pr}/timeline')
        reviews = [x for x in timeline if x.get('event')=='reviewed' and x['state']=='approved']
        record = get(f'actions/runs/{run}/jobs')
        jobs = record['jobs']
        assert len(jobs)==record['total_count']==4
        templates.append(sorted(j['name'] for j in jobs))
        totals = dict(attempt=jobs[0]['run_attempt'], approved=0, exact=0, member=0, same_steps=0)
        for job in jobs:
            assert job['head_sha']==rev and job['run_id']==run and job['run_attempt']==totals['attempt']
            assert job['created_at']<=job['started_at']<=job['completed_at']
            starts = job['started_at']
            early = [x for x in reviews if x['submitted_at']<starts]
            totals['approved']+=int(bool(early))
            totals['exact']+=int(any(x['commit_id']==rev for x in early))
            totals['member']+=int(any(x['author_association'] in ('OWNER','MEMBER') for x in early))
            blocks = [[s for s in job['steps'] if s['name']==name] for name in STEPS]
            assert all(len(b)==1 for b in blocks)
            checkout,build,upload = [b[0] for b in blocks]
            totals['same_steps']+=int(all(b[0]['conclusion']=='success' for b in blocks))
            assert starts<=checkout['started_at']<=checkout['completed_at']<=build['started_at']
            assert build['started_at']<=build['completed_at']<=upload['started_at']
            assert upload['started_at']<=upload['completed_at']<=job['completed_at']
            lag.append(delta(build['started_at'],checkout['started_at']))
            windows.append(delta(job['completed_at'],starts))
            if pr==1399:
                match = min(x['submitted_at'] for x in reviews if x['commit_id']==rev)
                offsets.append([delta(match,starts),delta(match,build['started_at']),
                                delta(match,job['completed_at'])])
        report[pr]=totals
        print(pr,totals,flush=True)
    bounds = lambda v:[min(v),max(v)]
    print(json.dumps(dict(by_pr=report,job_names_identical=len(set(map(tuple,templates)))==1,
                     lag_s=bounds(lag), duration_s=bounds(windows),
                     control_s=[bounds(v) for v in zip(*offsets)])))


if __name__=='__main__':
    main()
