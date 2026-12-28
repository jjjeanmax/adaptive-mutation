"""Collect minimal public incident timelines. No artifacts, package contents or job logs."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import re
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen


HERE = Path(__file__).resolve().parent
DEST = HERE/'intervals289e.json'
FLOW = 213561365
BASE = 'https://api.github.com/repos/TanStack/router/actions'
NOTICE = 'https://api.github.com/advisories/GHSA-g7cv-rxg3-hmpx'
DAY = '2026-05-11'
LONG = '2026-05-09..' + DAY
EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)


def check(test):
    if not test:
        raise ValueError('incomplete or inconsistent public time projection')


def ms(value):
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    check(dt.utcoffset()==timedelta(0) and dt.microsecond%1000==0)
    return (dt-EPOCH)//timedelta(milliseconds=1)


def read(url):
    req = Request(url,headers={'User-Agent':'public-release-metadata-study/1',
                               'Accept':'application/json'})
    with urlopen(req, timeout=40) as r:
        check(r.status==200 and r.geturl()==url)
        return json.load(r)


def runs(period):
    result = read(f'{BASE}/workflows/{FLOW}/runs?created={period}&per_page=100')
    rows = result['workflow_runs']
    check(0<len(rows)==result['total_count']<100 and len({r['id'] for r in rows})==len(rows))
    return {r['id']:r for r in rows}


def attempts(run):
    key = run['id']
    n = run['run_attempt']
    check(run['workflow_id']==FLOW and run['repository']['full_name']=='TanStack/router')
    result = read(f'{BASE}/runs/{key}/jobs?filter=all&per_page=100')
    rows = result['jobs']
    check(0<n==len(rows)==result['total_count']<100)
    check({r['run_attempt'] for r in rows}==set(range(1,n+1)))
    out = []
    for r in sorted(rows,key=lambda x:x['run_attempt']):
        num = r['run_attempt']
        check(r['run_id']==key and r['name']=='Release')
        ar = run if num==n else read(f'{BASE}/runs/{key}/attempts/{num}')
        check(ar['id']==key and ar['run_attempt']==num and ar['workflow_id']==FLOW)
        stamps = [run['created_at'],ar['run_started_at'],r['started_at'],r['completed_at']]
        times = list(map(ms,stamps))
        check(times==sorted(times) and times[-1]>times[-2])
        out.append(dict(run=key,attempt=num,job=r['id'],created=stamps[0],
                        started=stamps[1],active=stamps[2],closed=stamps[3]))
    return out


def publication_times(pair):
    name, versions = pair
    url = 'https://registry.npmjs.org/'+quote(name,safe='@').replace('%2F','%2f')
    record = read(url)
    check(record['name']==name)
    times = record['time']
    # Preserve within-package pairing only. Version strings and later verdicts
    # are not features. An ordered reference is formed after matching.
    stamps = sorted(times[v] for v in versions)
    check(len(stamps)==2 and ms(stamps[0])<ms(stamps[1]))
    return stamps


def collect():
    day,wide = runs(DAY),runs(LONG)
    check(day.keys()=={k for k,r in wide.items() if r['created_at'][:10]==DAY})
    check(all('2026-05-09'<=r['created_at'][:10]<=DAY for r in wide.values()))
    notice = read(NOTICE)
    packages = {}
    for entry in notice['vulnerabilities']:
        p = entry['package']
        name = p['name']
        check(p['ecosystem'].lower()=='npm' and re.fullmatch(r'@tanstack/[a-z0-9._-]+',name))
        v = re.fullmatch(r'= *(\d+\.\d+\.\d+)',entry['vulnerable_version_range'])
        check(v is not None)
        packages.setdefault(name,set()).add(v[1])
    check(len(notice['vulnerabilities'])==84 and len(packages)==42)
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [r for group in pool.map(attempts,[wide[k] for k in sorted(wide)]) for r in group]
        times = sorted(pool.map(publication_times,packages.items()))
    check(len(jobs)==len({r['job'] for r in jobs}))
    return dict(flow=FLOW, period=LONG, created_day=sorted(day), jobs=jobs, receipts=times,
                advisory=NOTICE, available_at_observer=None, phase_labels=None)


def save(path, doc, args):
    check(args in ([],['--write']))
    raw = json.dumps(doc,ensure_ascii=False,indent=2,sort_keys=True)+'\n'
    if args:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    check(path.read_text('utf8')==raw)


if __name__=='__main__':
    data = collect()
    save(DEST,data,sys.argv[1:])
    print(len(data['jobs']),len(data['receipts']))
