"""Metadata-only validation. No package artifacts, message bodies or identities retained."""
import argparse
import base64
from collections import Counter
import csv
from datetime import datetime, timedelta
from hashlib import sha256
import io
import json
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
REPO = 'https://api.github.com/repos/rubocop/rubocop'
DATES = '2026-03-15..2026-06-15'
INCIDENT = 'https://status.rubygems.org/api/v2/incidents/cytf062tkwtt.json'
INDEX = 'https://index.rubygems.org/versions'
SOURCE = 'https://research.jfrog.com/gemstuffer.csv'
LIST_SHA = 'a1338548446d23dd424f60a1ebae94dc19f4b6ccca8804942c97f0fff669b263'
EXPECTED = {'v1.86.1':24175459324, 'v1.86.2':25843476206, 'v1.87.0':26679693701}


def check(flag, why):
    if not flag:
        raise ValueError(why)


def read(url, bound=2_000_000):
    with urlopen(url, timeout=30) as reply:
        check(reply.status == 200 and 'rel="next"' not in reply.headers.get('Link',''), 'partial page')
        raw = reply.read(bound + 1)
        check(len(raw) <= bound, 'size limit')
        return raw, reply.headers


def get(url):
    return json.loads(read(url)[0])


def capture():
    status = get(INCIDENT)['incident']
    check(status['id']=='cytf062tkwtt' and status['status']=='resolved','incident')
    updates = sorted((u['created_at'],u['status']) for u in status['incident_updates'])
    runs = get(f'{REPO}/actions/workflows/github_release.yml/runs?created={DATES}')
    check(len(runs['workflow_runs']) == runs['total_count'] == len(EXPECTED), 'workflow scope')
    observed = []
    for r in sorted(runs['workflow_runs'], key=lambda x:x['created_at']):
        tag = r['head_branch']
        check(EXPECTED[tag]==r['id'] and r['event']=='push' and r['run_attempt']==1
              and r['conclusion']=='success', 'workflow')
        jobs = get(f"{REPO}/actions/runs/{r['id']}/jobs")
        job, = jobs['jobs']
        check(job['run_id']==r['id'] and job['conclusion']=='success'
              and job['name']=='create-release' and job['head_sha']==r['head_sha'], 'job')
        public = get(f'{REPO}/releases/tags/{tag}')
        check(public['tag_name']==tag and not public['draft'] and public['author']['type']=='Bot', 'release')
        gem = get(f'https://rubygems.org/api/v2/rubygems/rubocop/versions/{tag[1:]}.json')
        check(gem['version']==tag[1:] and gem['name']=='rubocop' and gem['yanked'] is False, 'gem')
        observed.append(dict(version=tag[1:], run=r['id'], job=job['id'], job_start=job['started_at'],
                             job_end=job['completed_at'], github_release=public['id'],
                             github_published=public['published_at'], registry_created=gem['version_created_at']))
    return dict(started=status['started_at'], resolved=status['resolved_at'], updates=updates, runs=observed)


def inventory(*, verify_dates=False):
    raw, _ = read(SOURCE)
    check(sha256(raw).hexdigest()==LIST_SHA, 'JFrog list changed')
    rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))
    names = {r['Package'] for r in rows}
    pairs = {(r['Package'],v) for r in rows for v in r['Versions'].split(';')}
    check(all(k and v for k,v in pairs) and len(names)==len(rows), 'incomplete rows')
    data, headers = read(INDEX, 50_000_000)
    digest = sha256(data)
    expected = base64.b64encode(digest.digest()).decode()
    check(expected in headers['Repr-Digest'], 'incomplete index')
    header, body = data.decode('utf-8').split('---\n',1)
    available = set()
    seen = set()
    for line in body.splitlines():
        fields = line.split(' ')
        name = fields[0]
        if name not in names and name!='rubocop':
            continue
        seen.add(name)
        for version in fields[1].split(','):
            if version.startswith('-'):
                available.discard((name,version[1:]))
            else:
                available.add((name,version))
    check(all(('rubocop',k[1:]) in available for k in EXPECTED), 'missing positive control')
    summary = dict(rows=len(rows),names=len(names),pairs=len(pairs),matched_names=len(seen & names),
                matched_pairs=len(available & pairs),control_pairs=len(EXPECTED),
                index_refresh=header.strip(),last_modified=headers['Last-Modified'],
                registry_sha256=digest.hexdigest())
    if verify_dates:
        import re
        import time
        from urllib.error import HTTPError, URLError
        stamps = []
        targets = sorted(available & pairs)
        check(len(targets)<=40, 'too many matching versions')
        for n,v in targets:
            check(all(re.fullmatch(r'[A-Za-z0-9._-]+',s) and s not in ('.','..') for s in (n,v)),
                  'invalid identifier')
            try:
                record = get(f'https://rubygems.org/api/v2/rubygems/{n}/versions/{v}.json')
            except (HTTPError, URLError, TimeoutError, ValueError):
                continue
            finally:
                time.sleep(0.35)
            check(record['version']==v and record['name']==n and record['yanked'] is False,
                  'metadata differs from index')
            stamps.append(record['version_created_at'])
        summary['created'] = sorted(stamps)
    return summary


def ms(end, start):
    def utc(t):
        check(t.endswith('Z'), 'not UTC')
        return datetime.fromisoformat(t[:-1] + '+00:00')
    interval = utc(end) - utc(start)
    check(interval.microseconds % 1000 == 0, 'not whole milliseconds')
    return interval // timedelta(milliseconds=1)


def summarize(data):
    a,b,c = [t for t,_ in data['updates']]
    check([s for _,s in data['updates']]==['identified','identified','resolved'], 'updates')
    check(a<b<c and c==data['resolved'] and data['started']<=a, 'timeline')
    check(len(data['runs']) == len(EXPECTED) and
          {('v'+r['version']):r['run'] for r in data['runs']} == EXPECTED, 'selection')
    delays = []
    for r in data['runs']:
        reg, pub, start, end = [r[f] for f in ('registry_created','github_published','job_start','job_end')]
        lo, hi = ms(reg,start), ms(reg,end)
        check(ms(end,start)>0, 'invalid job bounds')
        delays.append(dict(version=r['version'], job_duration_ms=ms(end,start),
                           registry_minus_start_ms=lo,
                           github_within=ms(pub,start)>=0 and ms(end,pub)>=0,
                           registry_within=lo>=0 and hi<=0, registry_minus_end_ms=hi,
                           registry_minus_github_ms=ms(reg,pub), during_status=ms(reg,a)>=0 and ms(c,reg)>0))
    return dict(first_to_update_ms=ms(b,a), update_to_resolved_ms=ms(c,b),
                first_to_resolved_ms=ms(c,a), incident_to_first_ms=ms(a,data['started']),
                releases=delays)


def overlaps(observed, interval):
    a = interval['updates'][0][0]
    c = interval['resolved']
    stamps = observed['created']
    check(observed['matched_pairs'] >= len(stamps), 'excess timestamps')
    return dict(observed=len(stamps), unavailable=observed['matched_pairs']-len(stamps),
                by_day=dict(Counter(t[:10] for t in stamps)),
                before=sum(ms(t,a)<0 for t in stamps),
                during=sum(ms(t,a)>=0 and ms(c,t)>0 for t in stamps),
                after=sum(ms(t,c)>=0 for t in stamps))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--live', action='store_true',help='check status and release metadata against current public data')
    p.add_argument('--index', action='store_true',help='recalculate aggregate overlap using the current compact index')
    p.add_argument('--dates', action='store_true',help='recheck creation dates of up to 40 exact matches')
    args = p.parse_args()
    saved = json.loads((HERE/'public.json').read_bytes())
    if args.live:
        check(json.loads(json.dumps(capture())) == saved['records'], 'historical metadata changed')
    if args.index or args.dates:
        current = inventory(verify_dates=args.dates)
        if args.dates:
            print(json.dumps(overlaps(current, saved['records']), sort_keys=True))
            del current['created']
        print(json.dumps(current, sort_keys=True))
    print(json.dumps(overlaps(saved['index'], saved['records']), sort_keys=True))
    print(json.dumps(summarize(saved['records']), sort_keys=True))
