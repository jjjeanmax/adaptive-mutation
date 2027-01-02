"""One OVHcloud incident. Read only public job, release and advisory metadata.

No job logs or release files are requested. The observed administrative
result is a publication for a tag. There is no assignment to a specific job.
"""
from collections import Counter, defaultdict
from datetime import datetime
import json
import sys
from urllib.request import urlopen


ROOT = 'https://api.github.com/repos/ovh/ovhcloud-cli/'
TAG = 'v0.16.0'
TEST, RELEASE = 39282129108, 39282129168


def check(ok, name):
    if not ok:
        raise ValueError(name)


def get(resource):
    with urlopen(ROOT+resource, timeout=20) as result:
        check(result.status == 200 and result.geturl() == ROOT+resource, resource)
        return json.load(result)


def seconds(value):
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    check(dt.date().isoformat() == '2026-10-19' and dt.utcoffset().total_seconds() == 0,
          'UTC date')
    return dt.hour*3600 + dt.minute*60 + dt.second


def verify():
    tag, = (r for r in get('tags?per_page=100') if r['name']==TAG)
    revision = tag['commit']['sha']
    doc = get('actions/runs?created=2026-10-19&per_page=100')
    check(len(doc['workflow_runs']) == doc['total_count'], 'workflow pagination')
    selected = {t['id']:t for t in doc['workflow_runs']
                if t['head_branch'] == TAG and t['event'] == 'push'}
    check(set(selected) == {TEST,RELEASE}, 'runs')
    jobs, groups = {}, defaultdict(Counter)
    for run_id, expected, attempts in ((TEST,'success',1), (RELEASE,'failure',3)):
        run = selected[run_id]
        check(run['head_sha']==revision and seconds(run['created_at'])==16*3600+23
              and run['conclusion']==expected and run['run_attempt']==attempts, 'workflow')
        batch = get(f'actions/runs/{run_id}/jobs?filter=all')
        rows = sorted(batch['jobs'], key=lambda x:x['created_at'])
        check(len(rows)==batch['total_count']==3 and
              len({x['id'] for x in rows})==3 and
              [x['run_attempt'] for x in rows]==([1,1,1] if attempts==1 else [1,2,3]),
              'attempt coverage')
        jobs[run_id] = []
        for j in rows:
            check(j['run_id']==run_id and j['head_sha']==revision and j['head_branch']==TAG
                  and j['status']=='completed' and j['conclusion']==expected, 'job outcome')
            queued,start,stop = [seconds(j[f]) for f in ('created_at','started_at','completed_at')]
            check(queued <= start < stop, 'job order')
            groups[queued][expected] += 1
            jobs[run_id].append((queued,start,stop))
    counts = [dict(groups[k]) for k in sorted(groups)]
    check(counts == [{'success':3,'failure':1},{'failure':1},{'failure':1}], 'groups')
    best = sum(max(v.values()) for v in groups.values())
    check(best == 5, 'best result given only shared key')
    check(sorted(jobs[TEST]) == [(57623,57626,57704), (57623,57626,57718),
                                 (57623,57627,57740)], 'check times')
    end_checks = max(t[2] for t in jobs[TEST])
    releases = jobs[RELEASE]
    check([s-q for q,s,_ in releases]==[1408,68,6], 'arrival to start')
    check(releases[0][1] - end_checks == 1291, 'last check to first release start')
    check(releases == [(57623,59031,59225), (60135,60203,60455),
                       (61869,61875,62072)], 'release times')
    release = get('releases/tags/'+TAG)
    check(release['tag_name']==TAG and not release['draft'], 'release')
    time = seconds(release['published_at'])
    check(time-releases[-1][2]==142 and time==17*3600+16*60+54, 'publication')
    assets = release['assets']
    check(len(assets)==10 and all(a['state']=='uploaded' and
          time-seconds(a['created_at'])==11 and seconds(a['updated_at'])<time for a in assets),
          'metadata of published assets')
    notice = get('security-advisories/GHSA-862f-55f5-vmvw')
    check(any(v['patched_versions']=='Release 0.16.0 unaffected'
              for v in notice['vulnerabilities']), 'official scope')
    check(any(line.startswith('Oct 19 19:16 (UTC+2)') and TAG in line
              for line in notice['description'].splitlines())
          and time//60 == (19-2)*60+16, 'operator report')
    print('481. 6 jobs, 4 sharing the initial key, max 5/6 from that key.'
          ' Publication 142 s after the last failed job. No job attribution.')


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--verify']), 'usage: external481.py --verify')
    verify()
