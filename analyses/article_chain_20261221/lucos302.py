"""Public version alignment. No config, log, artifact, account or credential access."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen

PATH = Path(__file__).with_suffix('.json')
CI = 'https://circleci.com/api/v2/'
GH = 'https://api.github.com/repos/lucas42/'
GROUPS = {
    'lucos_monitoring': ({735:2478, 739:2492, 742:2504, 744:2511},
                         [f'v1.0.{n}' for n in range(105,110)]),
    'lucos_backups': ({1080:3701}, [f'v1.5.{n}' for n in range(10,14)]),
}


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent public records')


def time(s):
    require(s.endswith('Z'))
    t = datetime.fromisoformat(s[:-1] + '+00:00')
    require(t.microsecond % 1000 == 0)
    return t


def ms(end,start):
    return (time(end)-time(start)) // timedelta(milliseconds=1)


def get(url, sha=False):
    headers = {'Accept':'application/vnd.github.sha'} if sha else {}
    with urlopen(Request(url,headers=headers),timeout=15) as f:
        return f.read().decode('ascii').strip() if sha else json.load(f)


def one(rows):
    row, = rows
    return row


def releases(repo,tags):
    # Use published_at, not the timestamp of the release's target commit.
    root = GH + repo
    out = []
    for tag in tags:
        rec = get(root+'/releases/tags/'+tag)
        require(rec['tag_name']==tag and not rec['draft'] and not rec['prerelease'])
        revision = get(root+'/commits/'+tag,sha=True)
        out.append(dict(version=tag,published_at=rec['published_at'],revision=revision))
    return out


def job(repo,n,j):
    slug = 'gh/lucas42/'+repo
    p = get(CI+'project/'+slug+'/pipeline/'+str(n))
    require(p['number']==n and p['project_slug']==slug and p['vcs']['branch']=='main')
    ws = get(CI+'pipeline/'+p['id']+'/workflow')
    require(not ws.get('next_page_token'))
    w = one(row for row in ws['items'] if row['name']=='build-deploy')
    require(w['pipeline_id']==p['id'] and w['pipeline_number']==n and w['project_slug']==slug)
    jobs = get(CI+'workflow/'+w['id']+'/job')
    require(not jobs.get('next_page_token'))
    z = one(row for row in jobs['items'] if row['name']=='lucos/deploy-avalon')
    require(z['job_number']==j and z['project_slug']==slug)
    return dict(pipeline=n,pipeline_id=p['id'],workflow_id=w['id'],job=j,
                created_at=p['created_at'],revision=p['vcs']['revision'],
                started_at=z['started_at'],stopped_at=z['stopped_at'],status=z['status'])


def collect():
    return {repo:dict(releases=releases(repo,tags),
                      jobs=[job(repo,n,j) for n,j in pairs.items()])
            for repo,(pairs,tags) in GROUPS.items()}


def decide(start,revision,events,drop):
    earlier = sorted((r for r in events if time(r['published_at'])<time(start)),
                     key=lambda r: time(r['published_at']))
    visible = earlier[:-1] if drop else earlier
    linked = [r for r in visible if r['revision']==revision]
    last = visible[-1] if visible else None
    return dict(visible=len(visible),
                latest=last['version'] if last else None,
                latest_age_ms=ms(start,last['published_at']) if last else None,
                latest_mismatch=(last['revision']!=revision) if last else None,
                matched=linked[0]['version'] if len(linked)==1 else None)


def evaluate(data):
    require(set(data)==set(GROUPS))
    rows = []
    for repo,(pairs,tags) in GROUPS.items():
        events = data[repo]['releases']
        jobs = data[repo]['jobs']
        require([r['version'] for r in events]==tags)
        require(len(set(time(r['published_at']) for r in events))==len(tags))
        require([(v['pipeline'],v['job']) for v in jobs]==list(pairs.items()))
        require(all(re.fullmatch('[a-f0-9]{40}',r['revision']) for r in events+jobs))
        for v in jobs:
            start = v['started_at']
            require(time(v['created_at'])<time(start)<time(v['stopped_at']))
            a,b = (decide(start,v['revision'],events,drop) for drop in (False,True))
            require(a['matched'] is not None)
            own = one(e for e in events if e['version']==a['matched'])
            rows.append(dict(pipeline=v['pipeline'],own_age_ms=ms(start,own['published_at']),
                             duration_ms=ms(v['stopped_at'],start),full=a,drop_latest=b))
    summary = {}
    for mode in ('full','drop_latest'):
        summary[mode] = dict(latest_mismatch=sum(row[mode]['latest_mismatch'] is True for row in rows),
                             exact_revision_unknown=sum(row[mode]['matched'] is None for row in rows))
    return dict(rows=rows,summary=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compare',action='store_true',help='compare with current public metadata')
    args = parser.parse_args()
    saved = json.loads(PATH.read_bytes())
    facts = saved['public']
    if args.compare:
        require(collect()==facts)
    result = evaluate(facts)
    require(result==saved['derived'])
    for row in result['rows']:
        print(row['pipeline'],row['full']['matched'],row['full']['latest'],
              row['drop_latest']['matched'],row['drop_latest']['latest'])
    print(result['summary'])


if __name__ == '__main__':
    main()
